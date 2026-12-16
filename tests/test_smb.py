"""SMB-Leser (smb.py) und Zertifikat von der Freigabe (certsync.py)."""

import asyncio
import hashlib
import logging
import os
import shutil
import struct

import pytest

from rhiza import smb
from tests.fakesmb import FakeSmb


# ---------------------------------------------------------------------------- Bausteine gegen veröffentlichte Werte
def test_md4_rc4_rfc(monkeypatch):
    real = hashlib.new
    monkeypatch.setattr(hashlib, "new", lambda n, *a, **k: (_ for _ in ()).throw(ValueError()) if n == "md4" else real(n, *a, **k))
    assert smb.md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"                   # RFC 1320
    assert smb.md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    assert smb.md4(b"1234567890" * 8).hex() == "e33b4ddc9c38f2199c3e7b164fcc0536"
    assert smb.rc4(b"Key", b"Plaintext").hex() == "bbf316e8d940af0ad3"


def test_ntlmv2_ms_nlmp_beispiel():
    """[MS-NLMP] 4.2.4: User/Domain/Password, Server-Challenge 0123456789abcdef, Client-Challenge aa…, Zeit 0."""
    assert smb.md4("Password".encode("utf-16-le")).hex() == "a4f49c406510bdcab6824ee7c30fd852"
    nt = smb.ntowf_v2("Password", "User", "Domain")
    assert nt.hex() == "0c868a403bfd7a93a3001ef22ef02e3f"
    av = (struct.pack("<HH", 2, 12) + "Domain".encode("utf-16-le") + struct.pack("<HH", 1, 12) + "Server".encode("utf-16-le")
          + b"\0\0\0\0")
    resp, base = smb.ntlm_v2_response(nt, bytes.fromhex("0123456789abcdef"), b"\xaa" * 8, b"\0" * 8, av)
    assert resp[:16].hex() == "68cd0ab851e51c96aabc927bebef6a1c"
    assert base.hex() == "8de40ccadbc14a82f15cb0ad0de95ca3"
    assert smb.rc4(base, b"\x55" * 16).hex() == "c5dad2544fc9799094ce1ce90bc9d03e"   # EncryptedRandomSessionKey


def test_spnego_hin_und_zurueck():
    tok = smb.ntlm_negotiate()
    init = smb.spnego_init(tok)
    assert init[0] == 0x60 and tok in init
    big = b"NTLMSSP\0" + b"x" * 300                                                    # Länge > 127: lange DER-Form
    assert smb.spnego_token(smb.spnego_resp(big)) == big
    with pytest.raises(smb.SmbError, match="reject"):
        smb.spnego_token(smb._tlv(0xA1, smb._tlv(0x30, smb._tlv(0xA0, b"\x0a\x01\x02"))))


# ---------------------------------------------------------------------------- gegen den Mini-Server
FILES = {"fullchain.pem": b"CERT" * 10, "sub/privkey.pem": b"KEY" * 7, "gross.bin": os.urandom(150_000)}


def test_lesen_verschluesselt():
    srv = FakeSmb(FILES)
    try:
        got = smb.fetch("127.0.0.1", "letsencrypt", ["fullchain.pem", "sub/privkey.pem", "gross.bin"], "opnsense", "geheim",
                        port=srv.port)
        assert got["cipher"] == "AES-128-GCM"
        assert got["files"]["fullchain.pem"][0] == FILES["fullchain.pem"]
        assert got["files"]["sub/privkey.pem"][0] == FILES["sub/privkey.pem"]
        assert got["files"]["gross.bin"][0] == FILES["gross.bin"]                      # in Stücken zu 64 KB
        assert abs(got["files"]["fullchain.pem"][1] - srv.mtime) < 1
    finally:
        srv.close()


@pytest.mark.parametrize("mode,kw,match", [
    (None, {"password": "falsch"}, "Benutzer oder Passwort falsch"),
    ("guest", {"user": "gibtsnicht"}, "Gast"),
    ("noenc", {}, "keine Verschlüsselung"),
    ("badsig", {}, "Signatur des Servers falsch"),
    ("plain", {}, "unverschlüsselt"),
    (None, {"share": "anders"}, "Freigabe gibt es nicht"),
    (None, {"files": ["fehlt.pem"]}, "fehlt.pem: Datei gibt es nicht"),
])
def test_fehler(mode, kw, match):
    srv = FakeSmb(FILES, mode=mode)
    try:
        with pytest.raises(smb.SmbError, match=match):
            smb.fetch("127.0.0.1", kw.get("share", "letsencrypt"), kw.get("files", ["fullchain.pem"]), kw.get("user", "opnsense"),
                      kw.get("password", "geheim"), port=srv.port)
    finally:
        srv.close()


# ---------------------------------------------------------------------------- Zertifikat holen und übernehmen
needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl fehlt")


@needs_openssl
def test_certsync_holt_bei_aenderung(tmp_path, caplog):
    from tests.test_api import api_setup
    from tests.test_tls import make_cert

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            srv.settings.set_tls(dict(srv.settings.tls(), server_name="dns.test"))
            c, k = make_cert(str(tmp_path))
            files = {"fullchain.pem": open(c, "rb").read(), "privkey.pem": open(k, "rb").read()}
            fake = FakeSmb(files)
            try:
                cfg = {"enabled": True, "host": "127.0.0.1", "port": fake.port, "share": "letsencrypt", "user": "opnsense",
                       "password": "geheim", "interval": 15}
                st, d, _ = await cl("PUT", "/api/rhiza/tls/smb", cfg)
                assert st == 200 and d["status"]["ok"] and d["password_set"] and "geheim" not in str(d)
                t1 = srv.settings.tls()
                assert t1["cert_path"].endswith("tls/fullchain.pem") and open(t1["key_path"], "rb").read() == files["privkey.pem"]
                assert oct(os.stat(t1["key_path"]).st_mode & 0o777) == "0o600"
                first = d["status"]["changed_at"]
                # unverändert -> nichts übernommen
                st, d, _ = await cl("POST", "/api/rhiza/tls/smb/fetch", {})
                assert d["status"]["ok"] and d["status"]["changed_at"] == first
                # Schlüssel passt nicht -> nicht übernommen, altes bleibt, Fehler einmal im Log
                c2, k2 = make_cert(str(tmp_path), tag="2")
                files["privkey.pem"] = open(k2, "rb").read()
                caplog.clear()
                caplog.set_level(logging.INFO, "rhiza.certsync")
                for _ in range(2):
                    st, d, _ = await cl("POST", "/api/rhiza/tls/smb/fetch", {})
                assert not d["status"]["ok"] and "passt nicht" in d["status"]["error"]
                assert open(t1["key_path"], "rb").read() != files["privkey.pem"]
                assert sum("fehlgeschlagen" in r.message for r in caplog.records) == 1
                # neues passendes Paar -> übernommen
                files["fullchain.pem"] = open(c2, "rb").read()
                st, d, _ = await cl("POST", "/api/rhiza/tls/smb/fetch", {})
                assert d["status"]["ok"] and d["status"]["changed_at"] > first
                assert open(t1["key_path"], "rb").read() == files["privkey.pem"]
                assert any(r.message.startswith("Neues Zertifikat") for r in caplog.records)
                # Passwort leer -> bleibt; falsches Passwort -> Fehler, Zertifikat bleibt
                st, d, _ = await cl("PUT", "/api/rhiza/tls/smb", {**cfg, "password": ""})
                assert st == 200 and d["status"]["ok"]
                st, d, _ = await cl("PUT", "/api/rhiza/tls/smb", {**cfg, "password": "falsch"})
                assert st == 200 and "Passwort falsch" in d["status"]["error"]
                # Eingaben prüfen
                assert (await cl("PUT", "/api/rhiza/tls/smb", {**cfg, "share": "a/b"}))[0] == 400
                assert (await cl("PUT", "/api/rhiza/tls/smb", {**cfg, "cert_file": "../x.pem"}))[0] == 400
                st, d, _ = await cl("PUT", "/api/rhiza/tls/smb", {**cfg, "host": "\\\\127.0.0.1\\letsencrypt", "share": "", "password": "geheim"})
                assert st == 200 and d["host"] == "127.0.0.1" and d["share"] == "letsencrypt"
            finally:
                fake.close()
    asyncio.run(t())
