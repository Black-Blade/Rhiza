"""Kleiner SMB-Leser – holt das Zertifikat vom NAS (06.11.2026).

Im OPNsense-Repo gibt es kein SMB-Paket für Python (kein smbprotocol/pysmb/impacket, kein Samba) – daher selbst, nach
Microsofts Spezifikation [MS-SMB2] und [MS-NLMP]. Nur das Nötige, nur lesen:

- SMB 3.1.1 (Samba seit 4.3), Anmeldung NTLMv2 in SPNEGO, Schlüssel per Pre-Auth-Integrität (SHA-512)
- **immer verschlüsselt** (AES-128-GCM oder -CCM) – es geht ein privater Schlüssel über das Netz; bietet der Server keine
  Verschlüsselung an, bricht der Leser ab
- Gast-Anmeldung wird abgelehnt (Samba „map to guest = Bad User“ macht aus falschem Benutzer sonst still einen Gast)
- Freigabe öffnen, Datei öffnen (Änderungszeit, Größe), lesen, schließen

AES kommt aus `cryptography` (auf der OPNsense mit aioquic installiert); MD4 und RC4 sind hier selbst geschrieben
(OpenSSL 3 hat MD4 oft nicht mehr).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import time

M32 = 0xFFFFFFFF


# ---------------------------------------------------------------------------- MD4 (RFC 1320) und RC4
def md4(data: bytes) -> bytes:
    try:
        return hashlib.new("md4", data).digest()
    except ValueError:
        pass
    rol = lambda v, s: ((v << s) | (v >> (32 - s))) & M32
    rounds = ((lambda x, y, z: (x & y) | (~x & z), 0, range(16), (3, 7, 11, 19)),
              (lambda x, y, z: (x & y) | (x & z) | (y & z), 0x5A827999,
               (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15), (3, 5, 9, 13)),
              (lambda x, y, z: x ^ y ^ z, 0x6ED9EBA1,
               (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15)))
    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        h = list(state)
        for fn, const, order, shifts in rounds:
            for i, k in enumerate(order):
                j = (-i) % 4                           # Ziel A, D, C, B
                h[j] = rol((h[j] + fn(h[(j + 1) % 4], h[(j + 2) % 4], h[(j + 3) % 4]) + x[k] + const) & M32, shifts[i % 4])
        state = [(a + b) & M32 for a, b in zip(state, h)]
    return struct.pack("<4I", *state)


def rc4(key: bytes, data: bytes) -> bytes:
    s, j = list(range(256)), 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 255])
    return bytes(out)


# ---------------------------------------------------------------------------- NTLMv2 [MS-NLMP]
NTLM_FLAGS = (0x00000001      # UNICODE
              | 0x00000004    # REQUEST_TARGET
              | 0x00000010    # SIGN
              | 0x00000200    # NTLM
              | 0x00008000    # ALWAYS_SIGN
              | 0x00080000    # EXTENDED_SESSIONSECURITY
              | 0x00800000    # TARGET_INFO
              | 0x20000000    # 128
              | 0x40000000    # KEY_EXCH
              | 0x80000000)   # 56
KEY_EXCH = 0x40000000
AV_TIMESTAMP = 7


def ntowf_v2(password: str, user: str, domain: str) -> bytes:
    return hmac.new(md4(password.encode("utf-16-le")), (user.upper() + domain).encode("utf-16-le"), "md5").digest()


def ntlm_negotiate() -> bytes:
    return b"NTLMSSP\0" + struct.pack("<II", 1, NTLM_FLAGS) + struct.pack("<HHI", 0, 0, 32) * 2


def parse_challenge(msg: bytes) -> dict:
    if msg[:8] != b"NTLMSSP\0" or struct.unpack_from("<I", msg, 8)[0] != 2:
        raise SmbError("Server-Antwort ist keine NTLM-Challenge")
    flags = struct.unpack_from("<I", msg, 20)[0]
    tlen, _, toff = struct.unpack_from("<HHI", msg, 40)
    info = msg[toff:toff + tlen]
    avs, pos = {}, 0
    while pos + 4 <= len(info):
        av, n = struct.unpack_from("<HH", info, pos)
        if av == 0:
            break
        avs[av] = info[pos + 4:pos + 4 + n]
        pos += 4 + n
    return {"flags": flags, "challenge": msg[24:32], "target_info": info, "av": avs}


def ntlm_v2_response(nt_hash: bytes, server_challenge: bytes, client_challenge: bytes, timestamp: bytes,
                     target_info: bytes) -> tuple[bytes, bytes]:
    """-> (NtChallengeResponse, SessionBaseKey)"""
    temp = b"\x01\x01" + b"\0" * 6 + timestamp + client_challenge + b"\0" * 4 + target_info + b"\0" * 4
    proof = hmac.new(nt_hash, server_challenge + temp, "md5").digest()
    return proof + temp, hmac.new(nt_hash, proof, "md5").digest()


def ntlm_authenticate(chal: dict, user: str, password: str, domain: str = "", workstation: str = "RHIZA",
                      client_challenge: bytes | None = None, exported_key: bytes | None = None) -> tuple[bytes, bytes]:
    """-> (AUTHENTICATE-Nachricht, ExportedSessionKey)"""
    nt_hash = ntowf_v2(password, user, domain)
    cc = client_challenge or os.urandom(8)
    ts = chal["av"].get(AV_TIMESTAMP) or struct.pack("<Q", int((time.time() + 11644473600) * 10_000_000))
    nt, base_key = ntlm_v2_response(nt_hash, chal["challenge"], cc, ts, chal["target_info"])
    if AV_TIMESTAMP in chal["av"]:
        lm = b"\0" * 24                               # [MS-NLMP] 3.1.5.1.2: mit Zeitstempel des Servers kein LMv2
    else:
        lm = hmac.new(nt_hash, chal["challenge"] + cc, "md5").digest() + cc
    flags = NTLM_FLAGS & chal["flags"] | 0x00000001
    if flags & KEY_EXCH:
        exported = exported_key or os.urandom(16)
        enc_key = rc4(base_key, exported)
    else:
        exported, enc_key = base_key, b""
    fields = [lm, nt, domain.encode("utf-16-le"), user.encode("utf-16-le"), workstation.encode("utf-16-le"), enc_key]
    head, payload, off = b"", b"", 64
    for f in fields:
        head += struct.pack("<HHI", len(f), len(f), off)
        payload += f
        off += len(f)
    return b"NTLMSSP\0" + struct.pack("<I", 3) + head + struct.pack("<I", flags) + payload, exported


# ---------------------------------------------------------------------------- SPNEGO (nur was NTLM braucht)
_OID_SPNEGO = bytes.fromhex("06062b0601050502")
_OID_NTLM = bytes.fromhex("060a2b06010401823702020a")


def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    ln = bytes([n]) if n < 0x80 else (lambda b: bytes([0x80 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8, "big"))
    return bytes([tag]) + ln + body


def _der(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    tag, n = data[pos], data[pos + 1]
    pos += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(data[pos:pos + k], "big")
        pos += k
    if pos + n > len(data):
        raise SmbError("SPNEGO-Antwort abgeschnitten")
    return tag, data[pos:pos + n], pos + n


def spnego_init(token: bytes) -> bytes:
    inner = _tlv(0xA0, _tlv(0x30, _OID_NTLM)) + _tlv(0xA2, _tlv(0x04, token))
    return _tlv(0x60, _OID_SPNEGO + _tlv(0xA0, _tlv(0x30, inner)))


def spnego_resp(token: bytes) -> bytes:
    return _tlv(0xA1, _tlv(0x30, _tlv(0xA2, _tlv(0x04, token))))


def spnego_token(blob: bytes) -> bytes | None:
    """NTLM-Nachricht aus der SPNEGO-Antwort des Servers (NegTokenResp) – oder roh."""
    if blob[:8] == b"NTLMSSP\0":
        return blob
    if not blob:
        return None
    tag, body, _ = _der(blob)
    if tag != 0xA1:
        raise SmbError("unerwartete SPNEGO-Antwort")
    _, seq, _ = _der(body)
    pos = 0
    while pos < len(seq):
        t, v, pos = _der(seq, pos)
        if t == 0xA0 and v[-1:] == b"\x02":
            raise SmbError("Anmeldung abgelehnt (SPNEGO reject)")
        if t == 0xA2:
            return _der(v)[1]
    return None


# ---------------------------------------------------------------------------- SMB2 [MS-SMB2]
NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE, CLOSE, READ = 0, 1, 2, 3, 4, 5, 6, 8
_HDR = struct.Struct("<4sHHIHHIIQIIQ16s")
FLAG_RESPONSE, FLAG_ASYNC, FLAG_SIGNED = 0x1, 0x2, 0x8
STATUS_PENDING, STATUS_MORE, STATUS_EOF = 0x00000103, 0xC0000016, 0xC0000011
GUEST, NULL_SESSION = 0x1, 0x2
CIPHERS = {1: "AES-128-CCM", 2: "AES-128-GCM"}
STATUS_TEXT = {
    0xC000006D: "Anmeldung abgelehnt – Benutzer oder Passwort falsch",
    0xC0000064: "Benutzer gibt es nicht",
    0xC0000072: "Benutzer ist gesperrt",
    0xC0000234: "Benutzer ist gesperrt (zu viele Fehlversuche)",
    0xC000015B: "Benutzer darf sich so nicht anmelden",
    0xC0000022: "Zugriff verweigert",
    0xC00000CC: "Freigabe gibt es nicht",
    0xC0000034: "Datei gibt es nicht",
    0xC000003A: "Ordner gibt es nicht",
    0xC0000033: "Pfad ungültig",
    0xC00000BA: "ist ein Ordner, keine Datei",
    0xC0000043: "Datei ist gesperrt (von anderem Programm geöffnet)",
    0xC00000BB: "Server kann das nicht (nicht unterstützt)",
    0xC000000D: "ungültige Anfrage",
}


class SmbError(Exception):
    pass


def _status(code: int) -> str:
    return STATUS_TEXT.get(code, f"Fehler 0x{code:08X}")


def kdf(key: bytes, label: bytes, context: bytes) -> bytes:
    """SP800-108 Zähler-Modus, HMAC-SHA256, 128 Bit ([MS-SMB2] 3.1.4.2)."""
    return hmac.new(key, struct.pack(">I", 1) + label + b"\0" + context + struct.pack(">I", 128), "sha256").digest()[:16]


def filetime(ft: int) -> float:
    return ft / 10_000_000 - 11644473600 if ft else 0.0


class SmbClient:
    """Eine Verbindung, nacheinander (kein Mehrfach-Kredit). Benutzung::

        with SmbClient("nas.lan") as c:
            c.login("user", "pass")
            c.tree("zertifikate")
            data, mtime = c.read_file("fullchain.pem")
    """

    def __init__(self, host: str, port: int = 445, timeout: float = 10.0):
        self.host, self.port = host, port
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.mid = 0
        self.sid = 0
        self.tid = 0
        self.preauth = b"\0" * 64
        self.cipher = 0
        self.enc = self.dec = self.sign = None
        self.max_read = 65536
        self.dialect = 0
        self.guest = False
        self.server_info: dict = {}

    # ------------------------------------------------------------ Rahmen
    def close(self) -> None:
        try:
            if self.sid and self.enc:
                if self.tid:
                    self._call(TREE_DISCONNECT, struct.pack("<HH", 4, 0))
                self._call(LOGOFF, struct.pack("<HH", 4, 0))
        except (OSError, SmbError):
            pass
        finally:
            self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _send_raw(self, data: bytes) -> None:
        self.sock.sendall(struct.pack(">I", len(data)) + data)

    def _recv_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise SmbError("Server hat die Verbindung geschlossen")
            buf += chunk
        return buf

    def _recv_raw(self) -> bytes:
        n = struct.unpack(">I", self._recv_exact(4))[0] & 0xFFFFFF
        if n > 16 * 1024 * 1024:
            raise SmbError("Antwort zu groß")
        return self._recv_exact(n)

    def _aead(self, key: bytes):
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM
        return AESGCM(key) if self.cipher == 2 else AESCCM(key, tag_length=16)

    def _encrypt(self, msg: bytes) -> bytes:
        nonce = os.urandom(12 if self.cipher == 2 else 11)
        tail = nonce.ljust(16, b"\0") + struct.pack("<IHHQ", len(msg), 0, 1, self.sid)
        sealed = self._aead(self.enc).encrypt(nonce, msg, tail)
        return b"\xfdSMB" + sealed[-16:] + tail + sealed[:-16]

    def _decrypt(self, data: bytes) -> bytes:
        if len(data) < 52:
            raise SmbError("verschlüsselte Antwort zu kurz")
        tag, tail = data[4:20], data[20:52]
        nonce = tail[:12 if self.cipher == 2 else 11]
        try:
            return self._aead(self.dec).decrypt(nonce, data[52:] + tag, tail)
        except Exception:                                   # noqa: BLE001 – InvalidTag
            raise SmbError("Antwort des Servers nicht entschlüsselbar (Schlüssel passt nicht)") from None

    def _call(self, cmd: int, body: bytes, encrypt: bool = True, ok=(0,)) -> tuple[int, bytes, bytes, tuple]:
        """Anfrage schicken, Antwort holen. -> (Status, Nachricht, Rumpf, Kopf)"""
        mid = self.mid
        self.mid += 1
        hdr = _HDR.pack(b"\xfeSMB", 64, 1 if cmd else 0, 0, cmd, 64, 0, 0, mid, 0, self.tid, self.sid, b"\0" * 16)
        msg = hdr + body
        self._send_raw(self._encrypt(msg) if (encrypt and self.enc) else msg)
        while True:
            raw = self._recv_raw()
            if raw[:4] == b"\xfdSMB":
                raw = self._decrypt(raw)
            elif encrypt and self.enc:
                raise SmbError("Server antwortet unverschlüsselt")
            if raw[:4] != b"\xfeSMB" or len(raw) < 64:
                raise SmbError("keine SMB2-Antwort (SMB1-Server?)")
            h = _HDR.unpack_from(raw)
            status, rcmd, flags, rmid = h[3], h[4], h[6], h[8]
            if rmid != mid or rcmd != cmd:
                continue                                    # z. B. Oplock-Pausen anderer Nachrichten
            if status == STATUS_PENDING and flags & FLAG_ASYNC:
                continue
            if status not in ok:
                raise SmbError(_status(status))
            return status, raw, raw[64:], h

    # ------------------------------------------------------------ Aushandeln
    def negotiate(self) -> dict:
        salt = os.urandom(32)
        ctx_pre = struct.pack("<HHH", 1, 32, 1) + salt                  # SHA-512
        ctx_enc = struct.pack("<HHH", 2, 2, 1)                          # GCM bevorzugt, sonst CCM
        dialects = struct.pack("<H", 0x0311)
        fixed = 64 + 36 + len(dialects)
        pad = (-fixed) % 8
        ctxs = struct.pack("<HHI", 1, len(ctx_pre), 0) + ctx_pre
        ctxs += b"\0" * ((-len(ctxs)) % 8) + struct.pack("<HHI", 2, len(ctx_enc), 0) + ctx_enc
        body = struct.pack("<HHHHI16sIHH", 36, 1, 1, 0, 0x40, os.urandom(16), fixed + pad, 2, 0) + dialects + b"\0" * pad + ctxs
        hdr = _HDR.pack(b"\xfeSMB", 64, 0, 0, NEGOTIATE, 1, 0, 0, 0, 0, 0, 0, b"\0" * 16)
        req = hdr + body
        self.mid = 1
        self._send_raw(req)
        raw = self._recv_raw()
        if raw[:4] == b"\xffSMB":
            raise SmbError("Server spricht nur SMB1")
        if raw[:4] != b"\xfeSMB":
            raise SmbError("keine SMB2-Antwort")
        h = _HDR.unpack_from(raw)
        if h[3] != 0:
            raise SmbError(f"Aushandeln abgelehnt: {_status(h[3])} – kann der Server SMB 3.1.1?")
        (_, secmode, dialect, nctx, guid, caps, _, max_read, _, _, _, sboff, sblen,
         ctxoff) = struct.unpack_from("<HHHH16sIIIIQQHHI", raw, 64)
        if dialect != 0x0311:
            raise SmbError(f"Server bietet kein SMB 3.1.1 an (Dialekt 0x{dialect:04X})")
        self.dialect = dialect
        self.max_read = max(4096, min(65536, max_read))
        pos = ctxoff
        for _ in range(nctx):
            ctype, dlen = struct.unpack_from("<HH", raw, pos)
            data = raw[pos + 8:pos + 8 + dlen]
            if ctype == 2 and len(data) >= 4:
                self.cipher = struct.unpack_from("<H", data, 2)[0]
            pos += 8 + dlen
            pos += (-pos) % 8
        self.preauth = hashlib.sha512(hashlib.sha512(self.preauth + req).digest() + raw).digest()
        self.server_info = {"dialect": "3.1.1", "cipher": CIPHERS.get(self.cipher, "keine"),
                            "signing_required": bool(secmode & 2), "spnego": raw[sboff:sboff + sblen]}
        if self.cipher not in CIPHERS:
            raise SmbError("Server bietet keine Verschlüsselung an – der private Schlüssel ginge im Klartext übers Netz "
                           "(Samba: „server smb encrypt“ nicht auf „off“)")
        return self.server_info

    def _setup(self, token: bytes) -> tuple[int, bytes, tuple, bytes]:
        body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(token), 0) + token
        mid = self.mid
        self.mid += 1
        req = _HDR.pack(b"\xfeSMB", 64, 1, 0, SESSION_SETUP, 64, 0, 0, mid, 0, 0, self.sid, b"\0" * 16) + body
        self.preauth = hashlib.sha512(self.preauth + req).digest()
        self._send_raw(req)
        raw = self._recv_raw()
        h = _HDR.unpack_from(raw)
        status = h[3]
        if status == STATUS_MORE:
            self.preauth = hashlib.sha512(self.preauth + raw).digest()
        elif status != 0:
            raise SmbError(_status(status))
        self.sid = h[11]
        _, sflags, off, n = struct.unpack_from("<HHHH", raw, 64)
        return status, raw, h, raw[off:off + n] if n else b""

    def login(self, user: str, password: str, domain: str = "") -> None:
        if not self.dialect:
            self.negotiate()
        status, raw, h, blob = self._setup(spnego_init(ntlm_negotiate()))
        if status != STATUS_MORE:
            raise SmbError("Server hat ohne Anmeldung zugelassen (unerwartet)")
        chal = spnego_token(blob)
        if not chal:
            raise SmbError("keine NTLM-Challenge vom Server")
        auth, key = ntlm_authenticate(parse_challenge(chal), user, password, domain)
        status, raw, h, _ = self._setup(spnego_resp(auth))
        sflags = struct.unpack_from("<H", raw, 66)[0]
        if sflags & (GUEST | NULL_SESSION):
            self.guest = True
            raise SmbError("Server hat nur als Gast angemeldet – Benutzer falsch? (Samba „map to guest“)")
        self.sign = kdf(key, b"SMBSigningKey\0", self.preauth)
        self.enc = kdf(key, b"SMBC2SCipherKey\0", self.preauth)
        self.dec = kdf(key, b"SMBS2CCipherKey\0", self.preauth)
        if h[6] & FLAG_SIGNED:                              # Server beweist, dass er dasselbe Passwort kennt
            from cryptography.hazmat.primitives import cmac
            from cryptography.hazmat.primitives.ciphers import algorithms
            c = cmac.CMAC(algorithms.AES(self.sign))
            c.update(raw[:48] + b"\0" * 16 + raw[64:])
            if not hmac.compare_digest(c.finalize(), raw[48:64]):
                raise SmbError("Signatur des Servers falsch – Passwort falsch?")

    # ------------------------------------------------------------ Freigabe und Dateien
    def tree(self, share: str) -> None:
        path = f"\\\\{self.host}\\{share}".encode("utf-16-le")
        _, raw, body, h = self._call(TREE_CONNECT, struct.pack("<HHHH", 9, 0, 72, len(path)) + path)
        self.tid = h[10]

    def read_file(self, path: str, max_size: int = 1_000_000) -> tuple[bytes, float]:
        """-> (Inhalt, Änderungszeit als Unix-Zeit)"""
        name = path.strip().replace("/", "\\").lstrip("\\").encode("utf-16-le")
        if not name:
            raise SmbError("Dateiname fehlt")
        body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x00120089, 0, 7, 1, 0x40, 120, len(name), 0, 0) + name
        try:
            _, raw, rb, _ = self._call(CREATE, body)
        except SmbError as e:
            raise SmbError(f"{path}: {e}") from None
        mtime, size = struct.unpack_from("<Q", rb, 24)[0], struct.unpack_from("<Q", rb, 48)[0]
        fid = rb[64:80]
        try:
            if size > max_size:
                raise SmbError(f"{path}: zu groß ({size} Byte)")
            data = b""
            while len(data) < size:
                want = min(self.max_read, size - len(data))
                st, raw, rb, _ = self._call(READ, struct.pack("<HBBIQ16sIIIHH", 49, 0x50, 0, want, len(data), fid, 0, 0, 0, 0, 0)
                                            + b"\0", ok=(0, STATUS_EOF))
                if st == STATUS_EOF:
                    break
                off, n = rb[2], struct.unpack_from("<I", rb, 4)[0]
                if not n:
                    break
                data += raw[off:off + n]
            return data, filetime(mtime)
        finally:
            try:
                self._call(CLOSE, struct.pack("<HHI16s", 24, 0, 0, fid))
            except SmbError:
                pass


def fetch(host: str, share: str, files: list[str], user: str, password: str, domain: str = "", port: int = 445,
          timeout: float = 10.0) -> dict:
    """Dateien holen. -> {"files": {Pfad: (Inhalt, Änderungszeit)}, "cipher": …}; SmbError/OSError bei Fehlern."""
    with SmbClient(host, port, timeout) as c:
        info = c.negotiate()
        c.login(user, password, domain)
        c.tree(share)
        return {"files": {f: c.read_file(f) for f in files}, "cipher": info["cipher"]}
