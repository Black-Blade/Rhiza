"""Mini-SMB-3.1.1-Server für die Tests (nur was smb.py braucht): Aushandeln, NTLMv2 prüfen, verschlüsselt antworten.

Fehlermodi: "guest" (falscher Benutzer/Passwort -> Gast wie Samba „map to guest = Bad User“), "noenc" (keine
Verschlüsselung angeboten), "badsig" (letzte Anmelde-Antwort falsch signiert), "plain" (antwortet unverschlüsselt).
Die NTLM-Bausteine (MD4, RC4, NTLMv2) sind in test_smb.py gegen die Beispiele aus [MS-NLMP] geprüft.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import threading
import time

from rhiza import smb

H = smb._HDR


def _frame(sock) -> bytes | None:
    head = b""
    while len(head) < 4:
        c = sock.recv(4 - len(head))
        if not c:
            return None
        head += c
    n = struct.unpack(">I", head)[0] & 0xFFFFFF
    data = b""
    while len(data) < n:
        c = sock.recv(n - len(data))
        if not c:
            return None
        data += c
    return data


class FakeSmb:
    def __init__(self, files: dict[str, bytes], user="opnsense", password="geheim", share="letsencrypt", mode=None):
        self.files, self.user, self.password, self.share, self.mode = files, user, password, share, mode
        self.mtime = time.time()
        self.logins = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self) -> None:
        self._stop = True
        self.sock.close()

    def _accept(self) -> None:
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._conn, args=(c,), daemon=True).start()

    # ------------------------------------------------------------ eine Verbindung
    def _conn(self, c) -> None:
        st = {"preauth": b"\0" * 64, "sid": 0x1122334455, "enc": None, "dec": None, "cipher": 2, "files": {}, "next": 1}
        try:
            while True:
                raw = _frame(c)
                if raw is None:
                    return
                encrypted = raw[:4] == b"\xfdSMB"
                if encrypted:
                    tail = raw[20:52]
                    raw = st["aead"](st["c2s"]).decrypt(tail[:12], raw[52:] + raw[4:20], tail)
                out = self._handle(st, raw)
                if out is None:
                    return
                if encrypted and self.mode != "plain":
                    nonce = os.urandom(12)
                    tail = nonce.ljust(16, b"\0") + struct.pack("<IHHQ", len(out), 0, 1, st["sid"])
                    sealed = st["aead"](st["s2c"]).encrypt(nonce, out, tail)
                    out = b"\xfdSMB" + sealed[-16:] + tail + sealed[:-16]
                c.sendall(struct.pack(">I", len(out)) + out)
        except (OSError, ValueError):
            pass
        finally:
            c.close()

    def _resp(self, req_h, status, body, sid=0, tid=0, flags=smb.FLAG_RESPONSE) -> bytes:
        return H.pack(b"\xfeSMB", 64, 1, status, req_h[4], 32, flags, 0, req_h[8], 0, tid, sid, b"\0" * 16) + body

    def _err(self, h, status, st) -> bytes:
        return self._resp(h, status, struct.pack("<HBBI", 9, 0, 0, 0) + b"\0", st["sid"], h[10])

    def _handle(self, st, raw) -> bytes | None:
        h = H.unpack_from(raw)
        cmd = h[4]
        if cmd == smb.NEGOTIATE:
            return self._negotiate(st, raw, h)
        if cmd == smb.SESSION_SETUP:
            return self._setup(st, raw, h)
        if cmd == smb.TREE_CONNECT:
            off, n = struct.unpack_from("<HH", raw, 64 + 4)
            path = raw[off:off + n].decode("utf-16-le")
            if path.rsplit("\\", 1)[-1].lower() != self.share.lower():
                return self._err(h, 0xC00000CC, st)
            return self._resp(h, 0, struct.pack("<HBBIII", 16, 1, 0, 0, 0, 0x1F01FF), st["sid"], 7)
        if cmd == smb.CREATE:
            off, n = struct.unpack_from("<HH", raw, 64 + 44)
            name = raw[off:off + n].decode("utf-16-le").replace("\\", "/")
            if name not in self.files:
                return self._err(h, 0xC0000034, st)
            fid = struct.pack("<QQ", st["next"], 0)
            st["files"][fid] = name
            st["next"] += 1
            ft = int((self.mtime + 11644473600) * 10_000_000)
            size = len(self.files[name])
            body = struct.pack("<HBBIQQQQQQII16sII", 89, 0, 0, 1, ft, ft, ft, ft, size, size, 0x20, 0, fid, 0, 0)
            return self._resp(h, 0, body, st["sid"], 7)
        if cmd == smb.READ:
            length, offset, fid = struct.unpack_from("<IQ16s", raw, 64 + 4)
            data = self.files[st["files"][fid]][offset:offset + min(length, 65536)]
            if not data:
                return self._err(h, smb.STATUS_EOF, st)
            return self._resp(h, 0, struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data, st["sid"], 7)
        if cmd in (smb.CLOSE, smb.TREE_DISCONNECT, smb.LOGOFF):
            body = struct.pack("<HHIQQQQQQI", 60, 0, 0, 0, 0, 0, 0, 0, 0, 0) if cmd == smb.CLOSE else struct.pack("<HH", 4, 0)
            return self._resp(h, 0, body, st["sid"], 7)
        return self._err(h, 0xC00000BB, st)

    def _negotiate(self, st, raw, h) -> bytes:
        (_, ndial, _, _, caps, _, ctxoff, nctx, _) = struct.unpack_from("<HHHHI16sIHH", raw, 64)
        dialects = struct.unpack_from(f"<{ndial}H", raw, 64 + 36)
        assert 0x0311 in dialects
        ciphers, pos = [], ctxoff
        for _ in range(nctx):
            t, n = struct.unpack_from("<HH", raw, pos)
            if t == 2:
                cnt = struct.unpack_from("<H", raw, pos + 8)[0]
                ciphers = list(struct.unpack_from(f"<{cnt}H", raw, pos + 10))
            pos += 8 + n
            pos += (-pos) % 8
        st["cipher"] = 2 if 2 in ciphers else 1
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        st["aead"] = AESGCM
        pre = struct.pack("<HHH", 1, 32, 1) + os.urandom(32)
        ctxs = struct.pack("<HHI", 1, len(pre), 0) + pre
        n = 1
        if self.mode != "noenc" and caps & 0x40 and ciphers:
            ctxs += b"\0" * ((-len(ctxs)) % 8) + struct.pack("<HHIHH", 2, 4, 0, 1, st["cipher"])
            n = 2
        body_len = 64
        sec = b""
        off = 64 + body_len
        off8 = off + (-off) % 8
        body = struct.pack("<HHHH16sIIIIQQHHI", 65, 1, 0x0311, n, os.urandom(16), 0x7 | (0x40 if n == 2 else 0),
                           1 << 20, 1 << 20, 1 << 20, 0, 0, off, len(sec), off8) + sec + b"\0" * (off8 - off) + ctxs
        resp = self._resp(h, 0, body)
        st["preauth"] = hashlib.sha512(hashlib.sha512(st["preauth"] + raw).digest() + resp).digest()
        return resp

    def _setup(self, st, raw, h) -> bytes:
        _, _, _, _, _, off, n, _ = struct.unpack_from("<HBBIIHHQ", raw, 64)
        token = raw[off:off + n]
        ntlm = token[token.find(b"NTLMSSP\0"):]
        msg_type = struct.unpack_from("<I", ntlm, 8)[0]
        if msg_type == 1:
            st["spre"] = hashlib.sha512(st["preauth"] + raw).digest()
            st["chal"] = os.urandom(8)
            ts = struct.pack("<Q", int((time.time() + 11644473600) * 10_000_000))
            av = (struct.pack("<HH", 2, 10) + "TOWER".encode("utf-16-le") + struct.pack("<HH", 1, 10) + "TOWER".encode("utf-16-le")
                  + struct.pack("<HH", 7, 8) + ts + b"\0\0\0\0")
            flags = struct.unpack_from("<I", ntlm, 12)[0]
            name = "TOWER".encode("utf-16-le")
            chal = (b"NTLMSSP\0" + struct.pack("<IHHII", 2, len(name), len(name), 56, flags) + st["chal"] + b"\0" * 8
                    + struct.pack("<HHI", len(av), len(av), 56 + len(name)) + b"\0" * 8 + name + av)
            blob = smb._tlv(0xA1, smb._tlv(0x30, smb._tlv(0xA0, b"\x0a\x01\x01") + smb._tlv(0xA1, smb._OID_NTLM)
                                           + smb._tlv(0xA2, smb._tlv(0x04, chal))))
            body = struct.pack("<HHHH", 9, 0, 72, len(blob)) + blob
            resp = self._resp(h, smb.STATUS_MORE, body, st["sid"])
            st["spre"] = hashlib.sha512(st["spre"] + resp).digest()
            return resp
        st["spre"] = hashlib.sha512(st["spre"] + raw).digest()
        f = [struct.unpack_from("<HHI", ntlm, 12 + 8 * i) for i in range(6)]
        get = lambda i: ntlm[f[i][2]:f[i][2] + f[i][0]]
        nt, domain, user, enc_key = get(1), get(2).decode("utf-16-le"), get(3).decode("utf-16-le"), get(5)
        nt_hash = smb.ntowf_v2(self.password, user, domain)
        good = (user.lower() == self.user.lower()
                and hmac.compare_digest(hmac.new(nt_hash, st["chal"] + nt[16:], "md5").digest(), nt[:16]))
        self.logins += 1
        if not good and self.mode != "guest":
            return self._resp(h, 0xC000006D, struct.pack("<HBBI", 9, 0, 0, 0) + b"\0")
        sflags = 0 if good else smb.GUEST
        base = hmac.new(nt_hash, nt[:16], "md5").digest()
        key = smb.rc4(base, enc_key) if enc_key else base
        st["c2s"] = smb.kdf(key, b"SMBC2SCipherKey\0", st["spre"])
        st["s2c"] = smb.kdf(key, b"SMBS2CCipherKey\0", st["spre"])
        sign = smb.kdf(key if self.mode != "badsig" else b"x" * 16, b"SMBSigningKey\0", st["spre"])
        blob = smb._tlv(0xA1, smb._tlv(0x30, smb._tlv(0xA0, b"\x0a\x01\x00")))
        resp = self._resp(h, 0, struct.pack("<HHHH", 9, sflags, 72, len(blob)) + blob, st["sid"], 0,
                          smb.FLAG_RESPONSE | smb.FLAG_SIGNED)
        from cryptography.hazmat.primitives import cmac
        from cryptography.hazmat.primitives.ciphers import algorithms
        m = cmac.CMAC(algorithms.AES(sign))
        m.update(resp)
        return resp[:48] + m.finalize() + resp[64:]
