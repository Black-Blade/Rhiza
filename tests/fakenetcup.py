"""Mini-netcup-DNS-API für die Tests (JSON wie ccp.netcup.net …/endpoint.php?JSON): login/logout, infoDnsZone,
infoDnsRecords, updateDnsZone, updateDnsRecords. Fehlermodi: falscher Zugang, Sitzung ungültig nach logout."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeNetcup:
    def __init__(self, customer="12345", apikey="KEY", apipassword="PW", domain="beispiel.de"):
        self.customer, self.apikey, self.apipassword = customer, apikey, apipassword
        self.zones = {domain: {"name": domain, "ttl": "86400", "serial": "2026111701", "refresh": "28800", "retry": "7200",
                               "expire": "1209600", "dnssecstatus": False}}
        self.records = {domain: [
            {"id": "1", "hostname": "@", "type": "A", "priority": "", "destination": "192.0.2.10", "deleterecord": False, "state": "yes"},
            {"id": "2", "hostname": "www", "type": "CNAME", "priority": "", "destination": "beispiel.de.", "deleterecord": False, "state": "yes"},
            {"id": "3", "hostname": "@", "type": "MX", "priority": "10", "destination": "mail.beispiel.de", "deleterecord": False, "state": "yes"},
        ]}
        self.next_id = 100
        self.sessions: set[str] = set()
        self.calls: list[str] = []
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(n))
                out = fake.handle(req["action"], req.get("param") or {})
                body = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/run/webservice/servers/endpoint.php?JSON"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    @staticmethod
    def _r(action, status="success", code=2000, short="ok", data=None):
        return {"serverrequestid": "x", "clientrequestid": "", "action": action, "status": status, "statuscode": code,
                "shortmessage": short, "longmessage": "", "responsedata": data if data is not None else ""}

    def handle(self, action, p):
        self.calls.append(action)
        if action == "login":
            if (str(p.get("customernumber")), p.get("apikey"), p.get("apipassword")) != (self.customer, self.apikey, self.apipassword):
                return self._r(action, "error", 4013, "Validation Error.")
            sid = f"S{len(self.calls)}"
            self.sessions.add(sid)
            return self._r(action, data={"apisessionid": sid})
        if p.get("apisessionid") not in self.sessions:
            return self._r(action, "error", 4001, "The session id is not in a valid format.")
        if action == "logout":
            self.sessions.discard(p["apisessionid"])
            return self._r(action)
        d = p.get("domainname")
        if d not in self.zones:
            return self._r(action, "error", 5029, "Can not get DNS records for zone. Domain not found.")
        if action == "infoDnsZone":
            return self._r(action, data=dict(self.zones[d]))
        if action == "infoDnsRecords":
            return self._r(action, data={"dnsrecords": [dict(r) for r in self.records[d]]})
        if action == "updateDnsZone":
            z = p["dnszone"]
            for k in ("ttl", "refresh", "retry", "expire", "dnssecstatus"):
                if k in z:
                    self.zones[d][k] = z[k]
            self.zones[d]["serial"] = str(int(self.zones[d]["serial"]) + 1)
            return self._r(action, data=dict(self.zones[d]))
        if action == "updateDnsRecords":
            recs = self.records[d]
            for r in p["dnsrecordset"]["dnsrecords"]:
                if r.get("id"):
                    i = next(i for i, x in enumerate(recs) if x["id"] == r["id"])
                    if r.get("deleterecord"):
                        recs.pop(i)
                    else:
                        recs[i] = dict(r, state="yes")
                else:
                    self.next_id += 1
                    recs.append(dict(r, id=str(self.next_id), state="yes", deleterecord=False))
            self.zones[d]["serial"] = str(int(self.zones[d]["serial"]) + 1)
            return self._r(action, data={"dnsrecords": [dict(r) for r in recs]})
        return self._r(action, "error", 4004, "unknown action")
