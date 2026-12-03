"""Quantum Readiness — local web app.

Paste a list of hosts (domains and subdomains); it probes each for post-quantum crypto posture
(TLS key exchange, legacy TLS, certificate, SSH key exchange), grades them, and rolls up per
registrable domain. Pure stdlib: ThreadingHTTPServer + SQLite + a thread-pool worker.
"""
import argparse
import json
import queue
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import assess
import probe

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DB = ROOT / "qr.db"

HOST_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,62}[a-zA-Z0-9_])?\.)+[a-zA-Z]{2,63}$")

JOBS = queue.Queue()
STATE = {"queued": 0, "running": 0, "done": 0, "total": 0}
LOCK = threading.Lock()


def connect():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS results (
            id TEXT PRIMARY KEY, host TEXT, domain TEXT, port INTEGER, kind TEXT, assessed TEXT,
            status TEXT, score INTEGER, grade TEXT, result TEXT)""")


SCHEMES = {"mx": "mx", "smtp": "smtp", "smtps": "smtp", "ssh": "ssh", "sftp": "ssh",
           "https": "tls", "http": "tls", "tls": "tls"}
DEFAULT_PORT = {"tls": 443, "ssh": 22, "smtp": 587, "mx": 0}


def parse_hosts(blob):
    """Parse a pasted blob into (host, port, kind) endpoints.

    Kind comes from a scheme (sftp://, ssh://, smtp://, mx:) or is inferred from the port
    (22→ssh, 25/465/587→smtp), else TLS. 'mx:example.com' expands to the domain's mail servers.
    """
    seen, out = set(), []
    for raw in re.split(r"[\s,;]+", blob or ""):
        raw = raw.strip().lower()
        if not raw or raw.startswith("#"):
            continue
        kind, rest = None, raw
        m = re.match(r"^([a-z][a-z0-9+.\-]*)://(.+)$", raw)          # scheme://rest
        m2 = re.match(r"^(mx|smtp|ssh|sftp):([^/:][^/]*)$", raw)      # scheme:rest (e.g. mx:example.com)
        if m and m.group(1) in SCHEMES:
            kind, rest = SCHEMES[m.group(1)], m.group(2)
        elif m2 and not m2.group(2).split(":")[0].isdigit():
            kind, rest = SCHEMES[m2.group(1)], m2.group(2)
        rest = rest.split("/")[0]
        port = None
        if ":" in rest:
            rest, _, p = rest.partition(":")
            port = int(p) if p.isdigit() else None
        if kind is None:
            kind = "ssh" if port == 22 else "smtp" if port in (25, 465, 587) else "tls"
        port = port or DEFAULT_PORT[kind]
        if not HOST_RE.match(rest):
            continue
        key = (rest, 0 if kind == "mx" else port, kind)
        if key not in seen:
            seen.add(key)
            out.append((rest, port, kind))
    return out


def _add_jobs(jobs):
    with LOCK:
        STATE["total"] += len(jobs)
        STATE["queued"] += len(jobs)
    for job in jobs:
        JOBS.put(job)


def enqueue(hosts):
    _add_jobs([(h, p, k, None) for h, p, k in hosts])


def _store(result, port, kind):
    rid = f"{result['host']}:{port}:{kind}"
    with connect() as c:
        c.execute("REPLACE INTO results VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (rid, result["host"], result["domain"], port, kind, result.get("assessed", ""),
                   result["status"], result["score"], result["grade"], json.dumps(result)))


def worker():
    while True:
        host, port, kind, origin = JOBS.get()
        with LOCK:
            STATE["queued"] -= 1
            STATE["running"] += 1
        try:
            if kind == "mx":
                # fan out to each mail exchanger, grouped under the domain the user pasted
                children = [(mx, 25, "smtp", host) for mx in probe.mx_hosts(host)]
                if children:
                    _add_jobs(children)
            else:
                result = assess.assess_host(host, port, kind)
                if origin:
                    result["domain"] = origin
                _store(result, port, kind)
        except Exception as exc:  # noqa: BLE001 — never let one job kill the worker
            err = {"host": host, "port": port, "kind": kind, "domain": origin or assess.registrable_domain(host),
                   "status": "error", "score": None, "grade": None, "findings": [], "summary": {}, "error": str(exc)}
            _store(err, port, kind)
        finally:
            with LOCK:
                STATE["running"] -= 1
                STATE["done"] += 1
            JOBS.task_done()


def all_results():
    with connect() as c:
        return [json.loads(r["result"]) for r in c.execute("SELECT result FROM results ORDER BY host")]


def portfolio():
    results = all_results()
    with LOCK:
        status = dict(STATE)
    return {"domains": assess.rollup(results), "hosts": len(results), "status": status}


def domain_detail(domain):
    results = [r for r in all_results() if r["domain"] == domain]
    roll = next((d for d in assess.rollup(results) if d["domain"] == domain), None)
    results.sort(key=lambda r: (r["score"] is None, r["score"] if r["score"] is not None else 0))
    return {"domain": domain, "rollup": roll, "hosts": results}


def csv_export():
    rows = ["host,domain,port,kind,grade,score,status,action_items,ready_items"]
    for r in all_results():
        s = r.get("summary", {})
        rows.append(f'{r["host"]},{r["domain"]},{r.get("port",443)},{r.get("kind","tls")},{r.get("grade") or ""},'
                    f'{r.get("score") if r.get("score") is not None else ""},{r.get("status","")},'
                    f'{s.get("action",0)},{s.get("ready",0)}')
    return "\n".join(rows) + "\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _host_ok(self):
        allowed = {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
        return self.headers.get("Host", "") in allowed

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_body(self, code, body, content_type):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if not self._host_ok():
            return self.send_json({"error": "bad host"}, 403)
        if self.path == "/api/assess":
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length) or b"{}")
            hosts = parse_hosts(payload.get("hosts", ""))
            if not hosts:
                return self.send_json({"error": "No valid hostnames found."}, 400)
            enqueue(hosts)
            labels = [f"{k}:{h}" if k == "mx" else (f"{h}:{p}" if p not in (443,) else h) for h, p, k in hosts]
            return self.send_json({"accepted": len(hosts), "hosts": labels})
        if self.path == "/api/clear":
            with connect() as c:
                c.execute("DELETE FROM results")
            with LOCK:
                STATE.update(queued=0, running=0, done=0, total=0)
            return self.send_json({"ok": True})
        return self.send_json({"error": "not found"}, 404)

    def do_GET(self):
        if not self._host_ok():
            return self.send_json({"error": "bad host"}, 403)
        path = self.path.split("?")[0]
        if path == "/api/portfolio":
            return self.send_json(portfolio())
        if path == "/api/domain":
            from urllib.parse import parse_qs, urlsplit
            d = parse_qs(urlsplit(self.path).query).get("d", [""])[0]
            return self.send_json(domain_detail(d))
        if path == "/api/all":
            return self.send_json({"hosts": all_results()})
        if path == "/api/export.csv":
            return self.send_body(200, csv_export().encode(), "text/csv; charset=utf-8")
        return self.serve_static(path)

    def serve_static(self, path):
        name = "index.html" if path == "/" else path.lstrip("/")
        target = (STATIC / name).resolve()
        if not str(target).startswith(str(STATIC)) or not target.is_file():
            return self.send_body(404, b"not found", "text/plain")
        types = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}
        ctype = types.get(target.suffix, "application/octet-stream")
        return self.send_body(200, target.read_bytes(), f"{ctype}; charset=utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8799)
    parser.add_argument("--workers", type=int, default=12)
    args = parser.parse_args()
    init_db()
    for _ in range(args.workers):
        threading.Thread(target=worker, daemon=True).start()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Quantum Readiness on http://127.0.0.1:{args.port}  ({args.workers} workers)")
    server.serve_forever()


if __name__ == "__main__":
    main()
