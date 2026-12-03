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
            host TEXT PRIMARY KEY, domain TEXT, port INTEGER, assessed TEXT,
            status TEXT, score INTEGER, grade TEXT, result TEXT)""")


def parse_hosts(blob):
    """Accept a pasted blob: hostnames one per line/comma/space, optional :port, scheme/path stripped."""
    tokens = re.split(r"[\s,;]+", blob or "")
    seen, hosts = set(), []
    for tok in tokens:
        tok = tok.strip().lower()
        if not tok or tok.startswith("#"):
            continue
        tok = re.sub(r"^[a-z]+://", "", tok)          # strip scheme
        tok = tok.split("/")[0]                        # strip path
        port = 443
        if ":" in tok:
            tok, _, p = tok.partition(":")
            port = int(p) if p.isdigit() else 443
        if HOST_RE.match(tok) and (tok, port) not in seen:
            seen.add((tok, port))
            hosts.append((tok, port))
    return hosts


def enqueue(hosts):
    with LOCK:
        STATE["total"] += len(hosts)
        STATE["queued"] += len(hosts)
    for host, port in hosts:
        JOBS.put((host, port))


def worker():
    while True:
        host, port = JOBS.get()
        with LOCK:
            STATE["queued"] -= 1
            STATE["running"] += 1
        try:
            result = assess.assess_host(host, port)
            with connect() as c:
                c.execute("REPLACE INTO results VALUES (?,?,?,?,?,?,?,?)",
                          (result["host"], result["domain"], port, result["assessed"],
                           result["status"], result["score"], result["grade"], json.dumps(result)))
        except Exception as exc:  # noqa: BLE001 — never let one host kill the worker
            with connect() as c:
                err = {"host": host, "port": port, "domain": assess.registrable_domain(host),
                       "status": "error", "score": None, "grade": None, "findings": [],
                       "summary": {}, "error": str(exc)}
                c.execute("REPLACE INTO results VALUES (?,?,?,?,?,?,?,?)",
                          (host, err["domain"], port, "", "error", None, None, json.dumps(err)))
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
    rows = ["host,domain,port,grade,score,status,action_items,ready_items"]
    for r in all_results():
        s = r.get("summary", {})
        rows.append(f'{r["host"]},{r["domain"]},{r.get("port",443)},{r.get("grade") or ""},'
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
            return self.send_json({"accepted": len(hosts), "hosts": [h for h, _ in hosts]})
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
