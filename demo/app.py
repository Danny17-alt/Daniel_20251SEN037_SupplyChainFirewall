# pkgShield demo homepage | Ishimwe Semuhungu Daniel | 20251SEN037 | Group tue
# Run:  pip install oracledb
#       $env:PKG_PW = "<daniel_admin password>"   (PowerShell)
#       python app.py        then open http://localhost:8000
import json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import oracledb

DSN = "localhost:1521/tue_20251sen037_daniel_pkg_db"
PAGE = Path(__file__).with_name("index.html")

def connect():
    return oracledb.connect(user="daniel_admin", password=os.environ["PKG_PW"], dsn=DSN)

def rows(cur, sql):
    cur.execute(sql)
    names = [c[0].lower() for c in cur.description]
    return [dict(zip(names, r)) for r in cur.fetchall()]

def state():
    with connect() as con, con.cursor() as cur:
        return {
            "projects": rows(cur, "SELECT project_id, project_code FROM build_project WHERE is_active='Y' ORDER BY project_code"),
            "counts": rows(cur, """SELECT (SELECT COUNT(*) FROM advisory) advisories,
                (SELECT COUNT(*) FROM software_package) packages,
                (SELECT COUNT(*) FROM decision WHERE verdict='BLOCKED') blocked,
                (SELECT COUNT(*) FROM security_alert) alerts FROM dual""")[0],
            "decisions": rows(cur, """SELECT r.requested_name name, r.requested_version version, d.verdict, d.risk_score score
                FROM decision d JOIN manifest_request r ON r.request_id=d.request_id
                ORDER BY d.decision_id DESC FETCH FIRST 8 ROWS ONLY"""),
            "alerts": rows(cur, """SELECT message, TO_CHAR(created_at,'HH24:MI:SS') at FROM security_alert
                ORDER BY alert_id DESC FETCH FIRST 6 ROWS ONLY"""),
            "audit": rows(cur, """SELECT table_name, operation, result, TO_CHAR(logged_at,'HH24:MI:SS') at
                FROM audit_log ORDER BY log_id DESC FETCH FIRST 8 ROWS ONLY"""),
            "example": rows(cur, """SELECT r.ecosystem, r.requested_name name, r.requested_version version
                FROM decision d JOIN manifest_request r ON r.request_id=d.request_id
                WHERE d.verdict='BLOCKED' FETCH FIRST 1 ROW ONLY"""),
        }

def check(q):
    # one connection per check, so the test date never leaks into another request
    with connect() as con, con.cursor() as cur:
        if q.get("monday"):
            cur.execute("BEGIN pkg_rules.g_test_date := DATE '2026-12-14'; END;")
        req, verdict = cur.var(int), cur.var(str)
        cur.callproc("pkg_shield.submit_request",
                     [int(q["project"]), q["ecosystem"], q["name"], q["version"], "web_demo", req])
        cur.callproc("pkg_shield.evaluate_request", [req.getvalue(), verdict])
        cur.execute("SELECT risk_score FROM decision WHERE request_id=:1 ORDER BY decision_id DESC", [req.getvalue()])
        score = cur.fetchone()[0]
        con.commit()
        return {"verdict": verdict.getvalue(), "score": score}

class Handler(BaseHTTPRequestHandler):
    def send(self, body, kind="application/json", code=200):
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def reply(self, fn):
        try:
            self.send(json.dumps(fn()).encode())
        except Exception as e:
            self.send(json.dumps({"error": str(e).split("\n")[0]}).encode(), code=400)

    def do_GET(self):
        if self.path == "/api/state":
            self.reply(state)
        else:
            self.send(PAGE.read_bytes(), "text/html")

    def do_POST(self):
        if self.headers.get("Content-Type") != "application/json":
            return self.send(b"{}", code=415)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.reply(lambda: check(json.loads(body)))

print("pkgShield demo on http://localhost:8000")
ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
