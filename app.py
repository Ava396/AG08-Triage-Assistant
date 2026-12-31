"""Backend: python app.py, then open http://127.0.0.1:8000"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from triage.tools import redact
from triage.workflow import run

ROOT = Path(__file__).parent
CASES, LOGS = {}, []   # in memory; cleared on restart

def add(alert):
    r = run(alert, LOGS)
    case_id = f"C{len(CASES) + 1}"
    CASES[case_id] = {"case": case_id, **{k: r.get(k) for k in
        ("status", "history", "category", "priority", "score", "report", "error")}}

class Handler(BaseHTTPRequestHandler):
    def send(self, code, body, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def snapshot(self):
        cases = sorted(CASES.values(), key=lambda c: -(c["score"] or -1))
        self.send(200, {"cases": cases, "logs": LOGS[-30:]})

    def do_GET(self):
        if self.path == "/":
            self.send(200, (ROOT / "web/index.html").read_bytes(), "text/html")
        elif self.path == "/api/cases":
            self.snapshot()
        else:
            self.send(404, {"error": "not found"})

    def do_POST(self):
        try:
            # JSON only, so other websites cannot post to this local server
            if self.headers.get("Content-Type") != "application/json":
                raise ValueError("JSON required")
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 5000:
                raise ValueError("request is empty or too large")
            body = json.loads(self.rfile.read(size))
            if self.path == "/api/triage":
                message = str(body.get("message", "")).strip()
                if not message:
                    raise ValueError("Message likhiye")
                add({"id": f"WEB-{len(CASES) + 1}", "authorised": True, "simulated": True,
                     "message": message, "money_lost": 1 if body.get("lost") else 0})
            elif self.path == "/api/demo":
                for alert in json.loads((ROOT / "data/alerts.json").read_text(encoding="utf-8")):
                    add(alert)
            elif self.path == "/api/approve":
                case = CASES.get(body.get("case"))
                if not case or case["status"] != "AWAITING_APPROVAL":
                    raise ValueError("case cannot be approved")
                case["status"] = "APPROVED"
                case["history"].append("APPROVED")
                case["report"] = case["report"].replace("Pending analyst approval", "Approved by analyst")
            else:
                return self.send(404, {"error": "not found"})
            self.snapshot()
        except (ValueError, AttributeError, TypeError, OSError) as e:
            self.send(400, {"error": redact(str(e))})

if __name__ == "__main__":
    print("Open http://127.0.0.1:8000  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
