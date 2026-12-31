import json, sys
from pathlib import Path
from triage.workflow import run

ROOT = Path(__file__).parent

def main():
    logs = []
    if "--check" in sys.argv:  # public mode: paste a suspicious message
        msg = input("Suspicious message paste karein (practice/demo only): ")
        lost = input("Kya paise kat gaye? (y/n): ").strip().lower() == "y"
        alerts = [{"id": "USER-1", "authorised": True, "simulated": True,
                   "message": msg, "money_lost": int(lost)}]
    else:
        try:
            alerts = json.loads((ROOT / "data/alerts.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            sys.exit(f"Cannot load alerts: {e}")

    results = [run(a, logs) for a in alerts]
    ok = sorted((r for r in results if r["status"] == "AWAITING_APPROVAL"), key=lambda r: -r["score"])
    for r in ok:
        print(r["report"])
    for r in results:
        if r not in ok:
            aid = r["alert"].get("id", "?") if isinstance(r["alert"], dict) else "?"
            print(f"{aid}: {r['status']} - {r['error']}")

    out = ROOT / "output"
    out.mkdir(exist_ok=True)
    (out / "report.md").write_text("# Incident triage report\n\n" + "\n".join(r["report"] for r in ok), encoding="utf-8")
    (out / "tool_logs.json").write_text(json.dumps(logs, indent=2), encoding="utf-8")
    (out / "state.json").write_text(json.dumps(
        [{k: r.get(k) for k in ("status", "history", "category", "priority", "error")} for r in results], indent=2), encoding="utf-8")
    print(f"\nSaved report, tool logs and state in {out}")

if __name__ == "__main__":
    main()
