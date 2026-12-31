"""Orchestrator: validation, workflow state, tool logs and error handling."""
import time
from datetime import datetime, timezone
from . import agents

PIPELINE = [agents.log_analysis, agents.classification, agents.prioritisation, agents.report]

def validate(alert):
    if not isinstance(alert, dict):
        raise ValueError("alert must be an object")
    if alert.get("authorised") is not True or alert.get("simulated") is not True:
        raise PermissionError("only authorised, simulated alerts are processed")
    if not alert.get("id") or not str(alert.get("message", "")).strip():
        raise ValueError("id and message are required")
    for key in ("money_lost", "attempts"):
        if not isinstance(alert.get(key, 0), (int, float)):
            raise ValueError(f"{key} must be a number")

def run(alert, logs):
    state = {"alert": alert, "status": "RECEIVED", "history": ["RECEIVED"]}
    alert_id = alert.get("id", "?") if isinstance(alert, dict) else "?"

    def call(name, fn, arg):
        start, outcome = time.perf_counter(), "ok"
        try:
            return fn(arg)
        except Exception as e:
            outcome = f"error: {e}"
            raise
        finally:
            logs.append({"time": datetime.now(timezone.utc).isoformat(), "alert": alert_id,
                         "tool": name, "outcome": outcome,
                         "ms": round((time.perf_counter() - start) * 1000, 2)})

    state["call"] = call
    try:
        validate(alert)
        for agent in PIPELINE:
            agent(state)
            state["status"] = agent.__name__.upper() + "_DONE"
            state["history"].append(state["status"])
        state["status"] = "AWAITING_APPROVAL"
    except PermissionError as e:
        state.update(status="REJECTED", error=str(e))
    except Exception as e:  # one bad alert must not stop the batch
        state.update(status="FAILED", error=f"{type(e).__name__}: {e}")
    state["history"].append(state["status"])
    del state["call"]
    return state
