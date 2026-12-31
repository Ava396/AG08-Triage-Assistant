"""Four rule-based agents. Each reads the shared state and adds its own result."""
import re
from . import tools

# category: (base score, patterns, advice). English + Hinglish.
RULES = {
 "Digital arrest scam": (70, [r"digital arrest", r"\bcbi\b|police|customs|\btrai\b", r"parcel|drugs|money laundering|arrest", r"video call|skype"],
   ["Disconnect the call. Police do not arrest anyone over a video call.", "Do not transfer money for 'verification'.", "Tell a family member immediately."]),
 "UPI payment fraud": (55, [r"\bupi\b", r"collect request", r"enter (your )?(upi )?pin", r"refund|cashback|receive money|paise"],
   ["UPI PIN is never needed to receive money.", "Decline the collect request.", "If money left, call your bank now."]),
 "Fake KYC / phishing": (50, [r"\bkyc\b|\bpan\b", r"block(ed)?|suspend|band ho", r"\botp\b|password", r"click|link|update"],
   ["Do not click the link or share an OTP.", "Check through the official bank app.", "If details were entered, change password and inform bank."]),
 "Malicious APK": (65, [r"\.apk\b", r"install|download", r"e-?challan|wedding|invitation|electricity bill|pm ?kisan"],
   ["Do not install the file.", "If installed, disconnect internet and get the phone checked.", "Change banking passwords from another device."]),
 "Brute-force login": (55, [r"failed (password|login)", r"invalid user|multiple attempts", r"\b(root|admin)\b"],
   ["Analyst to review source IP and account.", "Recommend MFA and rate limiting (needs approval)."]),
}

def log_analysis(state):
    text = state["alert"]["message"]
    state["indicators"] = state["call"]("extract_indicators", tools.extract_indicators, text)
    state["intel_hits"] = state["call"]("lookup_intel", tools.lookup_intel, state["indicators"])

def classification(state):
    text = state["alert"]["message"].lower()
    scores = {name: [p for p in rule[1] if re.search(p, text)] for name, rule in RULES.items()}
    best = max(scores, key=lambda n: len(scores[n]))
    found = len(scores[best])
    # One weak match is not enough unless intel also flags the alert.
    if found < 2 and not (found and state["intel_hits"]):
        best, found = "Needs human review", 0
    state.update(category=best, matched=found,
                 confidence="High" if found >= 3 or (found and state["intel_hits"]) else "Medium" if found else "Low")

def prioritisation(state):
    base = RULES.get(state["category"], (35,))[0]
    loss = state["alert"].get("money_lost", 0)
    attempts = state["alert"].get("attempts", 0)
    reasons = [f"category base {base}", f"{state['matched']} pattern(s) +{state['matched']*5}"]
    score = base + state["matched"] * 5
    for applies, points, why in ((state["intel_hits"], 20, "threat-intel hit"),
                                 (loss > 0, 25, "money already lost"),
                                 (attempts >= 20, 15, "20+ attempts")):
        if applies:
            score += points
            reasons.append(f"{why} +{points}")
    score = min(score, 100)
    state.update(score=score, reasons=reasons,
                 priority="P1" if score >= 80 else "P2" if score >= 60 else "P3" if score >= 35 else "P4")

def report(state):
    a = state["alert"]
    advice = list(RULES[state["category"]][2]) if state["category"] in RULES else [
        "Do not treat this as safe. A human should check it."]
    if a.get("money_lost", 0) > 0:
        advice.insert(0, "URGENT (India): call 1930 and file at cybercrime.gov.in. Inform your bank.")
    state["report"] = "\n".join([
        f"## {a['id']}: {state['category']} [{state['priority']}, {state['score']}/100]",
        f"- Confidence: {state['confidence']}",
        f"- Evidence (redacted): {tools.redact(a['message'])}",
        f"- Threat intel: {'; '.join(state['intel_hits']) or 'no match (does not mean safe)'}",
        f"- Why this priority: {', '.join(state['reasons'])}",
        "- Recommended steps (draft, no action was performed):",
        *[f"  - {s}" for s in advice],
        "- Status: Pending analyst approval", ""])
