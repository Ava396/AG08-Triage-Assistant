"""Read-only tools. None of them opens a link, blocks an IP or changes a system."""
import json, re
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"

def redact(text):
    """Mask OTPs, phone, card, account numbers and e-mail names before storing."""
    text = re.sub(r"[\w.+-]+@([\w-]+\.\w+)", r"***@\1", text)
    return re.sub(r"(?<![\d.])\d{4,18}(?![\d.])", "[REDACTED]", text)

def extract_indicators(text):
    """Tool 1: log/message parser."""
    urls = re.findall(r"(?:https?://|www\.)[^\s\"'<>]+", text, re.I)
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    return {"urls": [u.rstrip(".,)") for u in urls], "ips": ips,
            "apks": re.findall(r"[\w-]+\.apk\b", text, re.I)}

def lookup_intel(indicators):
    """Tool 2: offline (simulated) threat-intelligence lookup."""
    intel = json.loads((DATA / "intel.json").read_text(encoding="utf-8"))
    hits = []
    for url in indicators["urls"]:
        host = re.sub(r"^https?://", "", url.lower()).split("/")[0]
        if host in intel["domains"]:
            hits.append(f"{host}: {intel['domains'][host]}")
    hits += [f"{ip}: {intel['ips'][ip]}" for ip in indicators["ips"] if ip in intel["ips"]]
    return hits
