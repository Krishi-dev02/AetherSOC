"""Parsers that turn raw log lines into one common "event" shape.

Every parser returns a dict like:
    {
      "title": str, "description": str, "source": str,
      "source_ip": str | None, "destination_ip": str | None,
      "severity_hint": "Critical" | "High" | "Medium" | "Low" | None,
      "timestamp": str | None, "raw_log": str,
    }
or None if the line should be skipped (not an alert, junk, etc.).
"""

import json
import re

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SYSLOG_PRI_RE = re.compile(r"^<(\d{1,3})>")
# RFC3164: "Dec 10 21:12:01 host app[123]: message"
RFC3164_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<app>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
# RFC5424: "1 2026-12-10T21:12:01Z host app procid msgid - message"
RFC5424_RE = re.compile(
    r"^\d\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+\S+\s+\S+\s+(?:-|\[.*?\])\s*(?P<msg>.*)$"
)

# Syslog severity (0-7) -> our scale
SYSLOG_SEV = {0: "Critical", 1: "Critical", 2: "Critical", 3: "High",
              4: "Medium", 5: "Low", 6: "Low", 7: "Low"}

# Messages worth turning into alerts. Plain informational syslog is dropped
# so the local LLM is not flooded with noise.
INTERESTING = [
    (re.compile(r"failed password|authentication failure|invalid user", re.I),
     "Failed login attempt", "High"),
    (re.compile(r"accepted (password|publickey) .* root", re.I),
     "Root login accepted", "High"),
    (re.compile(r"sudo:.*(incorrect password|not in the sudoers)", re.I),
     "Suspicious sudo activity", "Medium"),
    (re.compile(r"segfault|kernel panic|out of memory", re.I),
     "System stability issue", "Medium"),
    (re.compile(r"port scan|portscan|denied|blocked|drop", re.I),
     "Firewall blocked traffic", "Medium"),
    (re.compile(r"malware|ransom|trojan|virus", re.I),
     "Possible malware activity", "Critical"),
]


def _ips(text):
    return IP_RE.findall(text or "")


def parse_syslog(line):
    line = (line or "").strip()
    if not line:
        return None

    sev_hint = None
    m = SYSLOG_PRI_RE.match(line)
    body = line
    if m:
        pri = int(m.group(1))
        sev_hint = SYSLOG_SEV.get(pri % 8)
        body = line[m.end():]

    ts = host = app = None
    msg = body
    for rx in (RFC5424_RE, RFC3164_RE):
        mm = rx.match(body)
        if mm:
            ts, host, app, msg = mm["ts"], mm["host"], mm["app"], mm["msg"]
            break

    title = None
    for rx, name, hint in INTERESTING:
        if rx.search(msg):
            title, sev_hint = name, hint
            break
    if title is None:
        return None  # not interesting enough to triage

    ips = _ips(msg)
    return {
        "title": f"{title} on {host}" if host else title,
        "description": msg[:500],
        "source": f"syslog:{app}" if app else "syslog",
        "source_ip": ips[0] if ips else None,
        "destination_ip": ips[1] if len(ips) > 1 else None,
        "severity_hint": sev_hint,
        "timestamp": ts,
        "raw_log": line[:2000],
    }


def parse_suricata_eve(line):
    """Suricata EVE JSON. Only 'alert' events become alerts."""
    try:
        e = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(e, dict) or e.get("event_type") != "alert":
        return None

    a = e.get("alert", {})
    # Suricata severity: 1 = most severe
    sev = {1: "High", 2: "Medium", 3: "Low"}.get(a.get("severity"), "Medium")
    proto = e.get("proto", "")
    return {
        "title": a.get("signature", "Suricata alert"),
        "description": (
            f"{a.get('category', 'Unknown category')} | {proto} "
            f"{e.get('src_ip')}:{e.get('src_port')} -> "
            f"{e.get('dest_ip')}:{e.get('dest_port')}"
        ),
        "source": "suricata",
        "source_ip": e.get("src_ip"),
        "destination_ip": e.get("dest_ip"),
        "severity_hint": sev,
        "timestamp": e.get("timestamp"),
        "raw_log": line.strip()[:2000],
    }


def parse_wazuh(line):
    """Wazuh alerts.json (one JSON object per line)."""
    try:
        e = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(e, dict) or "rule" not in e:
        return None

    rule = e["rule"]
    level = int(rule.get("level", 0) or 0)
    if level >= 12:
        sev = "Critical"
    elif level >= 7:
        sev = "High"
    elif level >= 4:
        sev = "Medium"
    else:
        sev = "Low"

    data = e.get("data", {}) or {}
    agent = (e.get("agent") or {}).get("name", "unknown-agent")
    src_ip = data.get("srcip") or (_ips(e.get("full_log", "")) or [None])[0]
    mitre = (rule.get("mitre") or {}).get("id")
    desc = f"Agent {agent}, rule {rule.get('id')} (level {level})"
    if mitre:
        desc += f", MITRE hint: {', '.join(mitre)}"
    return {
        "title": rule.get("description", "Wazuh alert"),
        "description": desc + " | " + (e.get("full_log", "") or "")[:300],
        "source": "wazuh",
        "source_ip": src_ip,
        "destination_ip": data.get("dstip"),
        "severity_hint": sev,
        "timestamp": e.get("timestamp"),
        "raw_log": line.strip()[:2000],
    }
