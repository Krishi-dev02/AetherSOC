"""Real log ingestion for AetherSOC.

Sources: Suricata EVE JSON, Wazuh alerts.json, and plain syslog.
Each can arrive three ways: an HTTP POST, a file that is tailed, or (syslog) a UDP listener.
Log text is attacker-controlled, so everything is cleaned and length-limited before it is stored.
"""
import asyncio
import hashlib
import json
import os
import re
import time

from database import SessionLocal
from models import Alert

MAX_RAW = 500
MAX_FIELD = 200
DEDUPE_SECONDS = 60
IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

_seen: dict = {}
stats = {"ingested": 0, "duplicates": 0, "ignored": 0, "errors": 0}


def _clip(value, limit=MAX_FIELD) -> str:
    return CONTROL.sub("", str(value if value is not None else "")).strip()[:limit]


def _fields(src, dst, signature, category, raw) -> dict:
    return {"source_ip": _clip(src) or "unknown", "dest_ip": _clip(dst) or "unknown",
            "signature": _clip(signature) or "Unnamed alert", "category": _clip(category) or "Unknown", "raw": _clip(raw, MAX_RAW)}


# ---------- parsers: each returns a dict of Alert fields, or None to ignore ----------
def parse_suricata(event):
    if not isinstance(event, dict) or event.get("event_type") != "alert":
        return None
    a = event.get("alert") or {}
    parts = [f"{event.get('proto', '')} {event.get('src_ip')}:{event.get('src_port')} -> {event.get('dest_ip')}:{event.get('dest_port')}".strip(),
             f"action={a.get('action')}", f"suricata_severity={a.get('severity')}"]
    http = event.get("http") or {}
    if http.get("hostname") or http.get("url"):
        parts.append(f"http={http.get('hostname', '')}{http.get('url', '')}")
    return _fields(event.get("src_ip"), event.get("dest_ip"), a.get("signature") or "Suricata alert", a.get("category") or "Suricata", " ".join(parts))


def parse_wazuh(event):
    if not isinstance(event, dict):
        return None
    rule = event.get("rule") or {}
    if not rule.get("description"):
        return None
    data, agent, groups = event.get("data") or {}, event.get("agent") or {}, rule.get("groups") or []
    raw = f"level={rule.get('level')} agent={agent.get('name')} " + str(event.get("full_log") or json.dumps(data))
    return _fields(data.get("srcip") or agent.get("ip"), data.get("dstip") or agent.get("name"),
                   f"Wazuh: {rule['description']}", groups[0] if groups else "Wazuh", raw)


_SYSLOG_CATEGORIES = [
    (re.compile(r"failed password|authentication failure|invalid user", re.I), "Credential Access"),
    (re.compile(r"\bsudo\b|COMMAND=|\bsu\[", re.I), "Privilege Escalation"),
    (re.compile(r"UFW BLOCK|denied|dropped|blocked", re.I), "Policy"),
    (re.compile(r"TLS|handshake|certificate", re.I), "Network"),
]


def parse_syslog(line):
    if not isinstance(line, str) or not line.strip():
        return None
    line, severity = line.strip(), None
    m = re.match(r"<(\d{1,3})>(.*)", line)
    if m:
        severity, line = int(m.group(1)) & 7, m.group(2)
    line = re.sub(r"^\d\s", "", line)                                        # RFC 5424 version number
    line = re.sub(r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+", "", line)  # timestamp
    host, _, rest = line.partition(" ")
    pm = re.match(r"([\w./-]+)(?:\[\d+\])?:\s*(.*)", rest)
    program, message = (pm.group(1), pm.group(2)) if pm else ("syslog", rest)
    ips = IPV4.findall(line)
    category = next((c for rx, c in _SYSLOG_CATEGORIES if rx.search(message)), "Syslog")
    raw = f"host={host} program={program}" + (f" syslog_severity={severity}" if severity is not None else "") + f" msg={message}"
    return _fields(ips[0] if ips else host, ips[1] if len(ips) > 1 else host, f"Syslog {program}: {message[:80]}", category, raw)


# ---------- storing ----------
def store(fields: dict) -> bool:
    """Save one alert. Returns False for a repeat of the same alert within DEDUPE_SECONDS."""
    key = hashlib.sha1("|".join(fields.values()).encode()).hexdigest()
    now = time.monotonic()
    if now - _seen.get(key, -1e9) < DEDUPE_SECONDS:
        stats["duplicates"] += 1
        return False
    _seen[key] = now
    if len(_seen) > 5000:
        for k in sorted(_seen, key=_seen.get)[:2500]:
            del _seen[k]
    db = SessionLocal()
    try:
        db.add(Alert(**fields, severity="Unknown", status="New"))
        db.commit()
    finally:
        db.close()
    stats["ingested"] += 1
    return True


def ingest_events(parser, items) -> dict:
    created = duplicates = ignored = 0
    for item in items:
        try:
            fields = parser(item)
        except Exception:
            fields = None
        if not fields:
            ignored += 1
            stats["ignored"] += 1
        elif store(fields):
            created += 1
        else:
            duplicates += 1
    return {"received": len(items), "created": created, "duplicates": duplicates, "ignored": ignored}


# ---------- background sources ----------
async def tail_json_file(path, parser, from_start=False, poll=1.0):
    """Follow a log file (like tail -f). Only new lines are read unless from_start is true."""
    pos, inode, initial = 0, None, True
    existed = os.path.exists(path)
    while True:
        try:
            st = os.stat(path)
            if inode != st.st_ino or st.st_size < pos:        # first sight, rotated or truncated
                pos = st.st_size if (initial and existed and not from_start) else 0
                inode = st.st_ino
            initial = False
            if st.st_size > pos:
                with open(path, "rb") as f:
                    f.seek(pos)
                    data = f.read(1_000_000)
                end = data.rfind(b"\n")
                if end >= 0:
                    for raw_line in data[:end].splitlines():
                        try:
                            ingest_events(parser, [json.loads(raw_line)])
                        except ValueError:
                            stats["errors"] += 1
                    pos += end + 1
                elif len(data) >= 1_000_000:
                    pos += len(data)                          # skip an absurdly long line
        except FileNotFoundError:
            inode = None
        except Exception as e:
            stats["errors"] += 1
            print(f"[ingest] tail error on {path}: {e}")
        await asyncio.sleep(poll)


class SyslogProtocol(asyncio.DatagramProtocol):
    def datagram_received(self, data, addr):
        ingest_events(parse_syslog, data.decode("utf-8", "replace").splitlines()[:50])


class IngestManager:
    """Starts the file tailers and the syslog UDP listener that are switched on by environment variables."""

    def __init__(self):
        self.tasks, self.transport, self.sources = [], None, []

    async def start(self):
        self.sources = []
        poll = float(os.getenv("AETHERSOC_TAIL_POLL", "1.0"))
        from_start = os.getenv("AETHERSOC_TAIL_FROM_START", "").lower() in ("1", "true", "yes")
        for env_name, parser, label in (("AETHERSOC_SURICATA_EVE", parse_suricata, "suricata"), ("AETHERSOC_WAZUH_ALERTS", parse_wazuh, "wazuh")):
            path = os.getenv(env_name)
            if path:
                self.tasks.append(asyncio.create_task(tail_json_file(path, parser, from_start, poll)))
                self.sources.append({"type": label, "mode": "file", "path": path})
        port = os.getenv("AETHERSOC_SYSLOG_PORT")
        if port:
            host = os.getenv("AETHERSOC_SYSLOG_HOST", "127.0.0.1")
            try:
                self.transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(SyslogProtocol, local_addr=(host, int(port)))
                self.sources.append({"type": "syslog", "mode": "udp", "listen": f"{host}:{port}"})
            except (OSError, NotImplementedError) as e:
                self.sources.append({"type": "syslog", "mode": "udp", "error": str(e)})

    async def stop(self):
        for t in self.tasks:
            t.cancel()
        for t in self.tasks:
            try:
                await t
            except asyncio.CancelledError:
                pass
        self.tasks = []
        if self.transport:
            self.transport.close()
            self.transport = None

    def status(self) -> dict:
        return {"sources": self.sources, **stats}
