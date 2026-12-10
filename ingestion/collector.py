"""AetherSOC collector: tails real logs and feeds them to the AetherSOC API.

Sources (each optional, enabled when configured):
  * Suricata EVE JSON file   (SURICATA_EVE)
  * Wazuh alerts.json file   (WAZUH_ALERTS)
  * Syslog over UDP          (SYSLOG_PORT)

It talks only to your local AetherSOC backend (POST /api/alerts), so no data
leaves your machine. To adapt to your Alert model, it reads the backend's
/openapi.json at startup and fills whatever fields POST /api/alerts accepts.
"""

import hashlib
import os
import socket
import threading
import time
from collections import deque

import requests

from parsers import parse_suricata_eve, parse_syslog, parse_wazuh

API = os.getenv("AETHERSOC_API", "http://localhost:8000").rstrip("/")
SURICATA_EVE = os.getenv("SURICATA_EVE", "")
WAZUH_ALERTS = os.getenv("WAZUH_ALERTS", "")
SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", "0") or 0)
AUTO_TRIAGE = os.getenv("AUTO_TRIAGE", "false").lower() == "true"
TRIAGE_INTERVAL = int(os.getenv("TRIAGE_INTERVAL", "30"))
TAIL_FROM_START = os.getenv("TAIL_FROM_START", "false").lower() == "true"

# Which keys in our common event map to which API field names.
ALIASES = {
    "title": ["title", "name", "summary", "alert_name", "rule", "signature"],
    "description": ["description", "details", "message", "text", "summary"],
    "source": ["source", "sensor", "origin", "log_source"],
    "source_ip": ["source_ip", "src_ip", "src", "ip", "ip_address", "source_address"],
    "destination_ip": ["destination_ip", "dest_ip", "dst_ip", "dst", "destination", "target_ip"],
    "severity_hint": ["severity"],
    "timestamp": ["timestamp", "time", "created_at", "event_time"],
    "raw_log": ["raw_log", "raw", "log", "payload", "raw_data"],
}

_seen = deque(maxlen=5000)  # fingerprints of recent alerts (dedupe)
_seen_set = set()
_lock = threading.Lock()
_schema = {"props": None, "required": set()}


def log(msg):
    print(f"[collector] {msg}", flush=True)


def load_schema():
    """Find out which fields POST /api/alerts accepts."""
    for attempt in range(30):
        try:
            spec = requests.get(f"{API}/openapi.json", timeout=5).json()
            body = (spec["paths"]["/api/alerts"]["post"]["requestBody"]
                    ["content"]["application/json"]["schema"])
            if "$ref" in body:
                name = body["$ref"].split("/")[-1]
                body = spec["components"]["schemas"][name]
            _schema["props"] = set(body.get("properties", {}).keys())
            _schema["required"] = set(body.get("required", []))
            log(f"API fields: {sorted(_schema['props'])} (required: {sorted(_schema['required'])})")
            return
        except Exception as exc:  # backend may still be starting
            log(f"waiting for backend ({exc.__class__.__name__}), retry {attempt + 1}/30")
            time.sleep(2)
    raise SystemExit("Could not read the AetherSOC API schema. Is the backend running?")


def to_payload(event):
    props, required = _schema["props"], _schema["required"]
    payload = {}
    for key, value in event.items():
        if value is None:
            continue
        for alias in ALIASES.get(key, [key]):
            if alias in props:
                # Let the local LLM decide severity unless the API demands one.
                if key == "severity_hint" and alias not in required:
                    break
                payload[alias] = value
                break
    # Fill any required string fields we could not map, so the POST never 422s.
    for field in required:
        payload.setdefault(field, "unknown")
    return payload


def fingerprint(event):
    basis = "|".join(str(event.get(k)) for k in ("title", "source_ip", "destination_ip", "timestamp", "source"))
    return hashlib.sha1(basis.encode()).hexdigest()


def submit(event):
    if event is None:
        return
    fp = fingerprint(event)
    with _lock:
        if fp in _seen_set:
            return
        if len(_seen) == _seen.maxlen:
            _seen_set.discard(_seen[0])
        _seen.append(fp)
        _seen_set.add(fp)
    try:
        r = requests.post(f"{API}/api/alerts", json=to_payload(event), timeout=10)
        if r.status_code >= 400:
            log(f"API rejected alert ({r.status_code}): {r.text[:200]}")
        else:
            log(f"ingested [{event['source']}] {event['title'][:80]}")
    except requests.RequestException as exc:
        log(f"could not reach API: {exc}")


def tail_file(path, parser):
    """Follow a log file like `tail -F` (handles rotation/truncation)."""
    while not os.path.exists(path):
        log(f"waiting for {path} ...")
        time.sleep(5)
    log(f"tailing {path}")
    f = open(path, "r", errors="replace")
    if not TAIL_FROM_START:
        f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    while True:
        line = f.readline()
        if line:
            submit(parser(line))
            continue
        time.sleep(1)
        try:
            st = os.stat(path)
            if st.st_ino != inode or st.st_size < f.tell():
                f.close()
                f = open(path, "r", errors="replace")
                inode = os.fstat(f.fileno()).st_ino
                log(f"reopened {path} (rotated)")
        except FileNotFoundError:
            pass


def syslog_listener(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    log(f"listening for syslog on UDP {port}")
    while True:
        data, _addr = sock.recvfrom(8192)
        for line in data.decode("utf-8", errors="replace").splitlines():
            submit(parse_syslog(line))


def auto_triage_loop():
    log(f"auto-triage every {TRIAGE_INTERVAL}s")
    while True:
        time.sleep(TRIAGE_INTERVAL)
        try:
            requests.post(f"{API}/api/alerts/triage-all", timeout=600)
        except requests.RequestException as exc:
            log(f"auto-triage failed: {exc}")


def main():
    load_schema()
    workers = []
    if SURICATA_EVE:
        workers.append(threading.Thread(target=tail_file, args=(SURICATA_EVE, parse_suricata_eve), daemon=True))
    if WAZUH_ALERTS:
        workers.append(threading.Thread(target=tail_file, args=(WAZUH_ALERTS, parse_wazuh), daemon=True))
    if SYSLOG_PORT:
        workers.append(threading.Thread(target=syslog_listener, args=(SYSLOG_PORT,), daemon=True))
    if AUTO_TRIAGE:
        workers.append(threading.Thread(target=auto_triage_loop, daemon=True))
    if not workers:
        raise SystemExit("Nothing to do: set SURICATA_EVE, WAZUH_ALERTS and/or SYSLOG_PORT.")
    for w in workers:
        w.start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
