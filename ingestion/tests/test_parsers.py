import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from parsers import parse_suricata_eve, parse_syslog, parse_wazuh  # noqa: E402


def test_suricata_alert_parsed():
    line = json.dumps({
        "timestamp": "2026-12-10T21:00:00.000000+0530",
        "event_type": "alert",
        "src_ip": "203.0.113.10", "src_port": 4444,
        "dest_ip": "198.51.100.5", "dest_port": 22, "proto": "TCP",
        "alert": {"signature": "ET SCAN SSH BruteForce", "category": "Attempted Admin", "severity": 1},
    })
    ev = parse_suricata_eve(line)
    assert ev["title"] == "ET SCAN SSH BruteForce"
    assert ev["source_ip"] == "203.0.113.10"
    assert ev["severity_hint"] == "High"
    assert ev["source"] == "suricata"


def test_suricata_non_alert_skipped():
    assert parse_suricata_eve(json.dumps({"event_type": "dns"})) is None
    assert parse_suricata_eve("not json") is None


def test_wazuh_level_maps_to_severity():
    line = json.dumps({
        "timestamp": "2026-12-10T21:00:00Z",
        "rule": {"id": "5710", "level": 10, "description": "sshd: attempt to login using a non-existent user"},
        "agent": {"name": "web-01"},
        "data": {"srcip": "203.0.113.20"},
        "full_log": "Failed password for invalid user admin",
    })
    ev = parse_wazuh(line)
    assert ev["severity_hint"] == "High"
    assert ev["source_ip"] == "203.0.113.20"
    assert "web-01" in ev["description"]


def test_syslog_failed_password_is_alert():
    line = "<38>Dec 10 21:12:01 web-01 sshd[812]: Failed password for root from 203.0.113.7 port 51234 ssh2"
    ev = parse_syslog(line)
    assert ev is not None
    assert ev["source_ip"] == "203.0.113.7"
    assert ev["severity_hint"] == "High"


def test_syslog_noise_is_dropped():
    assert parse_syslog("<30>Dec 10 21:12:01 web-01 cron[1]: job finished") is None
    assert parse_syslog("") is None
