import time

import pytest
from fastapi.testclient import TestClient

import ai_triage
import demo
import main

GOOD = {"severity": "High", "mitre_technique": "T1071 - Application Layer Protocol", "confidence": 0.9, "summary": "Beaconing to a rare domain. Isolate the host."}


@pytest.fixture()
def client(monkeypatch):
    async def fake_triage(data):
        return dict(GOOD)
    monkeypatch.setattr(main, "triage_alert", fake_triage)
    monkeypatch.setattr(demo, "triage_alert", fake_triage)
    with TestClient(main.app) as c:        # the context manager runs startup/shutdown
        c.post("/api/demo/clear?confirm=true")
        yield c


def test_startup_seeds_sample_alerts_once(client):
    client.post("/api/demo/clear?confirm=true")
    assert client.get("/api/stats").json()["total"] == 0


def test_burst_creates_alerts_with_documentation_ips(client):
    assert client.post("/api/demo/burst?count=7").json() == {"created": 7}
    alerts = client.get("/api/alerts").json()
    assert len(alerts) == 7 and all(a["status"] == "New" for a in alerts)
    external = [a["source_ip"] for a in alerts if not a["source_ip"].startswith(("192.168.", "10."))]
    assert all(ip.startswith(("203.0.113.", "198.51.100.", "192.0.2.")) for ip in external)


def test_demo_loop_adds_and_triages_then_stops(client):
    status = client.post("/api/demo/start?interval=1&auto_triage=true").json()
    assert status["running"] is True
    time.sleep(2.4)
    stopped = client.post("/api/demo/stop").json()
    assert stopped["running"] is False and stopped["created"] >= 2
    alerts = client.get("/api/alerts").json()
    assert alerts and all(a["status"] == "Triaged" and a["severity"] == "High" for a in alerts)
    count = len(alerts)
    time.sleep(1.3)
    assert len(client.get("/api/alerts").json()) == count   # really stopped


def test_demo_start_twice_does_not_double_up(client):
    client.post("/api/demo/start?interval=30&auto_triage=false")
    client.post("/api/demo/start?interval=30&auto_triage=false")
    time.sleep(0.4)
    assert len(client.get("/api/alerts").json()) == 1
    client.post("/api/demo/stop")


def test_interval_is_validated(client):
    assert client.post("/api/demo/start?interval=0").status_code == 422
    assert client.post("/api/demo/start?interval=999").status_code == 422


def test_clear_needs_confirm(client):
    client.post("/api/demo/burst?count=3")
    assert client.post("/api/demo/clear").status_code == 400
    assert client.get("/api/stats").json()["total"] == 3
    assert client.post("/api/demo/clear?confirm=true").json() == {"deleted": 3}


def test_triage_one_and_all(client):
    client.post("/api/demo/burst?count=3")
    first = client.get("/api/alerts").json()[-1]["id"]
    triaged = client.post(f"/api/alerts/{first}/triage").json()
    assert triaged["status"] == "Triaged" and triaged["mitre_technique"].startswith("T1071")
    assert client.post("/api/alerts/triage-all").json() == {"triaged": 2, "failed": 0}
    assert client.get("/api/stats").json()["high"] == 3


def test_failed_triage_keeps_alert_new_and_invents_nothing(client, monkeypatch):
    async def broken(data):
        return {"failed": True, "summary": "AI triage failed: connection refused. Manual review required."}
    monkeypatch.setattr(main, "triage_alert", broken)
    client.post("/api/demo/burst?count=1")
    alert_id = client.get("/api/alerts").json()[0]["id"]
    out = client.post(f"/api/alerts/{alert_id}/triage").json()
    assert out["status"] == "New" and out["mitre_technique"] is None and "failed" in out["ai_analysis"]


def test_triage_unknown_alert_is_404(client):
    assert client.post("/api/alerts/99999/triage").status_code == 404


def test_normalize_cleans_messy_model_output():
    r = ai_triage.normalize_result({"severity": " high ", "mitre_technique": "T1110", "confidence": "1.7", "summary": ""})
    assert r["severity"] == "High" and r["confidence"] == 1.0 and r["summary"]
    assert ai_triage.normalize_result({"severity": "Critical|High|Medium|Low"})["severity"] == "Medium"
    assert ai_triage.normalize_result({"confidence": "n/a"})["confidence"] is None
    with pytest.raises(ValueError):
        ai_triage.normalize_result(["not", "a", "dict"])
