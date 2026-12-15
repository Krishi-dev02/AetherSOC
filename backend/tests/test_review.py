import pytest
from fastapi.testclient import TestClient

import main
import review

VERDICT = {"severity": "High", "mitre_technique": "T1071 - Application Layer Protocol", "confidence": 0.9, "summary": "Beaconing to a rare domain. Isolate the host."}


@pytest.fixture()
def client(monkeypatch):
    calls = []

    async def fake(data):
        calls.append(data["signature"])
        return dict(VERDICT)
    monkeypatch.setattr(review, "triage_alert", fake)
    monkeypatch.setattr(main, "triage_alert", fake)
    with TestClient(main.app) as c:
        c.post("/api/demo/clear?confirm=true")
        c.calls = calls
        yield c


def add(c, sig="ET TEST", raw="raw log", triage=False):
    a = c.post("/api/alerts", json={"source_ip": "203.0.113.5", "dest_ip": "192.168.1.10", "signature": sig, "category": "Malware", "raw": raw}).json()
    if triage:
        c.post(f"/api/alerts/{a['id']}/triage")
        c.calls.clear()
    return a["id"]


def test_next_hides_every_part_of_llamas_verdict(client):
    add(client, triage=True)
    a = client.get("/api/review/next").json()
    assert set(a) == {"id", "timestamp", "source_ip", "dest_ip", "signature", "category", "raw"}
    assert "High" not in str(a) and "T1071" not in str(a) and "Beaconing" not in str(a)


def test_next_with_nothing_to_review_is_404(client):
    assert client.get("/api/review/next").status_code == 404


def test_untriaged_alert_is_triaged_only_after_the_guess(client):
    a = add(client, "ET UNTRIAGED")
    assert client.calls == []                                           # nothing asked of Llama yet
    r = client.post(f"/api/review/{a}", json={"severity": "High", "note": "beacon-like"}).json()
    assert client.calls == ["ET UNTRIAGED"] and r["agree"] is True and r["gap"] == 0 and r["llama_severity"] == "High"
    assert r["mitre_technique"].startswith("T1071") and r["confidence"] == 0.9 and "agree" in r["verdict"]


def test_already_triaged_alert_does_not_call_llama_again(client):
    a = add(client, triage=True)
    r = client.post(f"/api/review/{a}", json={"severity": "Low"}).json()
    assert client.calls == [] and r["agree"] is False and r["gap"] == -2 and "lower" in r["verdict"]


def test_rating_higher_than_llama(client):
    a = add(client)
    r = client.post(f"/api/review/{a}", json={"severity": "Critical"}).json()
    assert r["gap"] == 1 and "higher" in r["verdict"]


def test_reviewed_alerts_are_not_served_again_and_cannot_be_reviewed_twice(client):
    a = add(client)
    client.post(f"/api/review/{a}", json={"severity": "High"})
    assert client.get("/api/review/next").status_code == 404
    assert client.post(f"/api/review/{a}", json={"severity": "High"}).status_code == 409


def test_validation(client):
    a = add(client)
    assert client.post(f"/api/review/{a}", json={"severity": "Unknown"}).status_code == 422
    assert client.post(f"/api/review/{a}", json={"severity": "Bogus"}).status_code == 422
    assert client.post(f"/api/review/{a}", json={"severity": "High", "note": "x" * 301}).status_code == 422
    assert client.post("/api/review/99999", json={"severity": "High"}).status_code == 404


def test_failed_triage_does_not_save_the_answer(client, monkeypatch):
    async def broken(data):
        return {"failed": True, "summary": "AI triage failed"}
    monkeypatch.setattr(review, "triage_alert", broken)
    a = add(client)
    r = client.post(f"/api/review/{a}", json={"severity": "High"})
    assert r.status_code == 503 and "not saved" in r.json()["detail"]
    assert client.get("/api/review/next").json()["id"] == a             # still available to review
    assert client.get("/api/review/stats").json()["reviewed"] == 0


def test_stats_and_matrix(client):
    for guess in ("High", "High", "Low", "Critical"):                   # Llama says High for all of them
        client.post(f"/api/review/{add(client)}", json={"severity": guess})
    s = client.get("/api/review/stats").json()
    assert s["reviewed"] == 4 and s["agree"] == 2 and s["agreement_rate"] == 0.5
    assert s["analyst_rated_higher"] == 1 and s["analyst_rated_lower"] == 1
    assert s["matrix"]["High"]["High"] == 2 and s["matrix"]["Low"]["High"] == 1 and s["matrix"]["Critical"]["High"] == 1


def test_stats_with_no_reviews(client):
    s = client.get("/api/review/stats").json()
    assert s["reviewed"] == 0 and s["agreement_rate"] is None


def test_learning_log_lists_only_disagreements_with_your_note(client):
    client.post(f"/api/review/{add(client, 'ET AGREE')}", json={"severity": "High"})
    client.post(f"/api/review/{add(client, 'ET DIFFER', raw='the raw evidence')}", json={"severity": "Low", "note": "looked like a normal scan"})
    log = client.get("/api/review/disagreements").json()
    assert len(log) == 1
    e = log[0]
    assert e["signature"] == "ET DIFFER" and e["analyst_severity"] == "Low" and e["llama_severity"] == "High" and e["gap"] == -2
    assert e["note"] == "looked like a normal scan" and e["raw"] == "the raw evidence" and e["analysis"].startswith("Beaconing")


def test_reset_needs_confirm_and_keeps_alerts(client):
    a = add(client)
    client.post(f"/api/review/{a}", json={"severity": "Low"})
    assert client.post("/api/review/reset").status_code == 400
    assert client.post("/api/review/reset?confirm=true").json() == {"deleted": 1}
    assert client.get("/api/review/stats").json()["reviewed"] == 0
    assert client.get("/api/review/next").json()["id"] == a             # the alert is still there


def test_clearing_alerts_also_clears_reviews(client):
    client.post(f"/api/review/{add(client)}", json={"severity": "Low"})
    client.post("/api/demo/clear?confirm=true")
    assert client.get("/api/review/stats").json()["reviewed"] == 0
