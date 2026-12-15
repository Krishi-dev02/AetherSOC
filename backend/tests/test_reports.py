import csv
import io

import pytest
from fastapi.testclient import TestClient

import main
import reports


@pytest.fixture()
def client(monkeypatch):
    async def fake_triage(data):
        return {"severity": "High", "mitre_technique": "T1071 - Application Layer Protocol", "confidence": 0.9, "summary": "Beaconing to a rare domain. Isolate the host."}
    monkeypatch.setattr(main, "triage_alert", fake_triage)
    with TestClient(main.app) as c:
        c.post("/api/demo/clear?confirm=true")
        yield c


def add(c, signature="ET TEST Alert", raw="raw log", src="203.0.113.5", triage=True):
    a = c.post("/api/alerts", json={"source_ip": src, "dest_ip": "192.168.1.10", "signature": signature, "category": "Malware", "raw": raw}).json()
    if triage:
        c.post(f"/api/alerts/{a['id']}/triage")
    return a["id"]


def rows(resp):
    return list(csv.reader(io.StringIO(resp.text)))


# ---------- CSV / JSON export ----------
def test_csv_export_has_header_rows_and_download_headers(client):
    add(client, "ET ONE"); add(client, "ET TWO", triage=False)
    r = client.get("/api/reports/export?format=csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert 'attachment; filename="aethersoc-alerts-' in r.headers["content-disposition"] and r.headers["x-content-type-options"] == "nosniff"
    data = rows(r)
    assert data[0] == reports.CSV_COLUMNS and len(data) == 3
    assert data[1][4] == "ET TWO" and data[2][4] == "ET ONE"                                  # newest first
    assert data[2][6] == "High" and data[2][8].startswith("T1071")


def test_csv_blocks_spreadsheet_formula_injection_and_keeps_awkward_text(client):
    add(client, '=HYPERLINK("http://evil.example","click")', raw='+cmd|"/c calc"\nsecond line, with comma', triage=False)
    row = rows(client.get("/api/reports/export?format=csv"))[1]
    assert row[4].startswith("'=HYPERLINK") and row[11].startswith("'+cmd") and "second line, with comma" in row[11]


def test_json_export_filters_and_validation(client):
    add(client, "ET A"); add(client, "ET B", triage=False)
    assert len(client.get("/api/reports/export?format=json").json()) == 2
    high = client.get("/api/reports/export?format=json&severity=High").json()
    assert [x["signature"] for x in high] == ["ET A"]
    new = client.get("/api/reports/export?format=json&status=New").json()
    assert [x["signature"] for x in new] == ["ET B"]
    assert len(client.get("/api/reports/export?format=json&limit=1").json()) == 1
    assert client.get("/api/reports/export?severity=Bogus").status_code == 422
    assert client.get("/api/reports/export?format=xml").status_code == 422
    assert client.get("/api/reports/export?limit=0").status_code == 422


# ---------- summary report ----------
def test_summary_counts_and_top_techniques(client):
    for i in range(3):
        add(client, f"ET S{i}", src="203.0.113.5", triage=i < 2)
    d = client.get("/api/reports/summary?format=json").json()
    assert d["total"] == 3 and d["not_triaged"] == 1 and d["by_severity"]["High"] == 2 and d["by_severity"]["Unknown"] == 1
    assert d["top_techniques"][0]["id"] == "T1071" and d["top_techniques"][0]["count"] == 2
    assert d["top_techniques"][0]["url"] == "https://attack.mitre.org/techniques/T1071/" and d["top_sources"][0] == {"ip": "203.0.113.5", "count": 3}
    md = client.get("/api/reports/summary?format=md").text
    assert "Total alerts: **3**" in md and "| High | 2 |" in md and "attack.mitre.org/techniques/T1071/" in md and "can be wrong" in md
    html_page = client.get("/api/reports/summary")
    assert html_page.headers["content-type"].startswith("text/html") and "Content-Security-Policy" in html_page.headers and "inline" in html_page.headers["content-disposition"]
    assert "attachment" in client.get("/api/reports/summary?download=true").headers["content-disposition"]


def test_summary_with_no_alerts_still_works(client):
    for fmt in ("md", "html", "json"):
        assert client.get(f"/api/reports/summary?format={fmt}").status_code == 200


# ---------- incident report ----------
def test_incident_markdown_has_everything(client):
    a = add(client, "ET TROJAN Beacon", raw="C2 traffic to 203.0.113.9")
    r = client.get(f"/api/reports/incident/{a}?format=md")
    md = r.text
    assert f'filename="aethersoc-incident-{a}.md"' in r.headers["content-disposition"]
    for part in ("# Incident report: ET TROJAN Beacon", "| Severity | High |", "| AI confidence | 90% |", "(https://attack.mitre.org/techniques/T1071/)", "Beaconing to a rare domain",
                 "C2 traffic to 203.0.113.9", "- [ ] Identify affected hosts", "can be wrong"):
        assert part in md, part


def test_incident_for_untriaged_alert(client):
    a = add(client, "ET NEW", triage=False)
    md = client.get(f"/api/reports/incident/{a}?format=md").text
    assert "Not triaged yet." in md and "| AI confidence | n/a |" in md and "attack.mitre.org" not in md


def test_incident_markdown_cannot_be_broken_by_log_content(client):
    a = add(client, "ET | PIPE\nNEWLINE <b>x</b>", raw="``` fake end of block\n# injected heading", triage=False)
    md = client.get(f"/api/reports/incident/{a}?format=md").text
    assert md.splitlines()[0] == "# Incident report: ET \\| PIPE NEWLINE &lt;b&gt;x&lt;/b&gt;"
    assert "````text" in md                                                                     # fence is longer than the log's own backticks


def test_incident_html_escapes_scripts_and_sets_csp(client):
    payload = "<script>alert(1)</script>"
    a = add(client, f"ET {payload}", raw=f"{payload}<img src=x onerror=alert(2)>")
    client.post("/api/alerts", json={"source_ip": payload, "dest_ip": "x", "signature": "s", "category": payload, "raw": "r"})
    r = client.get(f"/api/reports/incident/{a}")
    assert r.headers["content-type"].startswith("text/html") and "script-src" not in r.headers["content-security-policy"] and "default-src 'none'" in r.headers["content-security-policy"]
    assert "<script>" not in r.text and "&lt;script&gt;" in r.text and "<img" not in r.text and "onerror=alert(2)" not in r.text.replace("&lt;img src=x onerror=alert(2)&gt;", "")
    s = client.get("/api/reports/summary").text
    assert "<script>" not in s


def test_sub_technique_link_and_json_and_404(client):
    a = add(client, "ET PS", triage=False)
    client.post(f"/api/alerts/{a}/triage")
    assert reports.technique_url("T1059.001") == "https://attack.mitre.org/techniques/T1059/001/"
    assert reports.technique_id("T1059.001 - PowerShell") == "T1059.001" and reports.technique_id("nothing") is None
    assert client.get(f"/api/reports/incident/{a}?format=json").json()["id"] == a
    assert client.get("/api/reports/incident/99999").status_code == 404
    assert client.get(f"/api/reports/incident/{a}?format=pdf").status_code == 422
