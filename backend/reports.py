"""Exportable incident reports.

- /api/reports/export    all (or filtered) alerts as CSV or JSON
- /api/reports/summary   a summary report (Markdown, printable HTML or JSON)
- /api/reports/incident  a report for one alert (Markdown, printable HTML or JSON)

Alert text comes from logs and can be attacker-controlled, so it is escaped in HTML and Markdown,
and neutralised against spreadsheet formula injection in CSV.
"""
import csv
import html
import io
import json
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from database import SessionLocal
from models import Alert

router = APIRouter(prefix="/api/reports", tags=["reports"])
SEVERITIES = ["Critical", "High", "Medium", "Low", "Unknown"]
CSV_COLUMNS = ["id", "timestamp", "source_ip", "dest_ip", "signature", "category", "severity", "status", "mitre_technique", "confidence", "ai_analysis", "raw"]
TECH_RE = re.compile(r"\bT(\d{4})(?:\.(\d{3}))?\b")
DISCLAIMER = "This report includes AI-generated analysis from a small local model. It can be wrong. Verify before acting."


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------- helpers ----------
def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _ts(alert) -> str:
    return alert.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if alert.timestamp else ""


def technique_id(text):
    m = TECH_RE.search(text or "")
    return m.group(0) if m else None


def technique_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def _csv_cell(value) -> str:
    """A cell that starts with = + - @ can run as a formula in Excel or Sheets, so prefix it with a quote."""
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _md(value) -> str:
    """Safe text for a Markdown table cell."""
    return html.escape(str(value if value is not None else ""), quote=False).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _fence(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def _e(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _check_severity(severity):
    if severity is not None and severity not in SEVERITIES:
        raise HTTPException(422, f"severity must be one of {', '.join(SEVERITIES)}")


def _respond(content: str, media: str, filename: str, attach: bool) -> Response:
    headers = {"Content-Disposition": f'{"attachment" if attach else "inline"}; filename="{filename}"', "X-Content-Type-Options": "nosniff"}
    if media.startswith("text/html"):
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"   # no scripts, even if escaping ever failed
    return Response(content, media_type=media, headers=headers)


def _page(title: str, body: str) -> str:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{_e(title)}</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:860px;margin:32px auto;padding:0 16px;color:#111}}
h1{{font-size:24px}}h2{{font-size:18px;margin-top:28px}}table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ccc;padding:6px 10px;text-align:left;vertical-align:top}}th{{background:#f3f4f6;width:30%}}
pre{{background:#f3f4f6;padding:12px;overflow:auto;white-space:pre-wrap;word-break:break-word}}
.note{{background:#fff7e0;border:1px solid #e0c36a;padding:10px;margin-top:24px}}
@media print{{body{{margin:0}}}}</style></head><body>{body}</body></html>"""


# ---------- data export ----------
@router.get("/export")
def export_alerts(format: str = Query("csv", pattern="^(csv|json)$"), severity: Optional[str] = None, status: Optional[str] = None,
                  limit: int = Query(1000, ge=1, le=5000), db: Session = Depends(get_db)):
    """Export alerts (newest first). Filter with ?severity=High and/or ?status=New."""
    _check_severity(severity)
    q = db.query(Alert)
    if severity:
        q = q.filter(Alert.severity == severity)
    if status:
        q = q.filter(Alert.status == status)
    alerts = q.order_by(Alert.id.desc()).limit(limit).all()
    rows = [{"id": a.id, "timestamp": _ts(a), "source_ip": a.source_ip, "dest_ip": a.dest_ip, "signature": a.signature, "category": a.category, "severity": a.severity,
             "status": a.status, "mitre_technique": a.mitre_technique, "confidence": a.confidence, "ai_analysis": a.ai_analysis, "raw": a.raw} for a in alerts]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    if format == "json":
        return _respond(json.dumps(rows, indent=2), "application/json", f"aethersoc-alerts-{stamp}.json", True)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    for r in rows:
        writer.writerow([_csv_cell(r[c]) for c in CSV_COLUMNS])
    return _respond(buf.getvalue(), "text/csv; charset=utf-8", f"aethersoc-alerts-{stamp}.csv", True)


# ---------- summary report ----------
def _summary_data(alerts) -> dict:
    sev = Counter(a.severity or "Unknown" for a in alerts)
    techniques = Counter(technique_id(a.mitre_technique) for a in alerts if technique_id(a.mitre_technique))
    names = {technique_id(a.mitre_technique): a.mitre_technique for a in alerts if technique_id(a.mitre_technique)}
    top_alerts = [a for a in sorted(alerts, key=lambda x: x.id, reverse=True) if a.severity in ("Critical", "High")][:15]
    return {
        "generated": _now(), "total": len(alerts), "not_triaged": sum(1 for a in alerts if a.status == "New"),
        "by_severity": {s: sev.get(s, 0) for s in SEVERITIES},
        "top_techniques": [{"id": t, "name": names[t], "count": c, "url": technique_url(t)} for t, c in techniques.most_common(5)],
        "top_sources": [{"ip": ip, "count": c} for ip, c in Counter(a.source_ip for a in alerts).most_common(5)],
        "critical_and_high": [{"id": a.id, "time": _ts(a), "severity": a.severity, "signature": a.signature, "source_ip": a.source_ip, "mitre": a.mitre_technique} for a in top_alerts],
    }


def _summary_md(d: dict) -> str:
    out = [f"# AetherSOC summary report", "", f"Generated: {d['generated']}", "",
           f"- Total alerts: **{d['total']}**", f"- Not triaged yet: **{d['not_triaged']}**", "", "## Alerts by severity", "", "| Severity | Count |", "|---|---|"]
    out += [f"| {s} | {n} |" for s, n in d["by_severity"].items()]
    out += ["", "## Top MITRE ATT&CK techniques", ""]
    out += [f"- [{_md(t['name'])}]({t['url']}): {t['count']}" for t in d["top_techniques"]] or ["- None yet. Triage some alerts first."]
    out += ["", "## Top source IPs", ""] + ([f"- `{_md(s['ip'])}`: {s['count']}" for s in d["top_sources"]] or ["- None"])
    out += ["", "## Critical and high alerts (newest 15)", ""]
    if d["critical_and_high"]:
        out += ["| ID | Time | Severity | Signature | Source | MITRE |", "|---|---|---|---|---|---|"]
        out += [f"| {a['id']} | {a['time']} | {a['severity']} | {_md(a['signature'])} | {_md(a['source_ip'])} | {_md(a['mitre'])} |" for a in d["critical_and_high"]]
    else:
        out.append("None.")
    return "\n".join(out + ["", f"> {DISCLAIMER}", ""])


def _summary_html(d: dict) -> str:
    sev = "".join(f"<tr><th>{_e(s)}</th><td>{n}</td></tr>" for s, n in d["by_severity"].items())
    tech = "".join(f'<li><a href="{_e(t["url"])}">{_e(t["name"])}</a>: {t["count"]}</li>' for t in d["top_techniques"]) or "<li>None yet. Triage some alerts first.</li>"
    src = "".join(f"<li><code>{_e(s['ip'])}</code>: {s['count']}</li>" for s in d["top_sources"]) or "<li>None</li>"
    rows = "".join(f"<tr><td>{a['id']}</td><td>{_e(a['time'])}</td><td>{_e(a['severity'])}</td><td>{_e(a['signature'])}</td><td>{_e(a['source_ip'])}</td><td>{_e(a['mitre'])}</td></tr>" for a in d["critical_and_high"])
    table = f"<table><tr><th>ID</th><th>Time</th><th>Severity</th><th>Signature</th><th>Source</th><th>MITRE</th></tr>{rows}</table>" if rows else "<p>None.</p>"
    body = (f"<h1>AetherSOC summary report</h1><p>Generated: {_e(d['generated'])}</p><p>Total alerts: <b>{d['total']}</b> &middot; Not triaged yet: <b>{d['not_triaged']}</b></p>"
            f"<h2>Alerts by severity</h2><table>{sev}</table><h2>Top MITRE ATT&amp;CK techniques</h2><ul>{tech}</ul><h2>Top source IPs</h2><ul>{src}</ul>"
            f"<h2>Critical and high alerts (newest 15)</h2>{table}<p class=\"note\">{_e(DISCLAIMER)}</p>")
    return _page("AetherSOC summary report", body)


@router.get("/summary")
def summary_report(format: str = Query("html", pattern="^(md|html|json)$"), download: bool = False, db: Session = Depends(get_db)):
    d = _summary_data(db.query(Alert).limit(50000).all())
    if format == "json":
        return _respond(json.dumps(d, indent=2), "application/json", "aethersoc-summary.json", True)
    if format == "md":
        return _respond(_summary_md(d), "text/markdown; charset=utf-8", "aethersoc-summary.md", True)
    return _respond(_summary_html(d), "text/html; charset=utf-8", "aethersoc-summary.html", download)


# ---------- single incident report ----------
CHECKLIST = ["Verify the alert is real in the source system", "Identify affected hosts and accounts", "Contain if confirmed (isolate the host, block the IP)", "Record your findings and close the alert"]


def _incident_data(a) -> dict:
    tid = technique_id(a.mitre_technique)
    return {"id": a.id, "generated": _now(), "time": _ts(a), "severity": a.severity, "status": a.status, "category": a.category, "source_ip": a.source_ip,
            "dest_ip": a.dest_ip, "signature": a.signature, "mitre": a.mitre_technique, "mitre_url": technique_url(tid) if tid else None,
            "confidence": f"{round(a.confidence * 100)}%" if a.confidence is not None else None, "analysis": a.ai_analysis, "raw": a.raw}


def _incident_md(d: dict) -> str:
    mitre = f"[{_md(d['mitre'])}]({d['mitre_url']})" if d["mitre_url"] else _md(d["mitre"] or "Not triaged")
    rows = [("Alert ID", d["id"]), ("Time", d["time"]), ("Severity", d["severity"]), ("Status", d["status"]), ("Category", _md(d["category"])), ("Source IP", _md(d["source_ip"])),
            ("Destination IP", _md(d["dest_ip"])), ("MITRE ATT&CK", mitre), ("AI confidence", d["confidence"] or "n/a")]
    raw = d["raw"] or ""
    fence = _fence(raw)
    return "\n".join([f"# Incident report: {_md(d['signature'])}", "", f"Generated: {d['generated']}", "", "| Field | Value |", "|---|---|"] + [f"| {k} | {v} |" for k, v in rows]
                     + ["", "## Summary (AI-generated)", "", html.escape(d["analysis"] or "Not triaged yet.", quote=False), "", "## Raw log", "", f"{fence}text", raw, fence, "", "## Analyst checklist", ""]
                     + [f"- [ ] {c}" for c in CHECKLIST] + ["", f"> {DISCLAIMER}", ""])


def _incident_html(d: dict) -> str:
    mitre = f'<a href="{_e(d["mitre_url"])}">{_e(d["mitre"])}</a>' if d["mitre_url"] else _e(d["mitre"] or "Not triaged")
    rows = [("Alert ID", _e(d["id"])), ("Time", _e(d["time"])), ("Severity", _e(d["severity"])), ("Status", _e(d["status"])), ("Category", _e(d["category"])), ("Source IP", _e(d["source_ip"])),
            ("Destination IP", _e(d["dest_ip"])), ("MITRE ATT&amp;CK", mitre), ("AI confidence", _e(d["confidence"] or "n/a"))]
    table = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows)
    items = "".join(f"<li>&#9744; {_e(c)}</li>" for c in CHECKLIST)
    body = (f"<h1>Incident report: {_e(d['signature'])}</h1><p>Generated: {_e(d['generated'])}</p><table>{table}</table><h2>Summary (AI-generated)</h2><p>{_e(d['analysis'] or 'Not triaged yet.')}</p>"
            f"<h2>Raw log</h2><pre>{_e(d['raw'])}</pre><h2>Analyst checklist</h2><ul style=\"list-style:none;padding-left:0\">{items}</ul><p class=\"note\">{_e(DISCLAIMER)}</p>")
    return _page(f"Incident report: {d['signature']}", body)


@router.get("/incident/{alert_id}")
def incident_report(alert_id: int, format: str = Query("html", pattern="^(md|html|json)$"), download: bool = False, db: Session = Depends(get_db)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(404, "Alert not found")
    d = _incident_data(alert)
    name = f"aethersoc-incident-{alert_id}"
    if format == "json":
        return _respond(json.dumps(d, indent=2), "application/json", f"{name}.json", True)
    if format == "md":
        return _respond(_incident_md(d), "text/markdown; charset=utf-8", f"{name}.md", True)
    return _respond(_incident_html(d), "text/html; charset=utf-8", f"{name}.html", download)
