import hmac
import json
import os
import random
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ai_triage import apply_triage_result, triage_alert
from database import Base, SessionLocal, engine
from demo import DemoRunner, make_demo_alert
from ingest import IngestManager, ingest_events, parse_suricata, parse_syslog, parse_wazuh
from models import Alert
from reports import router as reports_router
from review import Review, router as review_router

Base.metadata.create_all(bind=engine)
demo_runner = DemoRunner()
ingest_manager = IngestManager()

SAMPLE_ALERTS = [
    {"source_ip": "185.220.101.45", "dest_ip": "192.168.1.10", "signature": "ET TROJAN Possible Cobalt Strike Beacon", "category": "Malware", "raw": "C2 communication detected to known bad domain"},
    {"source_ip": "103.149.28.12", "dest_ip": "192.168.1.15", "signature": "ET SCAN Nmap Scripting Engine User-Agent Detected", "category": "Recon", "raw": "Nmap NSE scan from external IP"},
    {"source_ip": "192.168.1.55", "dest_ip": "8.8.8.8", "signature": "ET POLICY DNS Query to Suspicious TLD", "category": "Suspicious", "raw": "Query for .xyz domain associated with phishing"},
    {"source_ip": "45.33.32.156", "dest_ip": "192.168.1.20", "signature": "ET EXPLOIT Possible CVE-2024-XXXX Attempt", "category": "Exploit", "raw": "Suspicious HTTP payload matching recent exploit"},
    {"source_ip": "192.168.1.88", "dest_ip": "192.168.1.1", "signature": "ET POLICY Possible Internal Port Scan", "category": "Lateral", "raw": "Multiple SYN packets to sequential ports"},
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    db = SessionLocal()
    try:
        if db.query(Alert).count() == 0:
            for s in SAMPLE_ALERTS:
                db.add(Alert(**s, severity="Unknown", status="New"))
            db.commit()
    finally:
        db.close()
    await ingest_manager.start()
    yield
    await ingest_manager.stop()
    await demo_runner.stop()


app = FastAPI(title="AetherSOC", version="1.1", lifespan=lifespan)

app.include_router(reports_router)
app.include_router(review_router)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class AlertCreate(BaseModel):
    source_ip: str
    dest_ip: str
    signature: str
    category: str
    raw: str


@app.get("/api/alerts")
def get_alerts(status: Optional[str] = None, db: Session = Depends(get_db)):
    q = db.query(Alert).order_by(Alert.timestamp.desc())
    if status:
        q = q.filter(Alert.status == status)
    return q.limit(100).all()


@app.post("/api/alerts")
def create_alert(alert: AlertCreate, db: Session = Depends(get_db)):
    db_alert = Alert(**alert.model_dump())
    db.add(db_alert)
    db.commit()
    db.refresh(db_alert)
    return db_alert


@app.post("/api/alerts/{alert_id}/triage")
async def triage(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(404, "Alert not found")
    result = await triage_alert({
        "signature": alert.signature,
        "source_ip": alert.source_ip,
        "dest_ip": alert.dest_ip,
        "category": alert.category,
        "raw": alert.raw,
    })
    apply_triage_result(alert, result)
    db.commit()
    db.refresh(alert)
    return alert


@app.post("/api/alerts/triage-all")
async def triage_all(limit: int = Query(10, ge=1, le=50), db: Session = Depends(get_db)):
    """Triage the oldest alerts that are still New. Handy during a demo."""
    alerts = db.query(Alert).filter(Alert.status == "New").order_by(Alert.id).limit(limit).all()
    done = failed = 0
    for alert in alerts:
        result = await triage_alert({"signature": alert.signature, "source_ip": alert.source_ip,
                                     "dest_ip": alert.dest_ip, "category": alert.category, "raw": alert.raw})
        apply_triage_result(alert, result)
        db.commit()
        failed += 1 if result.get("failed") else 0
        done += 0 if result.get("failed") else 1
    return {"triaged": done, "failed": failed}


@app.get("/api/stats")
def get_stats(db: Session = Depends(get_db)):
    return {
        "total": db.query(Alert).count(),
        "critical": db.query(Alert).filter(Alert.severity == "Critical").count(),
        "high": db.query(Alert).filter(Alert.severity == "High").count(),
        "medium": db.query(Alert).filter(Alert.severity == "Medium").count(),
        "low": db.query(Alert).filter(Alert.severity == "Low").count(),
        "new": db.query(Alert).filter(Alert.status == "New").count(),
    }


@app.post("/api/simulate")
def simulate_alert(db: Session = Depends(get_db)):
    s = random.choice(SAMPLE_ALERTS)
    alert = Alert(**s, severity="Unknown", status="New")
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


# ---------- demo mode ----------
@app.get("/api/demo/status")
def demo_status():
    return demo_runner.status()


@app.post("/api/demo/start")
async def demo_start(interval: float = Query(4.0, ge=1, le=60), auto_triage: bool = True):
    """Start adding a fake alert every `interval` seconds (and triaging it with the local LLM)."""
    return demo_runner.start(interval, auto_triage)


@app.post("/api/demo/stop")
async def demo_stop():
    return await demo_runner.stop()


@app.post("/api/demo/burst")
def demo_burst(count: int = Query(5, ge=1, le=50), db: Session = Depends(get_db)):
    """Add `count` fake alerts at once, without triage."""
    rng = random.Random()
    for _ in range(count):
        db.add(Alert(**make_demo_alert(rng), severity="Unknown", status="New"))
    db.commit()
    return {"created": count}


@app.post("/api/demo/clear")
def demo_clear(confirm: bool = False, db: Session = Depends(get_db)):
    """Delete ALL alerts. Needs ?confirm=true so it cannot happen by accident."""
    if not confirm:
        raise HTTPException(400, "Add ?confirm=true to delete every alert.")
    deleted = db.query(Alert).delete()
    db.query(Review).delete()
    db.commit()
    return {"deleted": deleted}


# ---------- real log ingestion ----------
def _check_token(request: Request):
    token = os.getenv("AETHERSOC_INGEST_TOKEN")
    if token and not hmac.compare_digest(request.headers.get("x-ingest-token", ""), token):
        raise HTTPException(401, "Missing or invalid X-Ingest-Token header")


async def _body_text(request: Request) -> str:
    body = await request.body()
    if len(body) > 1_000_000:
        raise HTTPException(413, "Body too large (1 MB max)")
    return body.decode("utf-8", "replace")


def _json_items(text: str) -> list:
    """Accept one JSON object, a JSON array, or newline-delimited JSON (the format of eve.json)."""
    text = text.strip()
    try:
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
    except ValueError:
        items = []
        for line in text.splitlines():
            if line.strip():
                try:
                    items.append(json.loads(line))
                except ValueError:
                    items.append(None)
    if len(items) > 500:
        raise HTTPException(413, "Send at most 500 events per request")
    return items


@app.get("/api/ingest/status")
def ingest_status():
    return ingest_manager.status()


@app.post("/api/ingest/suricata")
async def ingest_suricata(request: Request):
    """Send Suricata EVE JSON events. Only events with event_type=alert become alerts."""
    _check_token(request)
    return ingest_events(parse_suricata, _json_items(await _body_text(request)))


@app.post("/api/ingest/wazuh")
async def ingest_wazuh(request: Request):
    """Send Wazuh alerts (alerts.json format)."""
    _check_token(request)
    return ingest_events(parse_wazuh, _json_items(await _body_text(request)))


@app.post("/api/ingest/syslog")
async def ingest_syslog(request: Request):
    """Send plain syslog lines, one per line."""
    _check_token(request)
    lines = (await _body_text(request)).splitlines()
    if len(lines) > 500:
        raise HTTPException(413, "Send at most 500 lines per request")
    return ingest_events(parse_syslog, lines)
