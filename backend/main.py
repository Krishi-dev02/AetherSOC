from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from datetime import datetime
import random
from database import SessionLocal, engine, Base
from models import Alert
from ai_triage import triage_alert
from pydantic import BaseModel
from typing import Optional

Base.metadata.create_all(bind=engine)

app = FastAPI(title="LocalAI-SOC", version="1.0")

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

SAMPLE_ALERTS = [
    {"source_ip": "185.220.101.45", "dest_ip": "192.168.1.10", "signature": "ET TROJAN Possible Cobalt Strike Beacon", "category": "Malware", "raw": "C2 communication detected to known bad domain"},
    {"source_ip": "103.149.28.12", "dest_ip": "192.168.1.15", "signature": "ET SCAN Nmap Scripting Engine User-Agent Detected", "category": "Recon", "raw": "Nmap NSE scan from external IP"},
    {"source_ip": "192.168.1.55", "dest_ip": "8.8.8.8", "signature": "ET POLICY DNS Query to Suspicious TLD", "category": "Suspicious", "raw": "Query for .xyz domain associated with phishing"},
    {"source_ip": "45.33.32.156", "dest_ip": "192.168.1.20", "signature": "ET EXPLOIT Possible CVE-2024-XXXX Attempt", "category": "Exploit", "raw": "Suspicious HTTP payload matching recent exploit"},
    {"source_ip": "192.168.1.88", "dest_ip": "192.168.1.1", "signature": "ET POLICY Possible Internal Port Scan", "category": "Lateral", "raw": "Multiple SYN packets to sequential ports"},
]

class AlertCreate(BaseModel):
    source_ip: str
    dest_ip: str
    signature: str
    category: str
    raw: str

@app.on_event("startup")
async def seed_data():
    db = SessionLocal()
    if db.query(Alert).count() == 0:
        for s in SAMPLE_ALERTS:
            alert = Alert(**s, severity="Unknown", status="New")
            db.add(alert)
        db.commit()
    db.close()

@app.get("/api/alerts")
def get_alerts(status: Optional[str] = None, db: Session = Depends(get_db)):
    q = db.query(Alert).order_by(Alert.timestamp.desc())
    if status:
        q = q.filter(Alert.status == status)
    return q.limit(100).all()

@app.post("/api/alerts")
def create_alert(alert: AlertCreate, db: Session = Depends(get_db)):
    db_alert = Alert(**alert.dict())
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
        "raw": alert.raw
    })
    
    alert.severity = result.get("severity", "Medium")
    alert.mitre_technique = result.get("mitre_technique")
    alert.confidence = result.get("confidence")
    alert.ai_analysis = result.get("summary")
    alert.status = "Triaged"
    db.commit()
    db.refresh(alert)
    return alert

@app.get("/api/stats")
def get_stats(db: Session = Depends(get_db)):
    total = db.query(Alert).count()
    critical = db.query(Alert).filter(Alert.severity == "Critical").count()
    high = db.query(Alert).filter(Alert.severity == "High").count()
    medium = db.query(Alert).filter(Alert.severity == "Medium").count()
    low = db.query(Alert).filter(Alert.severity == "Low").count()
    new = db.query(Alert).filter(Alert.status == "New").count()
    return {
        "total": total,
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "new": new
    }

@app.post("/api/simulate")
def simulate_alert(db: Session = Depends(get_db)):
    s = random.choice(SAMPLE_ALERTS)
    alert = Alert(**s, severity="Unknown", status="New")
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert
