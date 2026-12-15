"""Blind review: you rate an alert's severity first, then Llama's verdict is revealed.

The server never sends Llama's verdict until your answer is saved, so the review is really blind.
Where you and Llama disagree is where the learning is, so those are kept in a log.
Reviews live in their own table, so existing databases keep working without a migration.
"""
import random
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import Column, DateTime, Integer, String, Text, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ai_triage import apply_triage_result, triage_alert
from database import Base, SessionLocal
from models import Alert

router = APIRouter(prefix="/api/review", tags=["blind review"])
RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


class Review(Base):
    __tablename__ = "reviews"
    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, unique=True, index=True)
    created = Column(DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    analyst_severity = Column(String)
    llama_severity = Column(String)
    note = Column(Text, nullable=True)


class ReviewIn(BaseModel):
    severity: str
    note: str = Field("", max_length=300)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _gap(analyst: str, llama: str) -> int:
    return RANK[analyst] - RANK[llama]


@router.get("/next")
def next_alert(db: Session = Depends(get_db)):
    """A random alert you have not reviewed yet. It has NO severity, MITRE or AI analysis in it."""
    pool = db.query(Alert).filter(Alert.id.not_in(select(Review.alert_id))).order_by(Alert.id.desc()).limit(200).all()
    if not pool:
        raise HTTPException(404, "No alerts left to review. Start demo mode or add some alerts.")
    a = random.choice(pool)
    return {"id": a.id, "timestamp": a.timestamp.isoformat() if a.timestamp else None, "source_ip": a.source_ip, "dest_ip": a.dest_ip,
            "signature": a.signature, "category": a.category, "raw": a.raw}


@router.post("/reset")
def reset_reviews(confirm: bool = False, db: Session = Depends(get_db)):
    """Delete all your reviews (not the alerts). Needs ?confirm=true."""
    if not confirm:
        raise HTTPException(400, "Add ?confirm=true to delete all reviews.")
    deleted = db.query(Review).delete()
    db.commit()
    return {"deleted": deleted}


@router.post("/{alert_id}")
async def submit_review(alert_id: int, body: ReviewIn, db: Session = Depends(get_db)):
    """Save your severity, then reveal Llama's verdict."""
    if body.severity not in RANK:
        raise HTTPException(422, f"severity must be one of {', '.join(RANK)}")
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    if db.query(Review).filter(Review.alert_id == alert_id).first():
        raise HTTPException(409, "You already reviewed this alert")
    if alert.severity not in RANK:                      # not triaged yet: ask Llama now, after your answer is fixed
        result = await triage_alert({"signature": alert.signature, "source_ip": alert.source_ip, "dest_ip": alert.dest_ip, "category": alert.category, "raw": alert.raw})
        if result.get("failed"):
            raise HTTPException(503, "Llama could not triage this alert right now. Is Ollama running? Your answer was not saved.")
        apply_triage_result(alert, result)
        db.commit()
        db.refresh(alert)
    try:
        db.add(Review(alert_id=alert_id, analyst_severity=body.severity, llama_severity=alert.severity, note=body.note.strip() or None))
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "You already reviewed this alert")
    gap = _gap(body.severity, alert.severity)
    return {"alert_id": alert_id, "your_severity": body.severity, "llama_severity": alert.severity, "agree": gap == 0, "gap": gap,
            "verdict": "You and Llama agree." if gap == 0 else ("You rated it higher than Llama." if gap > 0 else "You rated it lower than Llama."),
            "mitre_technique": alert.mitre_technique, "confidence": alert.confidence, "analysis": alert.ai_analysis}


@router.get("/stats")
def review_stats(db: Session = Depends(get_db)):
    rows = db.query(Review).all()
    n = len(rows)
    agree = sum(1 for r in rows if r.analyst_severity == r.llama_severity)
    matrix = {a: {l: 0 for l in RANK} for a in RANK}
    for r in rows:
        if r.analyst_severity in RANK and r.llama_severity in RANK:
            matrix[r.analyst_severity][r.llama_severity] += 1
    return {"reviewed": n, "agree": agree, "agreement_rate": round(agree / n, 3) if n else None,
            "analyst_rated_higher": sum(1 for r in rows if _gap(r.analyst_severity, r.llama_severity) > 0),
            "analyst_rated_lower": sum(1 for r in rows if _gap(r.analyst_severity, r.llama_severity) < 0), "matrix": matrix}


@router.get("/disagreements")
def disagreements(limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db)):
    """The learning log: alerts where your severity and Llama's differ."""
    rows = (db.query(Review, Alert).join(Alert, Alert.id == Review.alert_id)
            .filter(Review.analyst_severity != Review.llama_severity).order_by(Review.id.desc()).limit(limit).all())
    return [{"alert_id": a.id, "signature": a.signature, "source_ip": a.source_ip, "dest_ip": a.dest_ip, "raw": a.raw, "analyst_severity": r.analyst_severity,
             "llama_severity": r.llama_severity, "gap": _gap(r.analyst_severity, r.llama_severity), "note": r.note, "mitre_technique": a.mitre_technique,
             "analysis": a.ai_analysis} for r, a in rows]
