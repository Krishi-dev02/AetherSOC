from sqlalchemy import Column, Integer, String, DateTime, Text, Float
from datetime import datetime
from database import Base

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    source_ip = Column(String)
    dest_ip = Column(String)
    signature = Column(String)
    severity = Column(String, default="Unknown")
    category = Column(String)
    raw = Column(Text)
    ai_analysis = Column(Text, nullable=True)
    mitre_technique = Column(String, nullable=True)
    confidence = Column(Float, nullable=True)
    status = Column(String, default="New")
