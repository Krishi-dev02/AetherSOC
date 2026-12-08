"""Demo mode: a background task that keeps adding realistic fake alerts, so the dashboard comes alive.

IPs come from the reserved documentation ranges (RFC 5737), so nothing points at a real system.
"""
import asyncio
import random

from ai_triage import apply_triage_result, triage_alert
from database import SessionLocal
from models import Alert

EXTERNAL_PREFIXES = ["203.0.113.", "198.51.100.", "192.0.2."]
INTERNAL_PREFIXES = ["192.168.1.", "10.0.5."]

# (signature, category, raw log, source kind, destination kind)  e = external, i = internal
SCENARIOS = [
    ("ET SCAN Potential SSH Scan", "Recon", "Many SSH connection attempts to sequential internal hosts", "e", "i"),
    ("ET POLICY SSH Brute Force Attempt", "Credential Access", "47 failed SSH logins for root and admin within 2 minutes", "e", "i"),
    ("ET TROJAN Possible Cobalt Strike Beacon", "Malware", "Periodic HTTPS beacon every 60s with jittered intervals", "i", "e"),
    ("ET POLICY DNS Query to Suspicious TLD", "Suspicious", "Query for a newly registered .top domain", "i", "e"),
    ("ET WEB_SERVER Possible SQL Injection Attempt", "Exploit", "UNION SELECT pattern in the id parameter of a GET request", "e", "i"),
    ("ET WEB_SERVER Possible Path Traversal", "Exploit", "Request with repeated ../ sequences in the file parameter", "e", "i"),
    ("ET POLICY Possible Internal Port Scan", "Lateral", "Multiple SYN packets to sequential ports on an internal host", "i", "i"),
    ("ET POLICY SMB Admin Share Access From Workstation", "Lateral", "ADMIN$ share accessed from a user workstation", "i", "i"),
    ("ET MALWARE Suspicious PowerShell Download Cradle", "Execution", "powershell.exe launched with an encoded command from an Office process", "i", "e"),
    ("ET POLICY Large Outbound Transfer To Rare Destination", "Exfiltration", "1.8 GB sent over 443 to a never-before-seen address in 14 minutes", "i", "e"),
    ("ET MALWARE Ransomware File Rename Activity", "Impact", "Over 800 files renamed with a .locked extension in 60 seconds", "i", "i"),
    ("ET POLICY New Scheduled Task For Persistence", "Persistence", "Task created to run a script from a public folder at every logon", "i", "i"),
    ("ET POLICY Impossible Travel Login", "Credential Access", "Same account logged in from two countries 40 minutes apart", "e", "i"),
    ("ET POLICY Endpoint Security Service Stopped", "Defense Evasion", "Antivirus service stopped by a non-admin process", "i", "i"),
]


def _ip(kind: str, rng: random.Random) -> str:
    prefix = rng.choice(EXTERNAL_PREFIXES if kind == "e" else INTERNAL_PREFIXES)
    return f"{prefix}{rng.randint(2, 250)}"


def make_demo_alert(rng: random.Random) -> dict:
    signature, category, raw, src, dst = rng.choice(SCENARIOS)
    return {"source_ip": _ip(src, rng), "dest_ip": _ip(dst, rng), "signature": signature, "category": category, "raw": raw}


class DemoRunner:
    """Adds one fake alert every `interval` seconds, and optionally runs the local LLM triage on it."""

    def __init__(self):
        self.task = None
        self.interval = 4.0
        self.auto_triage = True
        self.created = 0

    @property
    def running(self) -> bool:
        return self.task is not None and not self.task.done()

    def status(self) -> dict:
        return {"running": self.running, "interval": self.interval, "auto_triage": self.auto_triage, "created": self.created}

    def start(self, interval: float = 4.0, auto_triage: bool = True) -> dict:
        self.interval, self.auto_triage = interval, auto_triage  # also updates a run that is already going
        if not self.running:
            self.created = 0
            self.task = asyncio.create_task(self._loop())
        return self.status()

    async def stop(self) -> dict:
        if self.running:
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass
        self.task = None
        return self.status()

    async def _loop(self):
        rng = random.Random()
        while True:
            try:
                alert_id = self._insert(rng)
                self.created += 1
                if self.auto_triage:
                    await self._triage(alert_id)
            except Exception as e:  # keep the demo alive if one step fails
                print(f"[demo] step failed: {e}")
            await asyncio.sleep(self.interval)

    def _insert(self, rng: random.Random) -> int:
        db = SessionLocal()
        try:
            alert = Alert(**make_demo_alert(rng), severity="Unknown", status="New")
            db.add(alert)
            db.commit()
            return alert.id
        finally:
            db.close()

    async def _triage(self, alert_id: int):
        db = SessionLocal()
        try:
            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if alert:
                result = await triage_alert({"signature": alert.signature, "source_ip": alert.source_ip,
                                             "dest_ip": alert.dest_ip, "category": alert.category, "raw": alert.raw})
                apply_triage_result(alert, result)
                db.commit()
        finally:
            db.close()
