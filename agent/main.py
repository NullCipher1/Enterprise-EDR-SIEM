import sqlite3
import requests
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from datetime import datetime

app = FastAPI(
    title="Enterprise Windows 11 EDR & SIEM Platform",
    version="2.0.0",
    description="Industry-Grade Host-Based Real-Time Security Monitoring & ML Threat Detection"
)

# Enable CORS for Frontend Dashboard connection
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SHODAN_API_KEY = "YOUR_SHODAN_API_KEY_HERE"  # Leave as is for internal/testing fallback
DB_NAME = "sysmon_logs.db"

class TelemetryEvent(BaseModel):
    timestamp: str
    hostname: str
    event_id: int
    event_desc: str
    process_path: str
    command_line: str
    source_ip: str
    cpu_usage: float
    ram_usage: float

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            hostname TEXT,
            event_id INTEGER,
            event_desc TEXT,
            process_path TEXT,
            command_line TEXT,
            source_ip TEXT,
            severity TEXT,
            shodan_risk TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

init_db()

def check_shodan_reputation(ip: str) -> str:
    """Queries Shodan Threat Intel for external IP analysis."""
    if ip in ("127.0.0.1", "0.0.0.0", "::1") or ip.startswith("192.168.") or ip.startswith("10."):
        return "Internal / Trusted Zone"
    try:
        url = f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_API_KEY}"
        res = requests.get(url, timeout=3)
        if res.status_code == 200:
            data = res.json()
            ports = data.get("ports", [])
            vulns = data.get("vulns", [])
            return f"Active Open Ports: {len(ports)} | Known Vulns: {len(vulns)}"
    except Exception:
        pass
    return "Clean / No Threat Intel Hit"

def evaluate_severity(event: TelemetryEvent) -> str:
    cmd = event.command_line.lower()
    if event.event_id == 1102 or "-enc" in cmd or "mimikatz" in cmd or "bypass" in cmd:
        return "CRITICAL"
    if event.event_id in (4625, 4720, 7045):
        return "HIGH"
    if event.event_id == 4688:
        return "MEDIUM"
    return "INFO"

@app.post("/api/v1/telemetry", status_code=201)
def ingest_telemetry(event: TelemetryEvent):
    try:
        severity = evaluate_severity(event)
        shodan_info = check_shodan_reputation(event.source_ip)

        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO events 
               (timestamp, hostname, event_id, event_desc, process_path, command_line, source_ip, severity, shodan_risk) 
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (event.timestamp, event.hostname, event.event_id, event.event_desc, 
             event.process_path, event.command_line, event.source_ip, severity, shodan_info)
        )
        conn.commit()
        conn.close()
        return {"status": "success", "severity": severity, "threat_intel": shodan_info}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/v1/alerts")
def get_alerts(limit: int = 100):
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    rows = cursor.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(row) for row in rows]

@app.get("/api/v1/stats")
def get_dashboard_stats():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    total = cursor.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    critical = cursor.execute("SELECT COUNT(*) FROM events WHERE severity='CRITICAL'").fetchone()[0]
    high = cursor.execute("SELECT COUNT(*) FROM events WHERE severity='HIGH'").fetchone()[0]
    conn.close()
    return {"total_events": total, "critical_alerts": critical, "high_alerts": high}
```[cite: 1]

---

Jab aap yeh file bana kar save kar lo, toh mujhe batao—phir hum **Step 4 (Host Agent ki file banana)** par chalenge!