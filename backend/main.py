import os
import sys
import asyncio
import sqlite3
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

# Ensure project root is on sys.path so modules can always be imported
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from ml.predictor import predictor  # noqa: E402
from threat_intel.shodan_engine import enrich_ip_with_shodan  # noqa: E402
from detection.correlation_engine import compute_process_command_risk, correlate_kill_chain  # noqa: E402
from detection.deception_engine import detect_deception_activity  # noqa: E402
from detection.behavioral_drift import compute_behavioral_drift  # noqa: E402
from forensics.chain_of_custody import build_host_forensic_bundle, init_chain, seal_event, verify_tamper_chain  # noqa: E402
from response.containment_engine import (  # noqa: E402
    init_containment_table,
    log_containment_action,
    get_containment_logs,
)

# --- 1. FastAPI App Initialization ---
app = FastAPI(
    title="Enterprise Windows 11 EDR & SIEM Platform",
    version="4.4.0",
    description="Real-Time Telemetry, ML Detection, Kill-Chain Correlation, Deception Honeytokens, Behavioral Drift, Shodan Intel, Containment Audit & Tamper-Evident Forensics"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_NAME = os.path.join(PROJECT_ROOT, "sysmon_logs.db")


# --- 2. Pydantic Schemas ---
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
    level: int = 0
    task: int = 0


# --- 3. Database Initialization with Schema Safe Migration ---
def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("PRAGMA table_info(events)")
    existing_cols = [col[1] for col in cursor.fetchall()]

    if existing_cols and "technique_name" not in existing_cols:
        conn.execute("DROP TABLE IF EXISTS events")
        existing_cols = []

    conn.execute("""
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
            level INTEGER,
            technique TEXT,
            technique_name TEXT,
            tactic TEXT,
            rule_id TEXT,
            shodan_risk TEXT,
            ml_verdict TEXT DEFAULT 'BENIGN',
            ml_confidence REAL DEFAULT 0.0
        )
    """)

    if existing_cols:
        if "ml_verdict" not in existing_cols:
            conn.execute("ALTER TABLE events ADD COLUMN ml_verdict TEXT DEFAULT 'BENIGN'")
        if "ml_confidence" not in existing_cols:
            conn.execute("ALTER TABLE events ADD COLUMN ml_confidence REAL DEFAULT 0.0")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS agents (
            hostname TEXT PRIMARY KEY,
            status TEXT,
            last_seen TEXT,
            ip_address TEXT
        )
    """)
    conn.commit()
    conn.close()
    init_containment_table(DB_NAME)


init_db()
init_chain(DB_NAME)


# --- 4. Serve Frontend Dashboard ---
@app.get("/")
def serve_dashboard():
    frontend_path = os.path.join(PROJECT_ROOT, "frontend", "index.html")
    if os.path.exists(frontend_path):
        return FileResponse(frontend_path)
    return {
        "status": "Online",
        "platform": "Enterprise Windows 11 EDR & SIEM v4.4.0",
        "message": "API active. Add frontend/index.html or visit /docs for interactive API testing."
    }


# --- 5. Threat Intelligence Enrichment (Shodan Engine) ---
def check_shodan_reputation(ip: str) -> str:
    intel = enrich_ip_with_shodan(ip)
    return intel.get("summary", "Unknown Threat Intel")


# --- 6. MITRE ATT&CK Dictionary & Mapping Engine ---
MITRE_ATTACK_DICT = {
    "T1070.001": "Indicator Removal on Host: Clear Windows Event Logs",
    "T1490": "Inhibit System Recovery (Shadow Copy Deletion)",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1218": "Signed Script Proxy Execution / Bypass",
    "T1110": "Brute Force Authentication",
    "T1136.001": "Create Account: Local Account Creation",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1078": "Valid Accounts (Initial Access)",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1003": "OS Credential Dumping",
    "T1005": "Data from Local System (Honeytoken / Decoy Access)",
}


def map_mitre_and_level(event: TelemetryEvent):
    cmd = (event.command_line or "").lower()
    if event.event_id == 1102:
        tech = "T1070.001"
        return "CRITICAL", 14, tech, MITRE_ATTACK_DICT[tech], "Defense Evasion", "RULE-255561"
    if "wevtutil" in cmd and ("cl" in cmd or "clear-log" in cmd):
        tech = "T1070.001"
        return "CRITICAL", 14, tech, MITRE_ATTACK_DICT[tech], "Defense Evasion", "RULE-255562"
    if "vssadmin" in cmd or "wmic shadowcopy" in cmd or "bcdedit" in cmd:
        tech = "T1490"
        return "CRITICAL", 14, tech, MITRE_ATTACK_DICT[tech], "Defense Evasion / Impact", "RULE-255563"
    if "disable-realtimemonitoring" in cmd or "windefend" in cmd or "sc stop" in cmd:
        tech = "T1562.001"
        return "CRITICAL", 13, tech, MITRE_ATTACK_DICT[tech], "Defense Evasion", "RULE-255564"
    if "mimikatz" in cmd:
        tech = "T1003"
        return "CRITICAL", 13, tech, MITRE_ATTACK_DICT[tech], "Credential Access", "RULE-255566"
    suspicious_flags = "-enc" in cmd or "bypass" in cmd or "-windowstyle hidden" in cmd
    if suspicious_flags and ("powershell" in cmd or "pwsh" in cmd):
        tech = "T1059.001"
        return "CRITICAL", 13, tech, MITRE_ATTACK_DICT[tech], "Execution", "RULE-255567"
    if suspicious_flags:
        tech = "T1218"
        return "CRITICAL", 13, tech, MITRE_ATTACK_DICT[tech], "Defense Evasion / Execution", "RULE-255565"
    if event.event_id == 4625:
        tech = "T1110"
        return "HIGH", 10, tech, MITRE_ATTACK_DICT[tech], "Credential Access", "RULE-255510"
    if event.event_id == 4720:
        tech = "T1136.001"
        return "HIGH", 11, tech, MITRE_ATTACK_DICT[tech], "Persistence", "RULE-255520"
    if event.event_id == 7045:
        tech = "T1543.003"
        return "HIGH", 12, tech, MITRE_ATTACK_DICT[tech], "Persistence", "RULE-255530"
    if event.event_id == 4624:
        tech = "T1078"
        return "INFO", 3, tech, MITRE_ATTACK_DICT[tech], "Initial Access", "RULE-255501"

    # no rule matched: record it without claiming an ATT&CK technique
    return "INFO", 3, "", "No rule matched", "", "RULE-NONE"


def write_event_to_db(
    event: TelemetryEvent,
    severity: str,
    level: int,
    technique: str,
    technique_name: str,
    tactic: str,
    rule_id: str,
    shodan_info: str,
    ml_verdict: str,
    ml_confidence: float,
):
    conn = sqlite3.connect(DB_NAME)
    inserted = conn.execute(
        """INSERT INTO events
           (timestamp, hostname, event_id, event_desc, process_path, command_line, source_ip,
            severity, level, technique, technique_name, tactic, rule_id, shodan_risk,
            ml_verdict, ml_confidence)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            event.timestamp, event.hostname, event.event_id, event.event_desc,
            event.process_path, event.command_line, event.source_ip,
            severity, level, technique, technique_name, tactic, rule_id, shodan_info,
            ml_verdict, ml_confidence
        )
    )
    seal_event(conn, inserted.lastrowid)

    cur = conn.cursor()
    cur.execute("SELECT status FROM agents WHERE hostname = ?", (event.hostname,))
    row = cur.fetchone()
    prev_status = row[0] if row else "Online"

    if severity == "CRITICAL":
        agent_status = "ISOLATED"
    else:
        agent_status = prev_status

    conn.execute("""
        INSERT INTO agents (hostname, status, last_seen, ip_address)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(hostname) DO UPDATE SET
            status=excluded.status,
            last_seen=excluded.last_seen,
            ip_address=excluded.ip_address
    """, (event.hostname, agent_status, event.timestamp, event.source_ip))

    conn.commit()
    conn.close()

    if agent_status == "ISOLATED" and prev_status != "ISOLATED":
        log_containment_action(
            db_path=DB_NAME,
            hostname=event.hostname,
            action="AUTO_ISOLATE",
            previous_status=prev_status,
            new_status="ISOLATED",
            triggered_by="SIEM_AUTO_POLICY",
            reason=f"Critical threat ({technique} / {rule_id}): {event.command_line}",
            timestamp=event.timestamp,
        )

    return agent_status


# --- 7. API Endpoints ---
@app.post("/api/v1/telemetry", status_code=201)
async def ingest_telemetry(event: TelemetryEvent):
    try:
        severity, level, technique, technique_name, tactic, rule_id = map_mitre_and_level(event)
        ml_result = await asyncio.to_thread(predictor.predict_event, event.model_dump())
        shodan_info = await asyncio.to_thread(check_shodan_reputation, event.source_ip)

        deception = detect_deception_activity(event.process_path, event.command_line)
        drift = await asyncio.to_thread(
            compute_behavioral_drift,
            DB_NAME, event.hostname, event.event_id, event.cpu_usage, event.ram_usage
        )
        proc_risk = compute_process_command_risk(
            event.event_id, event.process_path, event.command_line, event.source_ip
        )
        kill_chain = await asyncio.to_thread(
            correlate_kill_chain,
            DB_NAME, event.hostname, tactic, proc_risk["process_cmd_risk_score"]
        )

        effective_severity = severity
        effective_level = level
        effective_technique = technique
        effective_technique_name = technique_name
        effective_tactic = tactic
        effective_rule_id = rule_id

        if deception["deception_triggered"]:
            effective_severity = "CRITICAL"
            effective_level = max(effective_level, 14)
            effective_technique = "T1005"
            effective_technique_name = MITRE_ATTACK_DICT["T1005"]
            effective_tactic = "Collection / Deception Breach"
            effective_rule_id = "RULE-DECEPTION-001"
        elif kill_chain["compound_risk_score"] >= 85 and effective_severity != "CRITICAL":
            effective_severity = "CRITICAL"
            effective_level = max(effective_level, 13)
        elif drift["behavioral_drift_score"] >= 60 and effective_severity in ("INFO", "MEDIUM"):
            effective_severity = "HIGH"
            effective_level = max(effective_level, 11)
        elif ml_result["ml_verdict"] == "MALICIOUS" and ml_result["ml_confidence"] >= 0.80 and effective_severity == "MEDIUM":
            effective_severity = "HIGH"
            effective_level = max(effective_level, 10)

        agent_status = await asyncio.to_thread(
            write_event_to_db,
            event, effective_severity, effective_level,
            effective_technique, effective_technique_name, effective_tactic, effective_rule_id,
            shodan_info, ml_result["ml_verdict"], ml_result["ml_confidence"]
        )

        return {
            "status": "success",
            "severity": effective_severity,
            "level": effective_level,
            "technique": effective_technique,
            "technique_name": effective_technique_name,
            "tactic": effective_tactic,
            "rule_id": effective_rule_id,
            "threat_intel": shodan_info,
            "ml_prediction": ml_result,
            "deception_analysis": deception,
            "behavioral_drift": drift,
            "risk_analysis": {**proc_risk, **kill_chain},
            "agent_command": "isolate" if agent_status == "ISOLATED" else "none"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/ml-predict")
async def ml_predict_endpoint(event: TelemetryEvent):
    try:
        result = await asyncio.to_thread(predictor.predict_event, event.model_dump())
        return {"status": "success", "ml_prediction": result}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/threat-intel/shodan/{ip}")
async def shodan_ip_lookup(ip: str):
    try:
        intel = await asyncio.to_thread(enrich_ip_with_shodan, ip)
        return {"status": "success", "shodan": intel}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/forensics/bundle/{hostname}")
async def forensic_bundle_endpoint(hostname: str):
    try:
        bundle = await asyncio.to_thread(build_host_forensic_bundle, DB_NAME, hostname)
        return {"status": "success", "forensic_bundle": bundle}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/incidents")
async def get_incidents_summary():
    def build_incidents():
        conn = sqlite3.connect(DB_NAME)
        conn.row_factory = sqlite3.Row
        agents = conn.execute("SELECT * FROM agents").fetchall()
        incidents = []

        for ag in agents:
            host = ag["hostname"]
            recent = conn.execute(
                """SELECT timestamp, event_id, severity, technique, tactic, command_line, ml_verdict, ml_confidence
                   FROM events
                   WHERE hostname = ?
                   ORDER BY id DESC
                   LIMIT 10""",
                (host,),
            ).fetchall()

            tactics_seen = sorted({r["tactic"] for r in recent if r["tactic"]})
            malicious_hits = sum(1 for r in recent if r["severity"] in ("HIGH", "CRITICAL") or r["ml_verdict"] == "MALICIOUS")

            incidents.append({
                "hostname": host,
                "status": ag["status"],
                "ip_address": ag["ip_address"],
                "last_seen": ag["last_seen"],
                "observed_tactics": tactics_seen,
                "tactic_stages_count": len(tactics_seen),
                "recent_high_or_ml_hits": malicious_hits,
                "kill_chain_assessment": (
                    "MULTI_STAGE_KILL_CHAIN" if len(tactics_seen) >= 3
                    else "CORRELATED_INTRUSION_CHAIN" if len(tactics_seen) == 2 and malicious_hits >= 2
                    else "MONITORING"
                ),
                "latest_events": [dict(r) for r in recent[:5]],
            })

        conn.close()
        return {"count": len(incidents), "incidents": incidents}

    return await asyncio.to_thread(build_incidents)


@app.get("/api/v1/containment-logs")
async def containment_audit_endpoint(limit: int = 50):
    try:
        logs = await asyncio.to_thread(get_containment_logs, DB_NAME, limit)
        return {"status": "success", "count": len(logs), "logs": logs}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/alerts")
async def get_alerts(limit: int = 100):
    def fetch_rows():
        conn = sqlite3.connect(DB_NAME)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        conn.close()
        alerts = [dict(row) for row in rows]
        for a in alerts:
            a["risk"] = compute_process_command_risk(
                a["event_id"], a["process_path"], a["command_line"], a["source_ip"]
            )
        return alerts
    return await asyncio.to_thread(fetch_rows)


@app.get("/api/v1/agents")
async def get_agents():
    def fetch_agents():
        conn = sqlite3.connect(DB_NAME)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM agents").fetchall()
        conn.close()
        return [dict(row) for row in rows]
    return await asyncio.to_thread(fetch_agents)


@app.post("/api/v1/agents/{hostname}/isolate")
async def toggle_isolation(hostname: str):
    def update_isolation():
        conn = sqlite3.connect(DB_NAME)
        cur = conn.cursor()
        cur.execute("SELECT status FROM agents WHERE hostname = ?", (hostname,))
        row = cur.fetchone()
        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail="Agent not found")

        prev_status = row[0]
        new_status = "Online" if prev_status == "ISOLATED" else "ISOLATED"
        conn.execute("UPDATE agents SET status = ? WHERE hostname = ?", (new_status, hostname))
        conn.commit()
        conn.close()

        log_containment_action(
            db_path=DB_NAME,
            hostname=hostname,
            action="MANUAL_RELEASE" if new_status == "Online" else "MANUAL_ISOLATE",
            previous_status=prev_status,
            new_status=new_status,
            triggered_by="SOC_ANALYST_API",
            reason="Manual host containment toggle via API/Dashboard",
        )
        return new_status

    status = await asyncio.to_thread(update_isolation)
    return {"hostname": hostname, "status": status}


@app.get("/api/v1/dashboard-summary")
async def get_dashboard_summary():
    def fetch_summary():
        conn = sqlite3.connect(DB_NAME)
        cur = conn.cursor()
        total = cur.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        level_12_plus = cur.execute("SELECT COUNT(*) FROM events WHERE level >= 12").fetchone()[0]
        auth_fail = cur.execute("SELECT COUNT(*) FROM events WHERE event_id = 4625").fetchone()[0]
        auth_success = cur.execute("SELECT COUNT(*) FROM events WHERE event_id = 4624").fetchone()[0]
        ml_malicious = cur.execute("SELECT COUNT(*) FROM events WHERE ml_verdict = 'MALICIOUS'").fetchone()[0]

        tactics_rows = cur.execute("SELECT tactic, COUNT(*) FROM events GROUP BY tactic").fetchall()
        hosts_rows = cur.execute("SELECT hostname, status FROM agents").fetchall()
        conn.close()

        return {
            "total": total,
            "level_12_plus": level_12_plus,
            "auth_failure": auth_fail,
            "auth_success": auth_success,
            "ml_malicious": ml_malicious,
            "tactics": {r[0]: r[1] for r in tactics_rows},
            "agents": {r[0]: r[1] for r in hosts_rows}
        }
    return await asyncio.to_thread(fetch_summary)

@app.get("/api/v1/forensics/verify-tamper/{hostname}")
async def verify_forensics_tamper(hostname: str, mutate_index: int | None = None):
    result = await asyncio.to_thread(
        verify_tamper_chain,
        DB_NAME,
        hostname,
        mutate_index,
    )
    return {"tamper_verification": result}
