import sqlite3

HIGH_RISK_BINARIES = (
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wmic.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "certutil.exe",
    "vssadmin.exe",
    "wevtutil.exe",
    "sc.exe",
    "net.exe",
    "net1.exe",
    "mimikatz",
)

SUSPICIOUS_CMD_TOKENS = {
    "-enc": 25,
    "-encodedcommand": 25,
    "bypass": 20,
    "hidden": 15,
    "-w hidden": 15,
    "-windowstyle hidden": 15,
    "downloadstring": 30,
    "invoke-expression": 25,
    "iex": 20,
    "delete shadows": 35,
    "shadowcopy": 30,
    "cl security": 35,
    "clear-log": 30,
    "/add": 20,
    "mimikatz": 40,
    "lsass": 30,
}

SUSPICIOUS_PATHS = (
    "\\users\\public\\",
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\programdata\\",
    "\\perflogs\\",
)


def compute_process_command_risk(event_id: int, process_path: str, command_line: str, source_ip: str) -> dict:
    proc = (process_path or "").lower()
    cmd = (command_line or "").lower()
    ip = (source_ip or "").strip()

    score = 0
    reasons = []

    if event_id in (1102,):
        score += 40
        reasons.append("Audit log clear event (1102)")
    elif event_id in (4625,):
        score += 25
        reasons.append("Failed authentication event (4625)")
    elif event_id in (4720, 7045):
        score += 30
        reasons.append(f"Persistence-related event ({event_id})")
    elif event_id == 4688:
        score += 10
        reasons.append("Process creation event (4688)")

    if any(b in proc or b in cmd for b in HIGH_RISK_BINARIES):
        score += 20
        reasons.append("High-risk binary / LOLBin detected")

    for token, pts in SUSPICIOUS_CMD_TOKENS.items():
        if token in cmd:
            score += pts
            reasons.append(f"Suspicious cmd pattern '{token}'")

    if len(command_line or "") >= 80:
        score += 15
        reasons.append("Long/obfuscated command line (>=80 chars)")
    elif len(command_line or "") >= 45:
        score += 8
        reasons.append("Elevated command line length (>=45 chars)")

    if any(p in proc or p in cmd for p in SUSPICIOUS_PATHS):
        score += 20
        reasons.append("Execution from temporary/public path")

    is_internal = (
        not ip
        or ip in ("127.0.0.1", "0.0.0.0", "::1", "-")
        or ip.startswith(("192.168.", "10.", "172.16."))
    )
    if not is_internal:
        score += 10
        reasons.append("External source IP address")

    final_score = min(100, score)
    if final_score >= 75:
        risk_tier = "CRITICAL_RISK"
    elif final_score >= 45:
        risk_tier = "HIGH_RISK"
    elif final_score >= 20:
        risk_tier = "MODERATE_RISK"
    else:
        risk_tier = "LOW_RISK"

    return {
        "process_cmd_risk_score": final_score,
        "process_cmd_risk_tier": risk_tier,
        "risk_indicators": reasons,
    }


def correlate_kill_chain(db_path: str, hostname: str, current_tactic: str, current_risk_score: int) -> dict:
    recent_tactics = set()
    recent_malicious_count = 0

    try:
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        rows = cur.execute(
            """SELECT tactic, severity, ml_verdict
               FROM events
               WHERE hostname = ?
               ORDER BY id DESC
               LIMIT 25""",
            (hostname,),
        ).fetchall()
        conn.close()

        for tac, sev, ml_v in rows:
            if tac:
                recent_tactics.add(tac)
            if sev in ("HIGH", "CRITICAL") or ml_v == "MALICIOUS":
                recent_malicious_count += 1
    except Exception:
        pass

    if current_tactic:
        recent_tactics.add(current_tactic)

    distinct_stages = len(recent_tactics)
    chain_bonus = 0
    if distinct_stages >= 3:
        chain_bonus = 20
        kill_chain_status = "MULTI_STAGE_KILL_CHAIN"
    elif distinct_stages == 2 and recent_malicious_count >= 2:
        chain_bonus = 12
        kill_chain_status = "CORRELATED_INTRUSION_CHAIN"
    elif recent_malicious_count >= 3:
        chain_bonus = 10
        kill_chain_status = "REPEATED_HOST_ANOMALY"
    else:
        kill_chain_status = "SINGLE_STAGE_OBSERVATION"

    compound_risk_score = min(100, current_risk_score + chain_bonus)

    return {
        "kill_chain_status": kill_chain_status,
        "distinct_tactics_count": distinct_stages,
        "correlated_tactics": sorted(list(recent_tactics)),
        "recent_malicious_events": recent_malicious_count,
        "compound_risk_score": compound_risk_score,
    }