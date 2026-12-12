import sqlite3
from datetime import datetime


def init_containment_table(db_path: str):
    conn = sqlite3.connect(db_path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS containment_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            hostname TEXT,
            action TEXT,
            previous_status TEXT,
            new_status TEXT,
            triggered_by TEXT,
            reason TEXT,
            containment_mode TEXT DEFAULT 'SIMULATED_SAFE_MODE'
        )
    """)
    conn.commit()
    conn.close()


def log_containment_action(
    db_path: str,
    hostname: str,
    action: str,
    previous_status: str,
    new_status: str,
    triggered_by: str,
    reason: str,
    timestamp: str | None = None,
):
    init_containment_table(db_path)
    ts = timestamp or datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    conn = sqlite3.connect(db_path)
    conn.execute(
        """INSERT INTO containment_audit
           (timestamp, hostname, action, previous_status, new_status, triggered_by, reason, containment_mode)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            ts,
            hostname,
            action,
            previous_status,
            new_status,
            triggered_by,
            reason,
            "SIMULATED_SAFE_MODE",
        ),
    )
    conn.commit()
    conn.close()


def get_containment_logs(db_path: str, limit: int = 50) -> list[dict]:
    init_containment_table(db_path)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM containment_audit ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]