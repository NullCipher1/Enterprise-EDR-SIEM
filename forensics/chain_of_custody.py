import hashlib
import json
import sqlite3
from datetime import datetime


def compute_record_hash(payload: dict, prev_hash: str = "GENESIS") -> str:
    canonical = json.dumps(payload, sort_keys=True, default=str)
    raw = f"{prev_hash}|{canonical}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


FIELDS = (
    "id, timestamp, hostname, event_id, event_desc, process_path, command_line, source_ip, "
    "severity, level, technique, technique_name, tactic, rule_id, shodan_risk, ml_verdict, ml_confidence"
)


def seal_event(conn, row_id: int) -> None:
    """Stores the event's hash at the moment it is saved, chained per host."""
    cur = conn.cursor()
    cur.row_factory = sqlite3.Row
    ev = dict(cur.execute(f"SELECT {FIELDS} FROM events WHERE id = ?", (row_id,)).fetchone())
    last = conn.execute(
        "SELECT record_hash FROM event_hashes WHERE hostname = ? ORDER BY row_id DESC LIMIT 1",
        (ev["hostname"],),
    ).fetchone()
    prev = last[0] if last else "GENESIS"
    conn.execute(
        "INSERT INTO event_hashes (row_id, hostname, prev_hash, record_hash) VALUES (?, ?, ?, ?)",
        (row_id, ev["hostname"], prev, compute_record_hash(ev, prev)),
    )


def init_chain(db_path: str) -> None:
    """Creates the hash table. Existing events are sealed once, only while the table is empty."""
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS event_hashes "
        "(row_id INTEGER PRIMARY KEY, hostname TEXT, prev_hash TEXT, record_hash TEXT)"
    )
    if not conn.execute("SELECT 1 FROM event_hashes LIMIT 1").fetchone():
        for (row_id,) in conn.execute("SELECT id FROM events ORDER BY id").fetchall():
            seal_event(conn, row_id)
    conn.commit()
    conn.close()


def build_host_forensic_bundle(db_path: str, hostname: str) -> dict:
    """
    Builds a tamper-evident forensic evidence bundle for a specific host,
    including chained SHA-256 digests, recent events, and containment history.
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    agent_row = conn.execute(
        "SELECT * FROM agents WHERE hostname = ?",
        (hostname,),
    ).fetchone()

    event_rows = conn.execute(
        """SELECT id, timestamp, hostname, event_id, event_desc, process_path,
                  command_line, source_ip, severity, level, technique, technique_name,
                  tactic, rule_id, shodan_risk, ml_verdict, ml_confidence
           FROM events
           WHERE hostname = ?
           ORDER BY id ASC""",
        (hostname,),
    ).fetchall()

    stored = {
        r["row_id"]: r
        for r in conn.execute("SELECT * FROM event_hashes WHERE hostname = ?", (hostname,))
    }

    containment_rows = []
    try:
        containment_rows = conn.execute(
            """SELECT * FROM containment_audit
               WHERE hostname = ?
               ORDER BY id ASC""",
            (hostname,),
        ).fetchall()
    except Exception:
        containment_rows = []

    conn.close()

    chained_events = []
    for row in event_rows:
        ev = dict(row)
        saved = stored.pop(ev["id"], None)
        ev["prev_hash"] = saved["prev_hash"] if saved else None
        ev["record_sha256"] = saved["record_hash"] if saved else None
        chained_events.append(ev)

    chain_head_hash = chained_events[-1]["record_sha256"] if chained_events else "GENESIS"
    missing = sorted(stored)  # hashes whose event row has been deleted

    return {
        "generated_at": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
        "hostname": hostname,
        "agent_state": dict(agent_row) if agent_row else None,
        "integrity_verification": {
            "hash_algorithm": "SHA-256",
            "chain_status": "SEALED_AT_INGEST",
            "deleted_event_ids": missing,
            "genesis_anchor": "GENESIS",
            "chain_head_sha256": chain_head_hash,
            "total_chained_events": len(chained_events),
        },
        "containment_audit_trail": [dict(r) for r in containment_rows],
        "forensic_events": chained_events,
    }


def verify_tamper_chain(
    db_path: str,
    hostname: str,
    mutate_index: int | None = None,
) -> dict:
    """
    Recomputes the entire SHA-256 hash chain from GENESIS for a host.
    If mutate_index is provided, simulates an attacker modifying a historical
    event's command_line/event_desc in memory to prove tamper detection.
    """
    bundle = build_host_forensic_bundle(db_path, hostname)
    chained_events = bundle.get("forensic_events") or []

    working_events = [dict(ev) for ev in chained_events]
    if mutate_index is not None and 0 <= mutate_index < len(working_events):
        target = working_events[mutate_index]
        target["command_line"] = f"{target.get('command_line') or ''} --TAMPERED_BY_INTRUDER"

    expected_prev = "GENESIS"
    tampered_findings = []

    for idx, ev in enumerate(working_events):
        actual_prev = ev.get("prev_hash")
        actual_hash = ev.get("record_sha256")

        payload = {
            k: v
            for k, v in ev.items()
            if k not in ("prev_hash", "record_sha256")
        }
        recomputed_hash = compute_record_hash(payload, expected_prev)

        link_valid = actual_prev == expected_prev
        hash_valid = actual_hash == recomputed_hash

        if not link_valid or not hash_valid:
            tampered_findings.append(
                {
                    "chain_index": idx,
                    "event_row_id": ev.get("id"),
                    "event_id": ev.get("event_id"),
                    "timestamp": ev.get("timestamp"),
                    "reason": (
                        "PREV_HASH_BROKEN" if not link_valid else "RECORD_SHA256_MISMATCH"
                    ),
                    "expected_prev_hash": expected_prev,
                    "actual_prev_hash": actual_prev,
                    "expected_sha256": recomputed_hash,
                    "actual_sha256": actual_hash,
                }
            )

        # Keep walking the chain using stored hash so downstream breakage is also visible
        expected_prev = actual_hash if actual_hash else recomputed_hash

    for row_id in bundle["integrity_verification"]["deleted_event_ids"]:
        tampered_findings.append({"event_row_id": row_id, "reason": "EVENT_DELETED"})

    is_tampered = len(tampered_findings) > 0
    return {
        "verified_at": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
        "hostname": hostname,
        "hash_algorithm": "SHA-256",
        "genesis_anchor": "GENESIS",
        "chain_status": "TAMPER_DETECTED" if is_tampered else "VERIFIED_CHAIN",
        "tamper_detected": is_tampered,
        "total_events_verified": len(working_events),
        "tampered_event_count": len(tampered_findings),
        "chain_head_sha256": (
            chained_events[-1]["record_sha256"] if chained_events else "GENESIS"
        ),
        "tampered_findings": tampered_findings[:10],
    }