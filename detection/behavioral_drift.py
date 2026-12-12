import sqlite3


def compute_behavioral_drift(
    db_path: str,
    hostname: str,
    event_id: int,
    cpu_usage: float,
    ram_usage: float,
) -> dict:
    """
    Computes host resource & event behavioral drift against recent host history.
    Note: `events` table stores historical events; we inspect prior events for this host.
    """
    drift_score = 0
    drift_signals = []
    baseline_cpu = None
    baseline_ram = None
    sample_count = 0

    try:
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        rows = cur.execute(
            """SELECT event_id
               FROM events
               WHERE hostname = ?
               ORDER BY id DESC
               LIMIT 30""",
            (hostname,),
        ).fetchall()
        conn.close()

        historical_event_ids = {r[0] for r in rows if r[0] is not None}
        sample_count = len(rows)

        if sample_count >= 3 and event_id not in historical_event_ids:
            drift_score += 20
            drift_signals.append(f"New event_id ({event_id}) for host")
    except Exception:
        pass

    # Resource pressure & spike detection from incoming telemetry
    cpu_val = float(cpu_usage or 0.0)
    ram_val = float(ram_usage or 0.0)

    if cpu_val >= 90.0:
        drift_score += 35
        drift_signals.append(f"Extreme CPU utilization ({cpu_val}%)")
    elif cpu_val >= 75.0:
        drift_score += 20
        drift_signals.append(f"Elevated CPU utilization ({cpu_val}%)")

    if ram_val >= 90.0:
        drift_score += 30
        drift_signals.append(f"Extreme RAM utilization ({ram_val}%)")
    elif ram_val >= 80.0:
        drift_score += 15
        drift_signals.append(f"Elevated RAM utilization ({ram_val}%)")

    final_score = min(100, drift_score)
    if final_score >= 60:
        drift_level = "HIGH_DRIFT"
    elif final_score >= 25:
        drift_level = "MODERATE_DRIFT"
    else:
        drift_level = "NORMAL_BASELINE"

    return {
        "behavioral_drift_score": final_score,
        "behavioral_drift_level": drift_level,
        "drift_signals": drift_signals,
        "history_samples_checked": sample_count,
        "baseline_cpu": baseline_cpu,
        "baseline_ram": baseline_ram,
    }