CANARY_TRAP_INDICATORS = (
    "decoy_passwords",
    "decoy_finance",
    "honeypot",
    "canary_token",
    "canary_",
    "ssh_keys_backup",
    "vault_master",
    "aws_credentials_trap",
    "admin_backup_trap",
)


def detect_deception_activity(process_path: str, command_line: str) -> dict:
    """
    Checks whether a process or command line touches honeytoken / decoy / canary traps.
    """
    proc = (process_path or "").lower()
    cmd = (command_line or "").lower()
    combined = f"{proc} {cmd}"

    matched_traps = [trap for trap in CANARY_TRAP_INDICATORS if trap in combined]
    triggered = len(matched_traps) > 0

    return {
        "deception_triggered": triggered,
        "deception_score": 100 if triggered else 0,
        "matched_traps": matched_traps,
        "deception_verdict": "HONEYTOKEN_BREACH" if triggered else "NO_TRAP_HIT",
    }