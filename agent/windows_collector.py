import time
import socket
import psutil
import requests

try:
    import win32evtlog
    WINDOWS_AVAILABLE = True
except ImportError:
    WINDOWS_AVAILABLE = False

SIEM_URL = "http://127.0.0.1:8000/api/v1/telemetry"
HOSTNAME = socket.gethostname()

MONITORED_IDS = {
    4624: ("Successful Logon", 3, 12544),
    4625: ("Failed Logon (Potential Brute Force)", 10, 12544),
    4688: ("New Process Created", 6, 13312),
    4720: ("User Account Created", 11, 13824),
    1102: ("Audit Log Cleared (Defense Evasion)", 14, 104),
    7045: ("New Service Installed (Persistence)", 12, 0),
}


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def send_telemetry(payload: dict):
    try:
        res = requests.post(SIEM_URL, json=payload, timeout=3)
        if res.status_code == 201:
            data = res.json()
            ml_info = data.get("ml_prediction", {})
            verdict = ml_info.get("ml_verdict", "N/A")
            conf = ml_info.get("ml_confidence", 0.0)
            print(
                f"[+] Sent Event {payload['event_id']} | Severity: {data.get('severity')} "
                f"| MITRE: {data.get('technique')} | ML: {verdict} ({conf})"
            )
            if data.get("agent_command") == "isolate":
                print(f"[!] ALERT: HOST {HOSTNAME} MARKED ISOLATED BY SIEM POLICY!")
    except Exception as e:
        print(f"[-] SIEM Connection failed: {e}")


def run_simulation_mode():
    print(f"[*] Running Windows 11 Host Collector in Simulation Mode on {HOSTNAME}...")
    local_ip = get_local_ip()
    step = 0

    while True:
        step += 1
        # Every 6th cycle sends a sample suspicious PowerShell event for demo visibility
        if step % 6 == 0:
            payload = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "hostname": HOSTNAME,
                "event_id": 4688,
                "event_desc": "New Process Created",
                "process_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "command_line": "powershell.exe -NoP -W Hidden -Exec Bypass -enc SQBFAFgA",
                "source_ip": local_ip,
                "cpu_usage": psutil.cpu_percent(),
                "ram_usage": psutil.virtual_memory().percent,
                "level": 13,
                "task": 13312,
            }
        else:
            payload = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "hostname": HOSTNAME,
                "event_id": 4688,
                "event_desc": "New Process Created",
                "process_path": "C:\\Windows\\System32\\cmd.exe",
                "command_line": "cmd.exe /c whoami",
                "source_ip": local_ip,
                "cpu_usage": psutil.cpu_percent(),
                "ram_usage": psutil.virtual_memory().percent,
                "level": 6,
                "task": 13312,
            }

        send_telemetry(payload)
        time.sleep(4)


def start_host_agent():
    if not WINDOWS_AVAILABLE:
        run_simulation_mode()
        return

    server = "localhost"
    log_type = "Security"

    try:
        hand = win32evtlog.OpenEventLog(server, log_type)
    except Exception as e:
        print(f"[!] Warning: Unable to open Security Log (Admin privileges required). Error: {e}")
        print("[*] Switching to simulation mode for continuous telemetry flow...")
        run_simulation_mode()
        return

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    seen = set()
    print(f"[*] Windows 11 EDR Host Collector Active on {HOSTNAME} (Monitoring Security Event IDs)...")

    while True:
        try:
            events = win32evtlog.ReadEventLog(hand, flags, 0)
            if events:
                for ev in events:
                    eid = ev.EventID & 0xFFFF
                    rec = ev.RecordNumber
                    if rec not in seen and eid in MONITORED_IDS:
                        seen.add(rec)
                        desc, default_lvl, default_task = MONITORED_IDS[eid]
                        strings = ev.StringInserts or []
                        ip_val = strings[18] if len(strings) > 18 and strings[18] not in ("", "-", "::1") else get_local_ip()
                        payload = {
                            "timestamp": ev.TimeGenerated.isoformat(),
                            "hostname": HOSTNAME,
                            "event_id": eid,
                            "event_desc": desc,
                            "process_path": strings[5] if len(strings) > 5 else "C:\\Windows\\System32\\Unknown.exe",
                            "command_line": " ".join(strings[:6]) if strings else desc,
                            "source_ip": ip_val,
                            "cpu_usage": psutil.cpu_percent(),
                            "ram_usage": psutil.virtual_memory().percent,
                            "level": default_lvl,
                            "task": default_task,
                        }
                        send_telemetry(payload)
        except Exception:
            pass
        time.sleep(2)


if __name__ == "__main__":
    start_host_agent()