"""Sends new Sysmon events (IDs 1, 3, 11) to the SIEM backend.

  python sysmon_collector.py           show events only, nothing is sent
  python sysmon_collector.py --send    send them to the backend
Run from an Administrator CMD. Uses only the Python standard library.
"""
import json, os, re, socket, subprocess, sys, time, urllib.request
import xml.etree.ElementTree as ET

API = "https://web-production-80354c37.up.railway.app/api/v1/telemetry"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SECRET = re.compile(r"(?i)((?:password|passwd|pwd|token|apikey|api_key|secret)\s*[=: ]\s*)\S+")


def query(*args):
    out = subprocess.run(["wevtutil", "qe", CHANNEL, "/f:xml", *args], capture_output=True)
    if out.returncode:
        raise SystemExit("Cannot read the Sysmon log. Run CMD as Administrator.\n"
                         + out.stderr.decode(errors="replace"))
    return parse(out.stdout.decode("utf-8", errors="replace"))


def parse(xml):
    events = []
    for e in ET.fromstring(f"<Events>{xml}</Events>"):
        system = e.find(f"{NS}System")
        data = {d.get("Name"): d.text or "" for d in e.iter(f"{NS}Data")}
        events.append((int(system.find(f"{NS}EventRecordID").text),
                       int(system.find(f"{NS}EventID").text), data))
    return events


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def to_payload(eid, d, ip):
    image = d.get("Image", "")
    if eid == 1:
        desc, cmd = "Sysmon: Process Create", d.get("CommandLine", "")
    elif eid == 3:
        desc = "Sysmon: Network Connection"
        cmd = f"{image} -> {d.get('DestinationIp')}:{d.get('DestinationPort')} {d.get('DestinationHostname', '')}"
    else:
        desc, cmd = "Sysmon: File Created", f"{image} created {d.get('TargetFilename', '')}"
    return {"timestamp": d.get("UtcTime", "")[:19].replace(" ", "T"), "hostname": socket.gethostname(),
            "event_id": eid, "event_desc": desc, "process_path": image,
            "command_line": SECRET.sub(r"\1***", cmd)[:1000], "source_ip": ip,
            "cpu_usage": 0, "ram_usage": 0}


def own(d):
    # skip this script and its wevtutil calls, or it would report itself forever
    return (d.get("ProcessId") == str(os.getpid()) or d.get("ParentProcessId") == str(os.getpid())
            or d.get("Image", "").lower().endswith("wevtutil.exe"))


def main():
    send, ip = "--send" in sys.argv, local_ip()
    newest = query("/c:1", "/rd:true")
    last = newest[0][0] if newest else 0
    print(("SENDING to backend" if send else "PREVIEW only") + ". Press Ctrl+C to stop.")
    while True:
        for record, eid, data in query("/c:50", f"/q:*[System[(EventID=1 or EventID=3 or EventID=11) and EventRecordID>{last}]]"):
            last = record
            if own(data):
                continue
            payload = to_payload(eid, data, ip)
            print(f"EID {eid}: {payload['command_line'][:90]}")
            if send:
                try:
                    req = urllib.request.Request(API, json.dumps(payload).encode(), {"Content-Type": "application/json"})
                    urllib.request.urlopen(req, timeout=10).close()
                except OSError as err:
                    print("   not sent:", err)
        time.sleep(5)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
