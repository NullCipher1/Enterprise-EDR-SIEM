import os
import random
from datetime import datetime, timedelta
import xml.etree.ElementTree as ET
from xml.dom import minidom

OUTPUT_XML = os.path.join("data", "sample_windows11_events.xml")

EVENT_TEMPLATES = [
    # --- BENIGN / NORMAL EVENTS (Label = 0) ---
    {
        "event_id": 4624,
        "level": 0,
        "task": 12544,
        "keywords": "0x8020000000000000",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_data": {
            "SubjectUserName": "SYSTEM",
            "TargetUserName": "AdminUser",
            "LogonType": "2",
            "ProcessName": "C:\\Windows\\System32\\winlogon.exe",
            "CommandLine": "winlogon.exe",
            "IpAddress": "127.0.0.1",
            "AttackLabel": "0",
            "AttackCategory": "Normal"
        }
    },
    {
        "event_id": 4688,
        "level": 0,
        "task": 13312,
        "keywords": "0x8020000000000000",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_data": {
            "SubjectUserName": "AdminUser",
            "NewProcessName": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "CommandLine": "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" --no-startup-window",
            "ParentProcessName": "C:\\Windows\\explorer.exe",
            "IpAddress": "192.168.1.15",
            "AttackLabel": "0",
            "AttackCategory": "Normal"
        }
    },
    {
        "event_id": 4688,
        "level": 0,
        "task": 13312,
        "keywords": "0x8020000000000000",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_data": {
            "SubjectUserName": "AdminUser",
            "NewProcessName": "C:\\Windows\\System32\\svchost.exe",
            "CommandLine": "C:\\Windows\\system32\\svchost.exe -k netsvcs -p",
            "ParentProcessName": "C:\\Windows\\System32\\services.exe",
            "IpAddress": "127.0.0.1",
            "AttackLabel": "0",
            "AttackCategory": "Normal"
        }
    },

    # --- ATTACK / MALICIOUS EVENTS (Label = 1) ---
    {
        "event_id": 4625,
        "level": 2,
        "task": 12544,
        "keywords": "0x8010000000000000",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_data": {
            "SubjectUserName": "-",
            "TargetUserName": "Administrator",
            "LogonType": "3",
            "ProcessName": "C:\\Windows\\System32\\lsass.exe",
            "CommandLine": "NTLM Brute Force Authentication Attempt",
            "IpAddress": "185.220.101.42",
            "AttackLabel": "1",
            "AttackCategory": "BruteForce"
        }
    },
    {
        "event_id": 4688,
        "level": 2,
        "task": 13312,
        "keywords": "0x8020000000000000",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_data": {
            "SubjectUserName": "AdminUser",
            "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -NoP -NonI -W Hidden -Exec Bypass -enc JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0AA==",
            "ParentProcessName": "C:\\Windows\\System32\\cmd.exe",
            "IpAddress": "45.33.32.156",
            "AttackLabel": "1",
            "AttackCategory": "EncodedPowerShell"
        }
    },
    {
        "event_id": 1102,
        "level": 1,
        "task": 104,
        "keywords": "0x8020000000000000",
        "channel": "Security",
        "provider": "Microsoft-Windows-Eventlog",
        "event_data": {
            "SubjectUserName": "AdminUser",
            "ProcessName": "C:\\Windows\\System32\\wevtutil.exe",
            "CommandLine": "wevtutil.exe cl Security",
            "IpAddress": "127.0.0.1",
            "AttackLabel": "1",
            "AttackCategory": "DefenseEvasion_LogClear"
        }
    },
    {
        "event_id": 4688,
        "level": 1,
        "task": 13312,
        "keywords": "0x8020000000000000",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_data": {
            "SubjectUserName": "SYSTEM",
            "NewProcessName": "C:\\Windows\\System32\\vssadmin.exe",
            "CommandLine": "vssadmin.exe delete shadows /all /quiet",
            "ParentProcessName": "C:\\Windows\\System32\\cmd.exe",
            "IpAddress": "127.0.0.1",
            "AttackLabel": "1",
            "AttackCategory": "Ransomware_ShadowDelete"
        }
    },
    {
        "event_id": 7045,
        "level": 2,
        "task": 0,
        "keywords": "0x8080000000000000",
        "channel": "System",
        "provider": "Service Control Manager",
        "event_data": {
            "ServiceName": "WinDefendUpdaterSvc",
            "ImagePath": "C:\\Users\\Public\\payload_svc.exe",
            "CommandLine": "sc create WinDefendUpdaterSvc binPath= C:\\Users\\Public\\payload_svc.exe",
            "IpAddress": "91.132.147.20",
            "AttackLabel": "1",
            "AttackCategory": "Persistence_Service"
        }
    },
    {
        "event_id": 4720,
        "level": 2,
        "task": 13824,
        "keywords": "0x8020000000000000",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_data": {
            "SubjectUserName": "AdminUser",
            "TargetUserName": "backdoor_admin$",
            "CommandLine": "net user backdoor_admin$ P@ssw0rd123 /add",
            "IpAddress": "192.168.1.99",
            "AttackLabel": "1",
            "AttackCategory": "Persistence_Account"
        }
    }
]


def generate_windows_event_xml(num_events: int = 500, output_path: str = OUTPUT_XML):
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    root = ET.Element("Events")
    base_time = datetime.now() - timedelta(hours=4)

    weights = [0.30, 0.25, 0.15, 0.06, 0.07, 0.04, 0.05, 0.04, 0.04]

    for idx in range(1, num_events + 1):
        template = random.choices(EVENT_TEMPLATES, weights=weights, k=1)[0]
        event_time = (base_time + timedelta(seconds=idx * random.randint(2, 15))).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        event_el = ET.SubElement(root, "Event", xmlns="http://schemas.microsoft.com/win/2004/08/events/event")
        sys_el = ET.SubElement(event_el, "System")

        ET.SubElement(sys_el, "Provider", Name=template["provider"])
        ET.SubElement(sys_el, "EventID").text = str(template["event_id"])
        ET.SubElement(sys_el, "Version").text = "2"
        ET.SubElement(sys_el, "Level").text = str(template["level"])
        ET.SubElement(sys_el, "Task").text = str(template["task"])
        ET.SubElement(sys_el, "Keywords").text = template["keywords"]
        ET.SubElement(sys_el, "TimeCreated", SystemTime=event_time)
        ET.SubElement(sys_el, "EventRecordID").text = str(10000 + idx)
        ET.SubElement(sys_el, "Channel").text = template["channel"]
        ET.SubElement(sys_el, "Computer").text = "WIN11-ENT-HOST01"

        data_el = ET.SubElement(event_el, "EventData")
        for key, val in template["event_data"].items():
            d = ET.SubElement(data_el, "Data", Name=key)
            d.text = val

    xml_str = ET.tostring(root, encoding="utf-8")
    pretty_xml = minidom.parseString(xml_str).toprettyxml(indent="  ")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(pretty_xml)

    print(f"[+] Successfully generated {num_events} Windows 11 XML events at: {output_path}")


if __name__ == "__main__":
    generate_windows_event_xml(num_events=500)