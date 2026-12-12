import os
import sys
import argparse
import xml.etree.ElementTree as ET
import pandas as pd

DEFAULT_XML = os.path.join("data", "sample_windows11_events.xml")
DEFAULT_CSV = os.path.join("data", "processed_windows11_events.csv")


def strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def auto_label_event(event_id: int, command_line: str, process_path: str) -> tuple[int, str]:
    cmd = (command_line or "").lower()
    proc = (process_path or "").lower()

    if event_id == 1102 or ("wevtutil" in cmd and "cl" in cmd):
        return 1, "DefenseEvasion_LogClear"
    if "vssadmin" in cmd or "wmic shadowcopy" in cmd or "bcdedit" in cmd:
        return 1, "Ransomware_ShadowDelete"
    if "-enc" in cmd or "bypass" in cmd or "mimikatz" in cmd or "-w hidden" in cmd or "-windowstyle hidden" in cmd:
        return 1, "EncodedPowerShell"
    if "disable-realtimemonitoring" in cmd or "windefend" in cmd:
        return 1, "DefenseEvasion_DisableAV"
    if event_id == 4625:
        return 1, "BruteForce"
    if event_id == 7045 and ("\\users\\" in proc or "\\temp\\" in proc or "\\public\\" in proc or "payload" in cmd):
        return 1, "Persistence_Service"
    if event_id == 4720:
        return 1, "Persistence_Account"
    return 0, "Normal"


def parse_windows_xml_to_csv(xml_path: str, csv_path: str) -> pd.DataFrame:
    if not os.path.exists(xml_path):
        raise FileNotFoundError(f"XML file not found at: {xml_path}")

    print(f"[*] Parsing Windows Event XML: {xml_path}")
    tree = ET.parse(xml_path)
    root = tree.getroot()

    records = []

    for elem in root.iter():
        if strip_ns(elem.tag) != "Event":
            continue

        record = {
            "record_id": "",
            "timestamp": "",
            "hostname": "UNKNOWN-HOST",
            "channel": "",
            "provider": "",
            "event_id": 0,
            "level": 0,
            "task": 0,
            "subject_user": "",
            "target_user": "",
            "process_path": "",
            "command_line": "",
            "source_ip": "127.0.0.1",
            "cmd_length": 0,
            "has_encoded_flag": 0,
            "is_external_ip": 0,
            "label": 0,
            "attack_category": "Normal"
        }

        event_data_map = {}

        for child in elem:
            c_name = strip_ns(child.tag)

            if c_name == "System":
                for sys_child in child:
                    s_name = strip_ns(sys_child.tag)
                    if s_name == "Provider":
                        record["provider"] = sys_child.attrib.get("Name", "")
                    elif s_name == "EventID" and sys_child.text:
                        record["event_id"] = int(sys_child.text.strip())
                    elif s_name == "Level" and sys_child.text:
                        record["level"] = int(sys_child.text.strip())
                    elif s_name == "Task" and sys_child.text:
                        record["task"] = int(sys_child.text.strip())
                    elif s_name == "TimeCreated":
                        record["timestamp"] = sys_child.attrib.get("SystemTime", "")
                    elif s_name == "EventRecordID" and sys_child.text:
                        record["record_id"] = sys_child.text.strip()
                    elif s_name == "Channel" and sys_child.text:
                        record["channel"] = sys_child.text.strip()
                    elif s_name == "Computer" and sys_child.text:
                        record["hostname"] = sys_child.text.strip()

            elif c_name == "EventData":
                for idx, data_node in enumerate(child):
                    key = data_node.attrib.get("Name", f"param_{idx}")
                    val = (data_node.text or "").strip()
                    event_data_map[key] = val

        record["subject_user"] = event_data_map.get("SubjectUserName", "")
        record["target_user"] = event_data_map.get("TargetUserName", "")
        record["process_path"] = (
            event_data_map.get("NewProcessName")
            or event_data_map.get("ProcessName")
            or event_data_map.get("ImagePath")
            or event_data_map.get("Image")
            or "N/A"
        )
        record["command_line"] = (
            event_data_map.get("CommandLine")
            or event_data_map.get("ServiceName")
            or "N/A"
        )
        ip = event_data_map.get("IpAddress") or event_data_map.get("SourceAddress") or "127.0.0.1"
        record["source_ip"] = ip if ip not in ("-", "::1", "") else "127.0.0.1"

        cmd_lower = record["command_line"].lower()
        record["cmd_length"] = len(record["command_line"])
        record["has_encoded_flag"] = 1 if any(flag in cmd_lower for flag in ("-enc", "bypass", "hidden", "mimikatz", "wevtutil", "vssadmin")) else 0
        record["is_external_ip"] = 0 if (
            record["source_ip"].startswith(("127.", "192.168.", "10.", "172.16."))
        ) else 1

        if "AttackLabel" in event_data_map:
            record["label"] = int(event_data_map["AttackLabel"])
            record["attack_category"] = event_data_map.get("AttackCategory", "Unknown")
        else:
            lbl, cat = auto_label_event(record["event_id"], record["command_line"], record["process_path"])
            record["label"] = lbl
            record["attack_category"] = cat

        records.append(record)

    df = pd.DataFrame(records)
    os.makedirs(os.path.dirname(csv_path), exist_ok=True)
    df.to_csv(csv_path, index=False, encoding="utf-8")

    print(f"[+] Extracted {len(df)} events -> Saved structured CSV to: {csv_path}")
    print("\n--- Dataset Summary (Label Distribution) ---")
    print(df["attack_category"].value_counts().to_string())
    return df


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Convert Windows Event Log / ETL XML to Structured CSV")
    parser.add_argument("--xml", default=DEFAULT_XML, help="Path to input Windows Event XML file")
    parser.add_argument("--csv", default=DEFAULT_CSV, help="Path to output CSV file")
    args = parser.parse_args()

    try:
        parse_windows_xml_to_csv(args.xml, args.csv)
    except Exception as e:
        print(f"[-] ETL Error: {e}")
        sys.exit(1)