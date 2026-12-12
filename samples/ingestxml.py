import os
import re
import subprocess
import xml.etree.ElementTree as ET
import psutil
import requests

XML_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
XML_PATH = os.path.join("samples", "win11_real_events.xml")


def load_xml_events(xml_path: str):
    raw_xml = ""
    if os.path.exists(xml_path):
        with open(xml_path, "r", encoding="utf-8-sig", errors="ignore") as f:
            raw_xml = f.read().strip()

    event_blocks = re.findall(r"<Event\b.*?</Event>", raw_xml, flags=re.DOTALL | re.IGNORECASE)

    # If file is empty or has no <Event> tags yet, export fresh Windows 11 System XML events
    if not event_blocks:
        os.makedirs(os.path.dirname(xml_path), exist_ok=True)
        res = subprocess.run(
            ["wevtutil", "qe", "System", "/c:15", "/f:xml", "/rd:true"],
            capture_output=True,
            text=True,
            errors="ignore",
        )
        raw_xml = (res.stdout or "").strip()
        if raw_xml:
            with open(xml_path, "w", encoding="utf-8") as f:
                f.write(f"<Events>\n{raw_xml}\n</Events>")
            event_blocks = re.findall(r"<Event\b.*?</Event>", raw_xml, flags=re.DOTALL | re.IGNORECASE)

    if not event_blocks:
        raise RuntimeError("No <Event> blocks found in file or Windows System log.")

    wrapped_xml = f"<Events>{''.join(event_blocks)}</Events>"
    root = ET.fromstring(wrapped_xml)
    return root.findall(f".//{{{XML_NS}}}Event") or root.findall(".//Event")


events = load_xml_events(XML_PATH)
cpu = psutil.cpu_percent(interval=0.2)
ram = psutil.virtual_memory().percent

for i, ev in enumerate(events, start=1):
    eid_el = ev.find(f".//{{{XML_NS}}}EventID") or ev.find(".//EventID")
    tc_el = ev.find(f".//{{{XML_NS}}}TimeCreated") or ev.find(".//TimeCreated")
    comp_el = ev.find(f".//{{{XML_NS}}}Computer") or ev.find(".//Computer")
    prov_el = ev.find(f".//{{{XML_NS}}}Provider") or ev.find(".//Provider")
    lvl_el = ev.find(f".//{{{XML_NS}}}Level") or ev.find(".//Level")
    task_el = ev.find(f".//{{{XML_NS}}}Task") or ev.find(".//Task")
    data_els = ev.findall(f".//{{{XML_NS}}}Data") or ev.findall(".//Data")
    data_text = " ".join([d.text for d in data_els if d.text])

    payload = {
        "timestamp": tc_el.attrib.get("SystemTime", "2026-12-12T13:41:32Z") if tc_el is not None else "2026-12-12T13:41:32Z",
        "hostname": (comp_el.text if comp_el is not None and comp_el.text else "DESKTOP-AVQ86GJ"),
        "event_id": int(eid_el.text) if (eid_el is not None and eid_el.text and eid_el.text.isdigit()) else 1000,
        "event_desc": (data_text[:180] if data_text else "Windows System Event"),
        "process_path": "C:\\Windows\\System32\\svchost.exe",
        "command_line": f"{prov_el.attrib.get('Name', 'System') if prov_el is not None else 'System'}: {data_text}",
        "source_ip": "127.0.0.1",
        "cpu_usage": cpu,
        "ram_usage": ram,
        "level": int(lvl_el.text) if (lvl_el is not None and lvl_el.text and lvl_el.text.isdigit()) else 4,
        "task": int(task_el.text) if (task_el is not None and task_el.text and task_el.text.isdigit()) else 0,
    }

    r = requests.post("http://127.0.0.1:8000/api/v1/telemetry", json=payload, timeout=10)
    print(i, payload["hostname"], payload["event_id"], "->", r.status_code, r.json().get("severity"))