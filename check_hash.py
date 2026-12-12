import hashlib, json, requests

evs = requests.get(
    "http://127.0.0.1:8000/api/v1/forensics/bundle/DESKTOP-AVQ86GJ",
    timeout=10,
).json()["forensic_bundle"]["forensic_events"]

e1, e2 = evs[0], evs[1]
print("E1 rec :", e1.get("record_sha256"))
print("E2 prev:", e2.get("prev_hash"))
print("Link ok:", e1.get("record_sha256") == e2.get("prev_hash"))

base = {k: v for k, v in e1.items() if k != "record_sha256"}
print("JSON sha256:", hashlib.sha256(json.dumps(base, sort_keys=True).encode()).hexdigest())

pipe_str = f"{e1.get('prev_hash')}|{e1.get('timestamp')}|{e1.get('hostname')}|{e1.get('event_id')}|{e1.get('command_line')}"
print("Pipe sha256:", hashlib.sha256(pipe_str.encode()).hexdigest())
