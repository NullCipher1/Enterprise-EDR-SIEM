import requests

base = "http://127.0.0.1:8000/api/v1/forensics/verify-tamper/DESKTOP-AVQ86GJ"
r1 = requests.get(base, timeout=10).json()["tamper_verification"]
r2 = requests.get(base + "?mutate_index=0", timeout=10).json()["tamper_verification"]

print("CLEAN:", r1.get("chain_status"), "Events:", r1.get("total_events_verified"))
print("TAMPERED:", r2.get("chain_status"), "Findings:", r2.get("tampered_event_count"))
if r2.get("tampered_findings"):
    print("First finding:", r2["tampered_findings"][0])
