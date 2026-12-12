from pathlib import Path

p = Path("backend/main.py")
text = p.read_text(encoding="utf-8")

# 1. Import verify_tamper_chain alongside build_host_forensic_bundle
if "verify_tamper_chain" not in text:
    if "build_host_forensic_bundle" in text:
        text = text.replace(
            "build_host_forensic_bundle",
            "build_host_forensic_bundle, verify_tamper_chain",
            1,
        )
    else:
        anchor = "# --- 1. FastAPI App Initialization ---"
        imp = "from forensics.chain_of_custody import verify_tamper_chain\n\n"
        text = text.replace(anchor, imp + anchor, 1)

# 2. Add /api/v1/forensics/verify-tamper/{hostname} right after bundle route
route_code = '''

@app.get("/api/v1/forensics/verify-tamper/{hostname}")
async def verify_forensics_tamper(hostname: str, mutate_index: int | None = None):
    result = await asyncio.to_thread(
        verify_tamper_chain,
        DB_NAME,
        hostname,
        mutate_index,
    )
    return {"tamper_verification": result}
'''

if "/api/v1/forensics/verify-tamper/{hostname}" not in text:
    target = '@app.get("/api/v1/forensics/bundle/{hostname}")'
    idx = text.find(target)
    if idx != -1:
        next_def = text.find("\ndef ", idx + len(target))
        if next_def != -1:
            text = text[:next_def] + route_code + text[next_def:]
        else:
            text = text + route_code
    else:
        text = text + route_code

p.write_text(text, encoding="utf-8")
print("Updated backend/main.py successfully!")
