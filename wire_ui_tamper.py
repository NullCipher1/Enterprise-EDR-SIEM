from pathlib import Path

p = Path("frontend/index.html")
text = p.read_text(encoding="utf-8")

start_marker = 'document.getElementById("verifyChainBtn").addEventListener("click",'
end_marker = 'document.getElementById("simTamperBtn").addEventListener("click",'

s_idx = text.find(start_marker)
e_idx = text.find(end_marker)

if s_idx != -1 and e_idx != -1:
    # Find end of simTamperBtn listener
    after_sim = text.find("});", e_idx)
    if after_sim != -1:
        end_pos = after_sim + 3
        new_handlers = '''document.getElementById("verifyChainBtn").addEventListener("click", async () => {
        const resEl = document.getElementById("tamperResult");
        try {
          const data = await safeJson(`/api/v1/forensics/verify-tamper/${encodeURIComponent(selectedHost)}`);
          const v = data.tamper_verification || {};
          const isTampered = Boolean(v.tamper_detected) || v.chain_status === "TAMPER_DETECTED";
          resEl.style.color = isTampered ? "var(--accent-red, #ff4d4f)" : "var(--accent-green)";
          resEl.textContent = isTampered
            ? `TAMPER DETECTED on ${selectedHost}: findings=${v.tampered_event_count || 0}, events=${v.total_events_verified || 0}, reason=${(v.tampered_findings && v.tampered_findings[0] && v.tampered_findings[0].reason) || "CHAIN_MISMATCH"}`
            : `Verified ${selectedHost}: status=${v.chain_status || "VERIFIED_CHAIN"}, events=${v.total_events_verified || 0}, head=${String(v.chain_head_sha256 || "").slice(0, 24)}...`;
          if (typeof refreshDashboard === "function") refreshDashboard();
        } catch (err) {
          resEl.style.color = "var(--accent-red, #ff4d4f)";
          resEl.textContent = `Verification error: ${err.message}`;
        }
      });

      document.getElementById("simTamperBtn").addEventListener("click", async () => {
        const resEl = document.getElementById("tamperResult");
        try {
          const data = await safeJson(`/api/v1/forensics/verify-tamper/${encodeURIComponent(selectedHost)}?mutate_index=0`);
          const v = data.tamper_verification || {};
          const f0 = (v.tampered_findings && v.tampered_findings[0]) || null;
          resEl.style.color = "var(--accent-red, #ff4d4f)";
          resEl.textContent = f0
            ? `TAMPER DETECTED (${f0.reason}) on ${selectedHost} | idx=${f0.chain_index}, event_id=${f0.event_id}, expected=${String(f0.expected_sha256 || "").slice(0, 16)}... vs actual=${String(f0.actual_sha256 || "").slice(0, 16)}...`
            : `Tamper check complete on ${selectedHost}: status=${v.chain_status || "TAMPER_DETECTED"}`;
        } catch (err) {
          resEl.style.color = "var(--accent-red, #ff4d4f)";
          resEl.textContent = `Tamper check error: ${err.message}`;
        }
      });'''
        text = text[:s_idx] + new_handlers + text[end_pos:]
        p.write_text(text, encoding="utf-8")
        print("Updated frontend/index.html successfully!")
    else:
        print("Could not find end of simTamperBtn listener.")
else:
    print("Markers not found in frontend/index.html.")
