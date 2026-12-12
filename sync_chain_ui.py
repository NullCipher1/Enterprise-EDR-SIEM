from pathlib import Path

p = Path("frontend/index.html")
text = p.read_text(encoding="utf-8")

helper_code = '''function setChainUiState(statusLabel, isTampered) {
        const color = isTampered ? "var(--accent-red, #ff4d4f)" : "var(--accent-green)";
        const kpiEl = document.getElementById("kpiChainStatus");
        const fEl = document.getElementById("fStatus");
        if (kpiEl) {
          kpiEl.textContent = statusLabel;
          kpiEl.style.color = color;
        }
        if (fEl) {
          fEl.textContent = statusLabel;
          fEl.style.color = color;
        }
      }

      document.getElementById("verifyChainBtn").addEventListener("click",'''

target_verify = 'document.getElementById("verifyChainBtn").addEventListener("click",'
if "function setChainUiState(" not in text and target_verify in text:
    text = text.replace(target_verify, helper_code, 1)

# Ensure verifyChainBtn calls setChainUiState after refreshDashboard()
old_verify_tail = 'if (typeof refreshDashboard === "function") refreshDashboard();'
new_verify_tail = '''if (typeof refreshDashboard === "function") await refreshDashboard();
          const finalStatus = isTampered ? "TAMPER_DETECTED" : (v.chain_status || "VERIFIED_CHAIN");
          setChainUiState(finalStatus, isTampered);'''

if old_verify_tail in text and "setChainUiState(finalStatus, isTampered)" not in text:
    text = text.replace(old_verify_tail, new_verify_tail, 1)

# Ensure simTamperBtn sets kpiChainStatus and fStatus to TAMPER_DETECTED in red
sim_marker = 'document.getElementById("simTamperBtn").addEventListener("click",'
s_idx = text.find(sim_marker)
if s_idx != -1:
    res_set = 'resEl.style.color = "var(--accent-red, #ff4d4f)";'
    r_idx = text.find(res_set, s_idx)
    if r_idx != -1 and "setChainUiState(\"TAMPER_DETECTED\", true)" not in text[s_idx:r_idx + 200]:
        insert_pos = r_idx + len(res_set)
        text = text[:insert_pos] + '\n          setChainUiState("TAMPER_DETECTED", true);' + text[insert_pos:]

p.write_text(text, encoding="utf-8")
print("Synced kpiChainStatus and fStatus with tamper/verify states!")
