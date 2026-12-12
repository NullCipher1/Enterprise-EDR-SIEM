from pathlib import Path
import re

p = Path("frontend/index.html")
text = p.read_text(encoding="utf-8")

# 1. Replace setChainUiState with a stronger version that sets !important color and tracks override state
old_fn_pattern = re.compile(
    r'function setChainUiState\([^\)]*\)\s*\{.*?\n\s*\}',
    re.DOTALL
)

new_fn = '''window.__tamperOverrideHost = window.__tamperOverrideHost || null;

      function applyStatusElementStyle(el, label, isTampered) {
        if (!el) return;
        el.textContent = label;
        const cssVal = isTampered ? "var(--accent-red, #ff4d4f)" : "var(--accent-green)";
        el.style.setProperty("color", cssVal, "important");
      }

      function setChainUiState(statusLabel, isTampered) {
        applyStatusElementStyle(document.getElementById("kpiChainStatus"), statusLabel, isTampered);
        applyStatusElementStyle(document.getElementById("fStatus"), statusLabel, isTampered);
      }'''

if old_fn_pattern.search(text):
    text = old_fn_pattern.sub(new_fn, text, count=1)

# 2. Inside verifyChainBtn listener, clear tamper override before refreshing/verifying
verify_start = text.find('document.getElementById("verifyChainBtn").addEventListener("click",')
if verify_start != -1:
    try_pos = text.find("try {", verify_start)
    if try_pos != -1 and "window.__tamperOverrideHost = null;" not in text[verify_start:try_pos + 120]:
        ins = try_pos + len("try {")
        text = text[:ins] + "\n          window.__tamperOverrideHost = null;" + text[ins:]

# 3. Inside simTamperBtn listener, set tamper override for selectedHost
sim_start = text.find('document.getElementById("simTamperBtn").addEventListener("click",')
if sim_start != -1:
    target_call = 'setChainUiState("TAMPER_DETECTED", true);'
    c_pos = text.find(target_call, sim_start)
    if c_pos != -1 and "window.__tamperOverrideHost = selectedHost;" not in text[sim_start:c_pos + 150]:
        text = text[:c_pos] + "window.__tamperOverrideHost = selectedHost;\n          " + text[c_pos:]

# 4. Guard lines around kpiChainStatus and fStatus in refresh/loadForensics so tamper override stays visible
text = text.replace(
    'document.getElementById("kpiChainStatus").textContent = forensics.status;',
    'const __isOverride = window.__tamperOverrideHost && window.__tamperOverrideHost === selectedHost;\n        applyStatusElementStyle(document.getElementById("kpiChainStatus"), __isOverride ? "TAMPER_DETECTED" : forensics.status, __isOverride ? true : forensics.status !== "VERIFIED_CHAIN");'
)

text = text.replace(
    'document.getElementById("fStatus").textContent = forensics.status;',
    'const __isOverrideF = window.__tamperOverrideHost && window.__tamperOverrideHost === selectedHost;\n        applyStatusElementStyle(document.getElementById("fStatus"), __isOverrideF ? "TAMPER_DETECTED" : forensics.status, __isOverrideF ? true : forensics.status !== "VERIFIED_CHAIN");'
)

p.write_text(text, encoding="utf-8")
print("Updated tamper override logic in frontend/index.html successfully!")
