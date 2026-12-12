import os
import joblib
import pandas as pd

MODEL_PATH = os.path.join(os.path.dirname(__file__), "edr_threat_model.joblib")

DEFAULT_FEATURES = [
    "event_id",
    "level",
    "task",
    "cmd_length",
    "has_encoded_flag",
    "is_external_ip",
]


class ThreatPredictor:
    def __init__(self, model_path: str = MODEL_PATH):
        self.model_path = model_path
        self.pipeline = None
        self.features = DEFAULT_FEATURES
        self.model_version = "1.0.0"
        self._load_model()

    def _load_model(self):
        if os.path.exists(self.model_path):
            artifact = joblib.load(self.model_path)
            if isinstance(artifact, dict) and "model" in artifact:
                self.pipeline = artifact["model"]
                self.features = artifact.get("features", DEFAULT_FEATURES)
                self.model_version = artifact.get("model_version", "1.0.0")
            else:
                self.pipeline = artifact

    def predict_event(self, event_dict: dict) -> dict:
        cmd = str(event_dict.get("command_line", "") or "")
        ip = str(event_dict.get("source_ip", "127.0.0.1") or "127.0.0.1").strip()

        cmd_lower = cmd.lower()
        has_encoded = 1 if any(
            flag in cmd_lower
            for flag in ("-enc", "bypass", "hidden", "mimikatz", "wevtutil", "vssadmin")
        ) else 0
        is_ext_ip = 0 if ip.startswith(("127.", "192.168.", "10.", "172.16.", "0.0.0.0", "::1")) else 1

        row = {
            "event_id": int(event_dict.get("event_id", 0) or 0),
            "level": int(event_dict.get("level", 0) or 0),
            "task": int(event_dict.get("task", 0) or 0),
            "cmd_length": len(cmd),
            "has_encoded_flag": has_encoded,
            "is_external_ip": is_ext_ip,
        }

        if self.pipeline is None:
            # Safe fallback if model file hasn't been trained yet
            is_malicious = bool(has_encoded or row["event_id"] in (1102, 4625, 4720, 7045))
            score = 0.85 if is_malicious else 0.10
            return {
                "ml_label": 1 if is_malicious else 0,
                "ml_verdict": "MALICIOUS" if is_malicious else "BENIGN",
                "ml_confidence": round(score, 4),
                "model_version": "heuristic-fallback",
            }

        df_input = pd.DataFrame([row])[self.features]
        pred = int(self.pipeline.predict(df_input)[0])

        if hasattr(self.pipeline, "predict_proba"):
            proba = self.pipeline.predict_proba(df_input)[0]
            confidence = float(proba[1] if pred == 1 else proba[0])
        else:
            confidence = 1.0

        return {
            "ml_label": pred,
            "ml_verdict": "MALICIOUS" if pred == 1 else "BENIGN",
            "ml_confidence": round(confidence, 4),
            "model_version": self.model_version,
        }


predictor = ThreatPredictor()