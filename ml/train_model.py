import os
import sys
import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix

INPUT_CSV = os.path.join("data", "processed_windows11_events.csv")
MODEL_PATH = os.path.join("ml", "edr_threat_model.joblib")

FEATURE_COLUMNS = [
    "event_id",
    "level",
    "task",
    "cmd_length",
    "has_encoded_flag",
    "is_external_ip",
]


def prepare_features(df: pd.DataFrame) -> pd.DataFrame:
    data = df.copy()
    for col in FEATURE_COLUMNS:
        if col not in data.columns:
            data[col] = 0
    return data[FEATURE_COLUMNS].fillna(0)


def train_and_save_model(csv_path: str = INPUT_CSV, model_path: str = MODEL_PATH):
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Processed CSV not found at: {csv_path}. Run Step 1 first.")

    print(f"[*] Loading dataset from: {csv_path}")
    df = pd.read_csv(csv_path)

    if "label" not in df.columns:
        raise ValueError("Missing 'label' column in CSV dataset.")

    X = prepare_features(df)
    y = df["label"].astype(int)

    if y.nunique() < 2:
        raise ValueError("Dataset must contain both normal (0) and attack (1) samples to train classifier.")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", RandomForestClassifier(
            n_estimators=150,
            max_depth=12,
            random_state=42,
            class_weight="balanced"
        ))
    ])

    print("[*] Training ML Threat Detection Model (Random Forest Pipeline)...")
    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    acc = accuracy_score(y_test, y_pred)

    print(f"\n[+] Model Accuracy on Test Set: {acc * 100:.2f}%")
    print("\n--- Confusion Matrix ---")
    print(confusion_matrix(y_test, y_pred))
    print("\n--- Classification Report ---")
    print(classification_report(y_test, y_pred, target_names=["Normal (0)", "Attack (1)"], zero_division=0))

    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    artifact = {
        "model": pipeline,
        "features": FEATURE_COLUMNS,
        "model_version": "1.0.0"
    }
    joblib.dump(artifact, model_path)
    print(f"[+] Saved trained ML model artifact to: {model_path}")


if __name__ == "__main__":
    try:
        train_and_save_model()
    except Exception as e:
        print(f"[-] Training Error: {e}")
        sys.exit(1)