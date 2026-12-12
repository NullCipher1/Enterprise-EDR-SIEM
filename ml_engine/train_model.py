import pandas as pd
import joblib
import os
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

def train_model(csv_path: str = "structured_telemetry.csv"):
    if not os.path.exists(csv_path):
        # Create dummy training data if CSV doesn't exist yet for seamless first run
        dummy_data = {
            "event_id": [4688, 4625, 1102, 4624, 4688],
            "command_line": ["powershell.exe", "net use", "clear-eventlog", "explorer.exe", "cmd /c -enc ABC"],
            "label": [0, 1, 1, 0, 1]
        }
        df = pd.DataFrame(dummy_data)
    else:
        df = pd.read_csv(csv_path)

    df['is_encoded'] = df['command_line'].str.contains('-enc|bypass|hidden', case=False, na=False).astype(int)
    df['is_failed'] = (df['event_id'] == 4625).astype(int)

    X = df[['event_id', 'is_encoded', 'is_failed']]
    y = df['label']

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X_train, y_train)

    joblib.dump(clf, "edr_model.pkl")
    print("[+] ML Threat Detection Model successfully trained and saved as edr_model.pkl")

if __name__ == "__main__":
    train_model()
```[cite: 1]

---

Jab aap yeh file bana kar save kar lein, toh mujhe batayein—phir hum **Step 6 (Frontend SOC Dashboard)** banayenge jo bilkul aakhri file hogi!