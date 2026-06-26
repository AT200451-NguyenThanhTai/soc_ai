import pickle
from pathlib import Path

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

DATASET = "/home/tai/soc_ai/soc_dataset_final.csv"
MODEL_DIR = Path("/home/tai/soc_ai/soc_models")
MODEL_DIR.mkdir(exist_ok=True)

df = pd.read_csv(DATASET)

print("[+] Dataset shape:", df.shape)
print("[+] Label distribution:")
print(df["label"].value_counts())

X = df.drop(columns=["label"])
y = df["label"]

feature_names = list(X.columns)

label_encoder = LabelEncoder()
y_encoded = label_encoder.fit_transform(y)

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

X_train, X_test, y_train, y_test = train_test_split(
    X_scaled,
    y_encoded,
    test_size=0.2,
    random_state=42,
    stratify=y_encoded
)

model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1
)

print("[+] Training Random Forest SOC model...")
model.fit(X_train, y_train)

y_pred = model.predict(X_test)

print("[+] Accuracy:", accuracy_score(y_test, y_pred))
print("[+] Classification report:")
print(classification_report(
    y_test,
    y_pred,
    target_names=label_encoder.classes_,
    digits=4
))

print("[+] Confusion matrix:")
print(confusion_matrix(y_test, y_pred))

with open(MODEL_DIR / "random_forest_soc.pkl", "wb") as f:
    pickle.dump(model, f)

with open(MODEL_DIR / "scaler_soc.pkl", "wb") as f:
    pickle.dump(scaler, f)

with open(MODEL_DIR / "label_encoder_soc.pkl", "wb") as f:
    pickle.dump(label_encoder, f)

with open(MODEL_DIR / "feature_names_soc.pkl", "wb") as f:
    pickle.dump(feature_names, f)

print("[+] Saved SOC AI model to:", MODEL_DIR)
