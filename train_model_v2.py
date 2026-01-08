import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib
import os

def train_production_model(csv_path):
    print(f"🚀 Loading dataset from {csv_path}...")
    df = pd.read_csv(csv_path)
    
    # The CSV has spaces around commas and column names.
    # Let's clean them up.
    df.columns = [c.strip() for c in df.columns]
    
    # Identify the index and result columns by partial match if necessary, 
    # but based on od -c, they are 'index' and 'Result' (with potential spaces)
    index_col = [c for c in df.columns if 'index' in c.lower()][0]
    result_col = [c for c in df.columns if 'result' in c.lower()][0]
    
    print(f"Cleaning columns: using {index_col} and {result_col}")
    
    X = df.drop(columns=[index_col, result_col])
    y = df[result_col]
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("🧠 Training Random Forest Classifier...")
    model = RandomForestClassifier(n_estimators=300, random_state=42)
    model.fit(X_train, y_train)
    
    y_pred = model.predict(X_test)
    print(f"✅ Training Complete. Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    print("\nClassification Report:\n", classification_report(y_test, y_pred))
    
    # Save model and feature list
    os.makedirs("detector/ml_model", exist_ok=True)
    joblib.dump(model, "detector/ml_model/phishing_model_v2.pkl")
    joblib.dump(X.columns.tolist(), "detector/ml_model/features_v2.pkl")
    
    print("💾 Model saved to detector/ml_model/phishing_model_v2.pkl")

if __name__ == "__main__":
    train_production_model("PhishingData.csv")
