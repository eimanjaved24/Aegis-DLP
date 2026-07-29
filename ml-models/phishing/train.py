"""
Trains a Random Forest phishing URL classifier on data/training_data.csv
(columns: url, label -- 1=phishing, 0=legitimate) and saves the trained
model to model.joblib.
"""

import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

from features import extract_features_batch

DATA_PATH = "data/training_data.csv"
MODEL_PATH = "model.joblib"


def main():
    print("Loading dataset...")
    df = pd.read_csv(DATA_PATH)
    df = df.dropna(subset=["url", "label"])
    print(f"Loaded {len(df)} rows")

    print("Extracting features (this can take a minute for 100k+ URLs)...")
    feature_dicts = extract_features_batch(df["url"])
    X = pd.DataFrame(feature_dicts)
    y = df["label"].astype(int)

    print("Splitting train/test (80/20)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("Training RandomForestClassifier...")
    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    print("Evaluating on test set...")
    y_pred = clf.predict(X_test)

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)

    print("\n--- Results ---")
    print(f"Accuracy:  {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall:    {rec:.4f}")
    print(f"F1 Score:  {f1:.4f}")
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    print("\nFull classification report:")
    print(classification_report(y_test, y_pred, target_names=["legitimate", "phishing"]))

    # Feature importance -- useful for your FYP writeup/explainability
    importances = pd.Series(clf.feature_importances_, index=X.columns)
    print("\nTop feature importances:")
    print(importances.sort_values(ascending=False).head(10))

    joblib.dump(clf, MODEL_PATH)
    print(f"\nModel saved to {MODEL_PATH}")


if __name__ == "__main__":
    main()
