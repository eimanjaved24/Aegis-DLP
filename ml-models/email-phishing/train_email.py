"""
Trains the email phishing classifier: TF-IDF text features combined
with structural/sender-mismatch features, using Logistic Regression
(per the FYP proposal's specified approach).
"""

import pandas as pd
import numpy as np
import joblib
from scipy.sparse import hstack, csr_matrix
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report,
)

from email_features import extract_structural_features, get_combined_text

DATA_PATH = "data/CEAS_08.csv/CEAS_08.csv"
MODEL_PATH = "email_model.joblib"


def main():
    print("Loading dataset...")
    df = pd.read_csv(DATA_PATH)
    df = df.dropna(subset=["label"])
    print(f"Loaded {len(df)} rows")
    print(f"Label distribution:\n{df['label'].value_counts()}")

    print("\nExtracting text and structural features...")
    texts = df.apply(get_combined_text, axis=1)
    structural = pd.DataFrame([
        extract_structural_features(row) for _, row in df.iterrows()
    ])
    y = df["label"].astype(int)

    print("Splitting train/test (80/20)...")
    (X_text_train, X_text_test,
     X_struct_train, X_struct_test,
     y_train, y_test) = train_test_split(
        texts, structural, y, test_size=0.2, random_state=42, stratify=y
    )

    print("Vectorizing text with TF-IDF...")
    vectorizer = TfidfVectorizer(
        max_features=5000, stop_words="english", ngram_range=(1, 2)
    )
    X_text_train_vec = vectorizer.fit_transform(X_text_train)
    X_text_test_vec = vectorizer.transform(X_text_test)

    print("Scaling structural features...")
    scaler = StandardScaler()
    X_struct_train_scaled = scaler.fit_transform(X_struct_train)
    X_struct_test_scaled = scaler.transform(X_struct_test)

    print("Combining text + structural features...")
    X_train = hstack([X_text_train_vec, csr_matrix(X_struct_train_scaled)])
    X_test = hstack([X_text_test_vec, csr_matrix(X_struct_test_scaled)])

    print("Training Logistic Regression...")
    clf = LogisticRegression(max_iter=1000, random_state=42, class_weight="balanced")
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

    # Save vectorizer, scaler, and model together -- all needed at predict time
    joblib.dump(
        {"vectorizer": vectorizer, "scaler": scaler, "model": clf,
         "structural_columns": list(structural.columns)},
        MODEL_PATH,
    )
    print(f"\nModel saved to {MODEL_PATH}")


if __name__ == "__main__":
    main()