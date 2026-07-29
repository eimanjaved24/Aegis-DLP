"""
Loads the trained email phishing classifier and exposes
predict(subject, body, sender, urls=0) -> {'is_phishing', 'confidence'}.
"""

import joblib
import pandas as pd
from scipy.sparse import hstack, csr_matrix

from email_features import extract_structural_features, get_combined_text

MODEL_PATH = "email_model.joblib"

_bundle = None


def _get_bundle():
    global _bundle
    if _bundle is None:
        _bundle = joblib.load(MODEL_PATH)
    return _bundle


def predict(subject: str, body: str, sender: str = "", urls: int = 0) -> dict:
    bundle = _get_bundle()
    vectorizer = bundle["vectorizer"]
    scaler = bundle["scaler"]
    model = bundle["model"]
    struct_columns = bundle["structural_columns"]

    row = pd.Series({"subject": subject, "body": body, "sender": sender, "urls": urls})

    text = get_combined_text(row)
    text_vec = vectorizer.transform([text])

    struct_feats = extract_structural_features(row)
    struct_df = pd.DataFrame([struct_feats])[struct_columns]
    struct_scaled = scaler.transform(struct_df)

    X = hstack([text_vec, csr_matrix(struct_scaled)])

    prediction = model.predict(X)[0]
    proba = model.predict_proba(X)[0]
    confidence = float(proba[1]) if prediction == 1 else float(proba[0])

    return {
        "is_phishing": bool(prediction == 1),
        "confidence": round(confidence, 4),
    }


if __name__ == "__main__":
    test_cases = [
        {
            "subject": "Your Daraz order refund is ready",
            "body": "Dear customer, your refund of Rs 4500 is pending. Click here to verify your account immediately or it will be suspended.",
            "sender": '"Daraz Support" <random123@gmail.com>',
            "urls": 1,
        },
        {
            "subject": "Meeting notes from yesterday",
            "body": "Hi team, attaching the notes from our sync. Let me know if I missed anything.",
            "sender": "Sarah Ahmed <sarah.ahmed@company.com>",
            "urls": 0,
        },
        {
            "subject": "URGENT: Your PayPal account will be suspended",
            "body": "We detected unusual activity. Verify your identity now to avoid permanent suspension of your account.",
            "sender": '"PayPal Security" <security@paypa1-verify.com>',
            "urls": 1,
        },
    ]
    for case in test_cases:
        result = predict(**case)
        print(f"{case['subject'][:50]!r} -> {result}")