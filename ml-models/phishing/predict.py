"""
Loads the trained phishing URL model and exposes predict(url).
No hardcoded bypass -- the model makes the call using all extracted
features (structural + ecommerce-brand-similarity/typosquat signal).
"""

import joblib
import pandas as pd
from features import extract_features

MODEL_PATH = "model.joblib"

_model = None


def _get_model():
    global _model
    if _model is None:
        _model = joblib.load(MODEL_PATH)
    return _model


def predict(url: str) -> dict:
    model = _get_model()
    features = extract_features(url)
    X = pd.DataFrame([features])

    prediction = model.predict(X)[0]
    proba = model.predict_proba(X)[0]

    confidence = float(proba[1]) if prediction == 1 else float(proba[0])

    return {
        "is_phishing": bool(prediction == 1),
        "confidence": round(confidence, 4),
    }


if __name__ == "__main__":
    test_urls = [
        # General legitimate
        "https://www.google.com",
        "https://github.com",
        "https://docs.google.com/document/",
        "https://claude.ai/",
        # Real ecommerce/payment/courier brands
        "https://www.daraz.pk/products/12345",
        "https://www.paypal.com/login",
        "https://easypaisa.com.pk/",
        "https://www.tcsexpress.com/track",
        # Real phishing pattern
        "http://allegrolokalnie.pl-checkout28321.com",
        # Typosquats of ecommerce-relevant brands
        "http://daraz-refund.pk/verify",
        "http://paypa1.com/login",
        "http://easypaisa-secure.com.pk/account",
        "http://tcsexpress-tracking.com/order/confirm",
    ]
    for u in test_urls:
        result = predict(u)
        print(f"{u} -> {result}")