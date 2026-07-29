"""
Feature extraction for the Aegis-DLP email phishing classifier.

Two kinds of signal:
1. TF-IDF text features (subject + body) -- captures phishing language
   patterns (urgency, generic greetings, requests for sensitive info).
2. Structural/header-derived features -- things that aren't about word
   choice at all: does the email contain a URL, how long is it, does
   the display name impersonate a known brand while the actual sending
   address doesn't match that brand's real domain.

Note: full SPF/DKIM/DMARC authentication checks require live email
headers from the Gmail/Graph API at runtime and aren't available in
this historical training data -- those run as a separate deterministic
rule layer inside the actual Email DLP module, not as ML features here.
Display-name-vs-address mismatch IS learnable from this data though,
since it's just string structure, and is included below.
"""

import re

import pandas as pd

SUSPICIOUS_KEYWORDS = [
    "verify", "urgent", "suspended", "confirm", "immediately", "action required",
    "click here", "update your", "account will be", "limited time",
    "security alert", "unusual activity", "restricted", "reactivate",
    "refund", "invoice", "payment failed", "expire",
]

# Reuse the same ecommerce-relevant brand scope as the URL classifier,
# since that's this project's threat model -- brands attackers would
# plausibly impersonate in a sender display name.
BRAND_KEYWORDS = [
    "paypal", "amazon", "dhl", "fedex", "ups", "shopify", "ebay", "aliexpress",
    "daraz", "easypaisa", "jazzcash", "tcs express", "tcsexpress",
    "leopards courier", "hbl", "ubl", "meezan bank", "bank alfalah",
]


def _clean_text(text: str) -> str:
    if pd.isna(text):
        return ""
    text = str(text)
    text = re.sub(r"<[^>]+>", " ", text)          # strip HTML tags
    text = re.sub(r"http\S+|www\.\S+", " URL ", text)  # normalize URLs to a token
    text = re.sub(r"\s+", " ", text)               # collapse whitespace
    return text.strip().lower()


def _parse_sender(sender_field: str) -> tuple:
    """
    Parses a 'Display Name <email@domain.com>' style field.
    Returns (display_name, email_domain), both lowercased, empty string
    if not found.
    """
    if pd.isna(sender_field):
        return "", ""
    sender_field = str(sender_field)

    match = re.match(r"^(.*?)<([^>]+)>$", sender_field.strip())
    if match:
        display_name = match.group(1).strip().strip('"').lower()
        email = match.group(2).strip().lower()
    else:
        display_name = ""
        email = sender_field.strip().lower()

    domain = email.split("@")[-1] if "@" in email else ""
    return display_name, domain


def _sender_brand_mismatch(display_name: str, domain: str) -> int:
    """
    Flags when the display name references a known brand but the
    sending domain doesn't match that brand at all -- e.g.
    "PayPal Support" <random123@gmail.com>.
    """
    for brand in BRAND_KEYWORDS:
        brand_key = brand.replace(" ", "")
        if brand in display_name and brand_key not in domain:
            return 1
    return 0


def extract_structural_features(row: pd.Series) -> dict:
    raw_subject = row.get("subject", "")
    raw_subject = "" if pd.isna(raw_subject) else str(raw_subject)

    subject = _clean_text(row.get("subject", ""))
    body = _clean_text(row.get("body", ""))
    display_name, domain = _parse_sender(row.get("sender", ""))

    full_text = subject + " " + body
    num_urls = int(row["urls"]) if "urls" in row and not pd.isna(row["urls"]) else int(
        "url" in full_text
    )

    return {
        "subject_length": len(subject),
        "body_length": len(body),
        "has_url": int(num_urls > 0 or "url" in full_text),
        "num_suspicious_keywords": sum(
            full_text.count(kw) for kw in SUSPICIOUS_KEYWORDS
        ),
        "sender_brand_mismatch": _sender_brand_mismatch(display_name, domain),
        "exclamation_count": full_text.count("!"),
        "all_caps_word_count": sum(
            1 for w in raw_subject.split() if w.isupper() and len(w) > 2
        ),
    }


def get_combined_text(row: pd.Series) -> str:
    """The text that gets fed into TF-IDF -- subject + body, cleaned."""
    return _clean_text(row.get("subject", "")) + " " + _clean_text(row.get("body", ""))