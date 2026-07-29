"""
Feature extraction for the Aegis-DLP phishing URL classifier.

Scope: Aegis-DLP targets ecommerce organizations. The brand list below
is deliberately scoped to what ecommerce sales/support agents actually
encounter and what attackers actually spoof in this sector -- payment
gateways, couriers/logistics, and ecommerce platforms -- covering both
international services and Pakistan-market-specific ones, since this
is a Pakistan-based deployment context. This is NOT an attempt to
cover "every brand on the internet" -- that doesn't scale and isn't
the threat model. It's a targeted list matching the proposal's own
documented threat vectors (order confirmations, refund requests,
vendor communications, payment spoofing).
"""

import re
import difflib
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "secure", "update",
    "confirm", "banking", "signin", "password", "billing",
    "order", "refund", "invoice", "payment", "delivery", "tracking",
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "shorte.st"
]

# International -- payment gateways
INTL_PAYMENT = [
    "paypal.com", "stripe.com", "visa.com", "mastercard.com",
    "americanexpress.com", "pay.google.com", "apple.com",
]

# International -- ecommerce platforms
INTL_ECOMMERCE = [
    "amazon.com", "ebay.com", "shopify.com", "aliexpress.com",
    "etsy.com", "woocommerce.com",
]

# International -- couriers/logistics
INTL_COURIERS = [
    "dhl.com", "fedex.com", "ups.com", "aramex.com",
]

# Pakistan -- payment & financial
PK_PAYMENT = [
    "easypaisa.com.pk", "jazzcash.com.pk", "hbl.com", "ubldigital.com",
    "meezanbank.com", "bankalfalah.com", "sadapay.pk", "nayapay.com",
]

# Pakistan -- ecommerce platforms
PK_ECOMMERCE = [
    "daraz.pk", "foodpanda.pk", "olx.com.pk", "pakwheels.com", "telemart.pk",
]

# Pakistan -- couriers/logistics
PK_COURIERS = [
    "tcsexpress.com", "leopardscourier.com", "trax.com.pk",
    "postex.pk", "callcourier.com.pk",
]

KNOWN_BRAND_DOMAINS = (
    INTL_PAYMENT + INTL_ECOMMERCE + INTL_COURIERS
    + PK_PAYMENT + PK_ECOMMERCE + PK_COURIERS
)

IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)


def _brand_similarity(domain: str) -> tuple:
    """
    Edit-distance similarity against the ecommerce-relevant brand list.
    Returns (best_ratio, is_suspicious_typosquat). is_suspicious is
    True only when similarity is high but it's NOT an exact/subdomain
    match -- that gap is the actual typosquat signature.
    """
    if not domain:
        return 0.0, 0

    best_ratio = 0.0
    exact_or_subdomain_match = False

    for brand in KNOWN_BRAND_DOMAINS:
        if domain == brand or domain.endswith("." + brand):
            exact_or_subdomain_match = True
            best_ratio = 1.0
            break
        ratio = difflib.SequenceMatcher(None, domain, brand).ratio()
        if ratio > best_ratio:
            best_ratio = ratio

    is_suspicious = int((not exact_or_subdomain_match) and best_ratio >= 0.75)
    return round(best_ratio, 4), is_suspicious


def extract_features(url: str) -> dict:
    url = str(url).strip()

    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
    except Exception:
        parsed = urlparse("http://invalid")

    # Normalize a bare trailing slash on a path-less URL -- "https://
    # example.com" and "https://example.com/" are the same resource
    # (HTTP's root path is implicit either way), so a lone "/" and no
    # path at all should produce identical features. Confirmed
    # empirically: this single character was flipping the verdict on
    # multiple genuine brand-exact-match domains (e.g.
    # https://easypaisa.com.pk/ -> phishing, https://easypaisa.com.pk ->
    # not phishing, everything else about the URL identical) because
    # path_length and url_length are the model's two highest-weighted
    # features (see train.py's feature-importance printout). Only
    # collapses a *bare* root slash with no query/fragment -- a real
    # path like "/login/" is untouched.
    if parsed.path == "/" and not parsed.query and not parsed.fragment:
        if url.endswith("/"):
            url = url[:-1]
        parsed = parsed._replace(path="")

    domain = parsed.netloc.lower()
    path = parsed.path or ""
    query = parsed.query or ""

    domain_no_port = domain.split(":")[0]
    domain_no_www = re.sub(r"^www\.", "", domain_no_port)

    brand_similarity, is_typosquat = _brand_similarity(domain_no_www)

    features = {
        "url_length": len(url),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_subdomains": max(domain_no_port.count(".") - 1, 0),
        "has_at_symbol": int("@" in url),
        "has_ip_address": int(bool(IP_PATTERN.match(domain_no_port))),
        "has_https": int(url.lower().startswith("https://")),
        "num_digits": sum(c.isdigit() for c in url),
        "has_suspicious_keywords": int(
            any(kw in url.lower() for kw in SUSPICIOUS_KEYWORDS)
        ),
        "has_url_shortener": int(
            any(short in domain_no_port for short in URL_SHORTENERS)
        ),
        "domain_length": len(domain_no_port),
        "path_length": len(path),
        "num_query_params": len(query.split("&")) if query else 0,
        "has_double_slash_redirect": int(
            "//" in url[url.find("://") + 3:] if "://" in url else "//" in url
        ),
        "brand_similarity": brand_similarity,
        "is_suspicious_typosquat": is_typosquat,
    }

    return features


def extract_features_batch(urls) -> "list[dict]":
    return [extract_features(u) for u in urls]