"""
Offline regression/diagnostic suite for the Aegis-DLP phishing URL model.

Run from ml-models/phishing/:
    python3 test_phishing_model.py

Bypasses phishing-service, the manager, and the C# agent entirely -- this
calls predict.py directly against model.joblib, so it's the fastest way
to check "did my retrain fix this" without restarting any services.

Cases marked with a `note` are known model limitations that need the
deeper build_dataset.py retrain fix (see FALSE_POSITIVE_FIX.md) -- they're
reported as KNOWN-ISSUE rather than FAIL so the suite stays honest about
what's actually verified vs. what's a known gap. The trailing-slash bug
that used to affect easypaisa.com.pk/checkout.paypal.com/jazzcash.com.pk
was fixed directly in features.py (URL normalization, no retrain needed)
-- those three are now hard assertions.
"""

from predict import predict

# Each case: (url, expected_is_phishing, note)
# note=None means this is a hard assertion; a mismatch is a real FAIL.
# note="..." means a mismatch is an already-known limitation, reported
# separately so it doesn't mask genuine regressions.
CASES = [
    # --- Generic legitimate sites, no brand relevance at all ---
    ("https://www.wikipedia.org", False, None),
    ("https://www.nytimes.com", False, None),
    ("https://github.com", False, None),
    ("https://www.python.org", False, None),

    # --- Exact known-brand domains (should NOT be flagged) ---
    ("https://www.paypal.com/login", False, None),
    ("https://www.daraz.pk/products/12345", False, None),
    ("https://www.tcsexpress.com/track", False, None),
    ("https://stripe.com/pricing", False, None),
    ("https://easypaisa.com.pk/", False, None),
    ("https://checkout.paypal.com/", False, None),
    ("https://www.jazzcash.com.pk/", False, None),
    ("https://account.callcourier.com.pk", False,
     "Known limitation: this specific subdomain+brand combination scores "
     "borderline (~0.52 confidence) -- needs the build_dataset.py retrain "
     "fix (see FALSE_POSITIVE_FIX.md) since it's not a trailing-slash issue."),

    # --- Clear typosquats of known brands (should be flagged) ---
    ("http://paypa1.com/login", True, None),
    ("http://daraz-refund.pk/verify", True, None),
    ("http://easypaisa-secure.com.pk/account", True, None),
    ("http://tcsexpress-tracking.com/order/confirm", True, None),
    ("http://paypal-verify-account.com/login", True, None),
    ("http://paypal.com.security-check.xyz/login", True, None),

    # --- Generic phishing patterns unrelated to any specific brand ---
    ("http://192.168.1.1/login/verify", True, None),
    ("http://secure-login-update-account.info/verify", True, None),
    ("http://bit.ly/3xR7z9K", True, None),  # URL shortener
]


def main():
    passed = failed = known_issues = 0

    for url, expected, note in CASES:
        result = predict(url)
        actual = result["is_phishing"]
        matches = actual == expected

        if matches:
            status = "PASS"
            passed += 1
        elif note:
            status = "KNOWN-ISSUE"
            known_issues += 1
        else:
            status = "FAIL"
            failed += 1

        print(f"[{status:11}] expected={str(expected):5} actual={str(actual):5} "
              f"conf={result['confidence']:.3f}  {url}")
        if note and not matches:
            print(f"              note: {note}")

    total = len(CASES)
    print(f"\n{passed} passed, {failed} failed, {known_issues} known issues out of {total} cases")

    if failed > 0:
        raise SystemExit(1)  # non-zero exit so this can be used as a CI gate later


if __name__ == "__main__":
    main()