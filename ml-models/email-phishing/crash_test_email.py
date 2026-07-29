"""
Crash-testing the email phishing predictor: throws malformed, missing,
and extreme inputs at predict() to confirm it fails gracefully (or
doesn't fail at all) rather than crashing the pipeline in production,
where real emails will often be messy/incomplete.
"""

import traceback
from predict_email import predict

test_cases = [
    # (description, kwargs)
    ("Empty everything", dict(subject="", body="", sender="")),
    ("None subject/body", dict(subject=None, body=None, sender=None)),
    ("Missing sender entirely", dict(subject="Hello", body="Test email")),
    ("Only whitespace", dict(subject="   ", body="\n\n\t  ", sender="   ")),
    ("No angle brackets in sender", dict(subject="Hi", body="Test", sender="notanemail")),
    ("Sender with no domain", dict(subject="Hi", body="Test", sender="user@")),
    ("Malformed sender (no @)", dict(subject="Hi", body="Test", sender="Display Name <invalidnoat>")),
    ("Extremely long body (100k chars)", dict(
        subject="Test", body="click here now " * 7000, sender="a@b.com"
    )),
    ("Only HTML tags, no real text", dict(
        subject="<b></b>", body="<div><span></span></div><img src=x>", sender="a@b.com"
    )),
    ("Non-English / unicode text", dict(
        subject="حساب آپ کو معطل کر دیا جائے گا",
        body="برائے مہربانی فوری طور پر تصدیق کریں click here",
        sender="Support <admin@example.com>",
    )),
    ("Emoji-heavy", dict(
        subject="🎉 You won! 🎉💰💰", body="Click here 👉👉👉 to claim now!!! 🔥🔥🔥",
        sender="Prize Team <prize@random-domain.xyz>",
    )),
    ("Numbers passed instead of strings", dict(subject=12345, body=67890, sender=111)),
    ("Sender field is just an email, no display name", dict(
        subject="Invoice", body="Please review attached invoice", sender="billing@company.com"
    )),
    ("Multiple nested angle brackets", dict(
        subject="Test", body="Test", sender='"Name <fake>" <real@domain.com>'
    )),
    ("urls field as string instead of int", dict(
        subject="Test", body="Check this out", sender="a@b.com", urls="1"
    )),
    ("Body is just URLs, no text", dict(
        subject="", body="http://bit.ly/xyz123 http://another-link.com/abc", sender="a@b.com"
    )),
    ("SQL/script injection attempt in body", dict(
        subject="Test", body="'; DROP TABLE users;-- <script>alert(1)</script>", sender="a@b.com"
    )),
]

passed = 0
failed = 0

for description, kwargs in test_cases:
    try:
        result = predict(**kwargs)
        print(f"[PASS] {description}: {result}")
        passed += 1
    except Exception as e:
        print(f"[FAIL] {description}: {type(e).__name__}: {e}")
        traceback.print_exc()
        failed += 1
    print("-" * 70)

print(f"\n{passed} passed, {failed} failed out of {len(test_cases)} tests")