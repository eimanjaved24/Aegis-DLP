"""
Combines PhishTank (phishing) and Tranco (legitimate) data into one
balanced training CSV with columns: url, label
label = 1 -> phishing
label = 0 -> legitimate

Final version:
- Real PhishTank phishing URLs (general phishing patterns)
- Synthetic typosquats of ecommerce-relevant brands (payment gateways,
  couriers, ecommerce platforms -- international + Pakistan) as
  additional phishing examples
- Tranco-sampled domains with realistic paths + www variation as the
  general legitimate class
- Oversampled REAL ecommerce-brand URLs as legitimate examples, so the
  model sees both "real brand" and "typosquat of that brand" clearly
  during training
- Deliberately NOT using domain popularity/rank as a feature -- that
  caused data leakage in an earlier version, since legitimate-class
  labels were themselves derived from Tranco rank. Tranco is used here
  ONLY as a source of realistic legitimate domain variety, not as a
  feature the model sees at prediction time.
"""

import random
import pandas as pd

from features import KNOWN_BRAND_DOMAINS

random.seed(42)

REALISTIC_PATHS = [
    "", "", "",
    "/login", "/account", "/products", "/products/12345",
    "/checkout", "/cart", "/about", "/contact", "/search?q=shoes",
    "/blog/2026/07/article-title", "/user/profile", "/secure/payment",
    "/api/v1/users", "/help/faq", "/news", "/category/electronics",
    "/signin", "/dashboard", "/settings/account",
    "/order/12345", "/track", "/refund-request", "/invoice/9981",
]


def generate_typosquats(brand: str, n: int = 4) -> list:
    variants = set()
    subs = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5"}

    for i, ch in enumerate(brand):
        if ch in subs:
            variants.add(brand[:i] + subs[ch] + brand[i + 1:])

    for i, ch in enumerate(brand):
        if ch.isalpha():
            variants.add(brand[:i] + ch + brand[i:])

    name_part = brand.split(".")[0]
    tld_part = "." + brand.split(".", 1)[1] if "." in brand else ".com"
    variants.add(f"{name_part}-login{tld_part}")
    variants.add(f"{name_part}-verify{tld_part}")
    variants.add(f"{name_part}-secure{tld_part}")
    variants.add(f"{name_part}-refund{tld_part}")

    return list(variants)[:n]


def generate_real_brand_urls(brand: str, n: int = 10) -> list:
    urls = []
    for _ in range(n):
        path = random.choice(REALISTIC_PATHS)
        prefix = "www." if random.random() < 0.6 else ""
        urls.append(f"https://{prefix}{brand}{path}")
    return urls


# --- Generate typosquat phishing examples for ecommerce-relevant brands ---
typosquat_urls = []
for brand in KNOWN_BRAND_DOMAINS:
    for variant_domain in generate_typosquats(brand, n=5):
        path = random.choice(["", "/login", "/verify", "/order/confirm", "/refund"])
        typosquat_urls.append(f"http://{variant_domain}{path}")

print(f"Generated {len(typosquat_urls)} synthetic typosquat examples "
      f"across {len(KNOWN_BRAND_DOMAINS)} ecommerce-relevant brands")

# --- Generate real-brand legitimate examples ---
real_brand_urls = []
for brand in KNOWN_BRAND_DOMAINS:
    real_brand_urls.extend(generate_real_brand_urls(brand, n=15))

print(f"Generated {len(real_brand_urls)} real-brand legitimate examples")

# --- Load PhishTank phishing URLs ---
phish_df = pd.read_csv("data/verified_online.csv")
phish_urls = phish_df["url"].dropna().unique().tolist()
phish_urls.extend(typosquat_urls)

# --- Load Tranco legitimate domains (variety source only, not a feature) ---
legit_df = pd.read_csv("data/top-1m.csv", header=None, names=["rank", "domain"])

n_needed = len(phish_urls) - len(real_brand_urls)
legit_sample = legit_df.sample(n=min(n_needed, len(legit_df)), random_state=42)

legit_urls = []
for domain in legit_sample["domain"].tolist():
    path = random.choice(REALISTIC_PATHS)
    prefix = "www." if random.random() < 0.5 else ""
    legit_urls.append(f"https://{prefix}{domain}{path}")

legit_urls.extend(real_brand_urls)

# --- Combine into one labeled dataframe ---
phish_labeled = pd.DataFrame({"url": phish_urls, "label": 1})
legit_labeled = pd.DataFrame({"url": legit_urls, "label": 0})

combined = pd.concat([phish_labeled, legit_labeled], ignore_index=True)
combined = combined.sample(frac=1, random_state=42).reset_index(drop=True)

combined.to_csv("data/training_data.csv", index=False)

print(f"\nPhishing URLs (incl. typosquats): {len(phish_labeled)}")
print(f"Legitimate URLs (incl. real brands): {len(legit_labeled)}")
print(f"Total combined: {len(combined)}")
print(f"Saved to data/training_data.csv")
print(f"\nSample real-brand legit examples: {real_brand_urls[:5]}")
print(f"Sample typosquat examples: {typosquat_urls[:5]}")