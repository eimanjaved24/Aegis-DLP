# Phishing models: training pipelines

Two local classifiers, each trained offline, shipped with a pinned SHA-256:

| Model | Input | Trainer | Card |
|---|---|---|---|
| URL classifier (`phish-lr-*`) | one URL | `tools/PhishingModelTrainer` | `model-card.md` |
| Email classifier (`email-lr-*`) | an email's sender, subject, body text and body URLs | `tools/EmailPhishingModelTrainer` | `email-model-card.md` |

The URL pipeline is described first; the email pipeline is at the end.

The agent's phishing classifier (`agent/Services/PhishingMlModel.cs`) is an
L2-regularised logistic regression over 48 lexical URL features. This folder
and `tools/PhishingModelTrainer` produce it reproducibly. **No dataset is
committed**: only the scripts, the trained model
(`agent/PhishingModel/phishing-url-model.json`, a few KB), its pinned SHA-256
(`agent/Services/PhishingModelManifest.cs`) and the evaluation
(`model-card.md`).

## 1. Download the data (outside the repo)

```
python tools/phishing-model/fetch_datasets.py C:\path\to\phishing-data
```

Standard library only. Each file is skipped if it already exists.

| File | Source | Role | Label |
|---|---|---|---|
| `phishtank.csv` | PhishTank "online-valid" (`data.phishtank.com/data/online-valid.csv`) | training / validation / test | phishing (only rows `verified=yes` and `online=yes`) |
| `openphish.txt` | OpenPhish community feed (`openphish.com/feed.txt`) | **external hold-out only**: never trained on | phishing |
| `top-1m.csv` | Tranco top-1M list (`tranco-list.eu`) | decides which crawled domains count as benign | -- |
| `cluster-<crawl>.idx`, `benign_cc.txt` | Common Crawl CDX index (`data.commoncrawl.org`, crawl `CC-MAIN-2026-39` by default) | training / validation / test | benign |

Benign URLs are real crawled pages (HTTP 200, `text/html`) on domains on the
Tranco list. The script reads `cluster.idx` (the index of the CDX index) and
fetches one ~260 KB gzip block for each of a seeded random sample of Tranco
domains (default 1,200), keeping at most 15 URLs per domain. Real paths and
query strings matter: a benign set of homepages only would teach the model
that "has a path" or "uses http" means phishing. The UCI PhiUSIIL dataset was
evaluated and rejected for that reason (all of its legitimate URLs are bare
`https://` homepages).

Terms: PhishTank and OpenPhish data are free for non-commercial and research
use with attribution (PhishTank asks fleets to register an application key
for frequent downloads). Tranco is free to use with attribution. Common Crawl
data is free under its Terms of Use. Review each source's current terms
before commercial redistribution of a trained model.

### Runtime feeds vs training data

| | Used at runtime on endpoints | Used for training | Used for evaluation |
|---|---|---|---|
| URLhaus (`urlhaus.abuse.ch`) | yes: host blocklist | no (malware URLs, not phishing) | no |
| PhishTank | yes: URL/host blocklist (`phishtank_enabled`) | yes | yes (test split) |
| OpenPhish | no | no | yes: external hold-out |
| Tranco + Common Crawl | no | yes (benign) | yes (test split) |
| CEAS_08 | no (URL model) | email model only | email model only |

**CEAS is not used for the URL model.** CEAS (Conference on Email and
Anti-Spam) is an email *message* corpus; it trains the separate **email**
classifier described at the end of this file, which scans email messages,
not URLs.

## 2. Train

```
dotnet run --project tools/PhishingModelTrainer -c Release -- \
  --data C:\path\to\phishing-data --repo . --version phish-lr-YYYY.MM.DD
```

1. **Parse/normalize** each URL with the agent's own `PhishingUrlParser` and
   drop unparseable, private or local URLs. Deduplicate by normalized URL (host
   + path + query, no fragment). A URL present under both labels is dropped.
2. **Cap per registrable domain**: phishing 20, benign 15. The cap keeps
   the URLs with the smallest SHA-256, so it is deterministic. This keeps a
   single campaign or a single big site from dominating.
3. **Split by registrable domain**: SHA-256 of the domain, buckets 70/10/20
   for train/validation/test. **No domain appears in two splits**, so identical
   or near-identical URLs of one site can't leak from train into test. The
   trainer fails if that is ever violated.
4. **Features**: the agent's own `PhishingFeatureExtractor` (`lexical-v1`).
   Training and runtime run the same code, so they can't disagree.
5. **Standardize** with means/stds from the training split only.
6. **Fit** class-balanced logistic regression, L2 lambda 1e-4, full-batch
   Adam for 1,500 epochs, from zero weights. Fully deterministic: the same
   inputs give a byte-identical model.
7. **ML-only threshold**: the lowest threshold (>= 0.80) whose precision on
   the **validation** split is >= 0.98 and whose validation false-positive
   rate is <= 0.5%. A URL no rule flags is reported on
   ML evidence alone only above this threshold. Lower scores still feed the
   confidence score.
8. **Evaluate on the test split** (never used for any choice above):
   accuracy, precision, recall, F1, false-positive and false-negative rates,
   ROC-AUC, at 0.5 and at the ML-only threshold. Recall is also measured on
   OpenPhish URLs whose domains never appeared in training.
9. **Write** the model JSON, regenerate `PhishingModelManifest.cs` with its
   SHA-256, write `model-card.md`, and self-check that the agent's real
   loader accepts the file with that hash.

## 3. Ship

Commit the model JSON, `PhishingModelManifest.cs` and `model-card.md`
together. The agent refuses a model whose hash differs from the manifest
compiled into it, so a model can't be swapped on an endpoint without a new
agent build. A missing, corrupt, tampered or incompatible model leaves ML
unavailable on that endpoint, and the rule checks keep detecting.

## Email classifier (CEAS)

A **custom Aegis classifier trained on the CEAS_08 corpus plus three other
public corpora** -- not the original CEAS 2008 challenge system. It powers
email phishing scanning (`agent/Services/EmailPhishingAnalyzer.cs`).

### Data

```
python tools/phishing-model/fetch_email_datasets.py C:\path\to\email-data
```

Downloads seven CSVs from "Phishing Email Curated Datasets" (Champa et al.,
Zenodo record 8339691, **CC BY 4.0**) and verifies each MD5 against the
record. Each CSV has `sender`/`subject`/`body`/`label` (Ling and Enron have
no `sender`).

| Corpus | Role | Label meaning |
|---|---|---|
| CEAS_08 | training (primary) | 1 = spam/phishing, 0 = legitimate (CEAS 2008 challenge labels) |
| Nazario | training | all phishing |
| SpamAssasin | training | spam vs ham |
| Enron | training | spam vs corporate ham |
| Ling | external hold-out | spam vs ham (linguistics mailing list) |
| Nigerian_Fraud | external hold-out | all advance-fee fraud |
| TREC_06 | external hold-out | spam vs ham |

**Why not CEAS_08 alone:** trained on it alone, the model looked near
perfect on CEAS_08's own test split (ROC-AUC 0.999) but caught only 32% of
Nazario phishing and flagged 10.7% of SpamAssassin's legitimate mail. CEAS's
positives are mostly 2008 pharmacy/dating spam and its legitimate mail is
mailing-list traffic. Adding Nazario and SpamAssassin fixed recall but still
flagged 26% of Enron corporate mail; adding Enron fixed that. The results of
each step are in the email model card.

### What the model can and can't learn

CEAS-style corpora contain only sender, subject and plain body. So the model
(`EmailFeatureExtractor`, `email-v1`) uses: 36 dense features (subject/body
urgency, credential, financial, threat and call-to-action language, money
amounts, capitalisation, punctuation, sender shape, URL signals computed by
the URL feature extractor) plus word presence hashed into 4,096 bins (FNV-1a;
the model stores bin weights, never words, so no corpus text ships). Header,
MIME and attachment signals (reply-to mismatch, link text vs target, hidden
text, forms, dangerous attachments) are not learnable from these corpora and
are deterministic evidence in the analyzer instead.

### Train

```
dotnet run --project tools/EmailPhishingModelTrainer -c Release -- --data C:\path\to\email-data --repo . \
  --version email-lr-YYYY.MM.DD --train CEAS_08,Nazario,SpamAssasin,Enron --external Ling,Nigerian_Fraud,TREC_06
```

Dedup identical messages (sender + subject + body); split by SHA-256 of the
**sender's registrable domain** 70/10/20 (no sender domain in two splits;
corpora without a sender split per message); class-balanced logistic
regression (L2 1e-4 dense, 3e-3 hashed), full-batch Adam, 600 epochs;
detection threshold = lowest with validation false-positive rate <= 0.5% and
precision >= 0.98; test and external corpora evaluated only after that.
Deterministic (verified: two runs produced byte-identical models). Writes
`agent/PhishingModel/email-phishing-model.json` (about 42 KB),
`agent/Services/EmailModelManifest.cs` (pinned SHA-256) and
`email-model-card.md`.
