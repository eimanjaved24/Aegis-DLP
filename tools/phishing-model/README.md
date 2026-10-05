# Phishing URL model: training pipeline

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
| CEAS 2008 | no | no | no: see below |

**CEAS is not used.** CEAS (Conference on Email and Anti-Spam) is an email
spam/phishing *message* corpus: headers and bodies. Aegis has no email
scanning: its phishing detection reads URLs from the browser address bar and
from clipboard/on-screen text. There is no email pipeline to train or evaluate
with CEAS, and folding email-message data into a URL classifier would be
meaningless. If email scanning is added later, CEAS belongs to that
component's own training/evaluation, kept outside the runtime.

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
