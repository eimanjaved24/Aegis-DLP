# Phishing Detection — Completion Report (2026-10-06)

**Branch:** `main`. **Migration added:** `0035_phishing_scoring.sql`.
**Model:** `phish-lr-2026.10.06` (`agent/PhishingModel/phishing-url-model.json`, 4.8 KB, SHA-256 pinned in `agent/Services/PhishingModelManifest.cs`).

Detection stays **detection and logging only**. No navigation blocking was
added; nothing in the agent blocks, redirects or delays a page.

## Status of the 10 items

| # | Item | Status | Implementation |
|---|---|---|---|
| 1 | URL extraction | DONE (kept, extended) | Browser address bar (`PhishingUrlDetector`), clipboard/on-screen text (`FreeTextUrlExtractor`, unchanged rules: http(s) and `www.` only, no bare `example.com`, no file names, bounded). The extractor now also carries the matched URL in memory so the analyzer can use path/query features. |
| 2 | Domain extraction / normalization | DONE (extended) | `PhishingUrlParser`: lowercase host, Unicode **and** punycode forms, registrable domain (multi-label suffixes like `co.uk`/`com.pk`; shared-hosting platforms like `*.github.io`, `*.web.app` as separate registrable domains), subdomain, path/query/fragment/port, IPv4/IPv6, private/local hosts, bounded length. |
| 3 | Suspicious URL detection | DONE (rules kept, now one input to scoring) | URLhaus, typosquat near-miss, brand + keyword: unchanged, each still a detection on its own. New PhishTank feed. All of them, plus ML and lexical indicators, now produce **structured evidence** (`{code, weight, detail}`). |
| 4 | Phishing feature extraction | DONE (new) | `PhishingFeatureExtractor` (`lexical-v1`): 48 deterministic features. Structural (lengths, dots/hyphens/underscores/digits/specials, digit ratio, %-encoding, subdomain/path depth, query params, label count). Host (IPv4/IPv6, punycode, suspicious TLD, subdomain length, host/URL entropy, unusual chars, host digit ratio, longest label, shared hosting). Security (non-standard port, HTTPS, userinfo, `@`, redirect parameters, shorteners, executable downloads, double extensions, encoded host/path, `//` in path). Brand (brand off its own domain, near-brand edit distance, brand in subdomain/path/registrable name, brand + keyword). Keywords (credential/financial/action counts). Keywords alone never make a detection. |
| 5 | PhishTank dataset | DONE | Runtime feed (`PhishTankFeed`) via the reusable `ThreatFeed` base (URLhaus now uses it too). Verified + online rows only. Exact-URL matching always; host matching only for attacker-owned hosts. Size-capped download, validation, private/local entries rejected as poisoned, dedup, atomic on-disk cache, cache reload on restart, periodic refresh (6h), stale marking (48h), fail-soft. Optional application key via `Agent:PhishTankAppKey` (never committed or logged); without it, the public rate-limited download. Toggle: policy `phishtank_enabled`. Also the positive class for training. |
| 6 | CEAS dataset | **NOT APPLICABLE**, documented | See below. Not integrated, and deliberately not faked. |
| 7 | Phishing ML classifier | DONE | Local logistic regression (`PhishingMlModel`), deterministic in-process inference (dot product + sigmoid), works offline. Model file with version, feature version, standardization and weights. Hash-pinned. Integrated into every phishing analysis. |
| 8 | Phishing confidence score | DONE | 0–1 noisy-OR evidence combination (below). Stored as `confidence`. |
| 9 | Phishing risk score | DONE | 0–100 plus band, separate from confidence (below). Stored as `risk_score` / `risk_band`; drives alert severity. |
| 10 | Phishing event generation | DONE (extended) | `PhishingUrlEventQueue` (encrypted, unchanged) now carries confidence, risk, band, ML score, model and feature versions, evidence, `policy_id`, `event_id`. URL redacted to scheme/host/port/path plus query parameter *names*. Idempotent ingest. Clipboard/on-screen URL findings carry the same scores. |

## CEAS: why it is not applicable

CEAS (Conference on Email and Anti-Spam, e.g. CEAS_08) is a corpus of email
**messages** (headers + bodies). Aegis on `main` has no email scanning: no
Outlook/IMAP integration, and no OCR (screen capture is not implemented).
Its phishing detection analyzes **URLs** from the browser and from
clipboard/on-screen text. There is nothing to train or evaluate with an
email-message corpus, and mixing email bodies into a URL classifier would
be meaningless.

History, for completeness: an archived experimental branch
(`archive/feature-OCR-2026-07-29`, commit `ac77620`, never merged) trained a
TF-IDF email classifier on CEAS_08. It was served by a separate Python
service and fed "email-like" fields guessed from OCR'd screen text. Neither
that data source nor the Python service exists on `main`, and reviving them
would mean an external runtime, which this round excludes. If real email
scanning is added, CEAS belongs to that component's own offline
training/evaluation, not the endpoint runtime.

### Feeds and datasets by role

| Source | Runtime threat feed | Training data | Evaluation data |
|---|---|---|---|
| URLhaus | yes (host blocklist) | no | no |
| PhishTank online-valid | yes (URL / attacker-host blocklist) | yes: phishing | yes: test split |
| OpenPhish | no | no | yes: external hold-out (unseen domains) |
| Tranco top-1M + Common Crawl CDX | no | yes: benign | yes: test split |
| CEAS | no | no | no (not applicable) |

No dataset is committed; `tools/phishing-model/fetch_datasets.py`
downloads them. The UCI PhiUSIIL dataset was evaluated and rejected: every
legitimate URL in it is a bare `https://` homepage, which would teach "has a
path" = phishing.

## Model, training and evaluation

Pipeline: `tools/phishing-model/README.md`. Evaluation:
`tools/phishing-model/model-card.md`. Trainer: `tools/PhishingModelTrainer`,
which runs the agent's own parser/feature code.

- **Data:** 72,048 PhishTank verified-online URLs and 26,173 Common Crawl
  pages from 1,881 Tranco-listed domains. After normalization, dedup and a
  per-domain cap (phishing 20, benign 15): 36,649 phishing and 25,080
  benign. 0 URLs had conflicting labels.
- **Split by registrable domain** (SHA-256 buckets, 70/10/20). No domain
  is in two splits; the trainer aborts if one is. Train 43,573 / validation
  6,222 / test 11,934 (7,278 phishing).
- **Algorithm:** class-balanced logistic regression, L2 1e-4, full-batch
  Adam, 1,500 epochs. Standardization from train only. Deterministic: two
  runs produced byte-identical models.
- **Test results** (domains never seen in training or threshold selection):

| Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---|---|---|---|---|---|
| 0.50 | 0.901 | 0.953 | 0.882 | 0.916 | 6.9% | 11.8% |
| 0.975 (ML-only) | 0.771 | 0.997 | 0.627 | 0.770 | 0.30% | 37.3% |

  ROC-AUC **0.968**. External OpenPhish hold-out (261 unseen-domain URLs):
  recall 91.6% at 0.5, 64.8% at 0.975.
- **ML-only threshold 0.975.** It was chosen on validation as the lowest
  threshold with false-positive rate ≤ 0.5% and precision ≥ 0.98. An
  earlier precision-only criterion picked 0.88, which meant a 1.3%
  benign-page false alarm rate; that was too noisy for a default-on
  endpoint alert, so it was rejected.

  **False negatives:** the model alone misses about 12% of phishing at 0.5
  and 37% at 0.975. That's why it never replaces the feeds or typosquat
  rules, which detect regardless of the ML score. Scores below the
  threshold still raise confidence on rule detections.
- **Packaging:** the model is shipped next to the executable and loaded
  once, lazily (`PhishingMlModel.Shared`). It is refused unless its SHA-256
  equals the hash compiled into the build, its format and feature version
  match, the arrays are complete and every number is finite. If it's
  missing, corrupt, tampered or incompatible, ML is "unavailable": no ML
  score, rules still detect, and the reason appears in the analysis
  (`MlStatus`). Never "everything safe".

## Confidence and risk methodology

**Confidence (0–1)** is how sure the agent is the URL is phishing. It's a
noisy-OR over independent evidence: `1 − Π(1 − sᵢ)`.

| Evidence | Strength |
|---|---|
| PhishTank URL / URLhaus host / PhishTank host listing | 0.99 / 0.97 / 0.95 (× 0.9 if the list is stale) |
| Typosquat 1 edit / 2 edits / brand + keyword | 0.80 / 0.65 / 0.70 |
| ML probability p ≥ 0.5 | 0.9 × (p − 0.5) / 0.5 |
| Userinfo `@` / double extension / brand off its domain / IP host / punycode | 0.35 / 0.30 / 0.30 / 0.25 / 0.20 |
| Encoded chars / executable download / suspicious TLD / deep subdomains / redirect param / port / `@` / entropy / shared hosting / credential kw / long URL / shortener / financial kw | 0.15 … 0.05 |

A clearly benign ML score (p < 0.1) without a feed listing damps the result
× 0.85. Capped at 0.99, rounded to 2 decimals.

**Risk (0–100)** is how dangerous the detection is. It's confidence × 70,
plus 15 for feed confirmation, 10 for credential harvesting (credential
keywords, brand impersonation or typosquat), 8 for financial terms or
brands, 10 for an executable or double-extension download, and 5 for a
repeat detection of the same site within a day. It's capped at 100, and at
49 while confidence < 0.5, so a low-confidence result is never high or
critical.

Bands: low 0–24, medium 25–49, high 50–74, critical 75–100. Alert severity
maps critical → `critical`, high and medium → `warning`, low → `info`.
Unscored rows from older agents stay `warning`.

**When a detection is reported:** any rule match (unchanged), or no rule
and ML ≥ 0.975 on a public host that isn't a known brand's own domain.
After that, the policy's `min_confidence` applies.

## Policy (`detect_phishing_url` → `phishing_config`, migration 0035)

The settings are `ml_enabled` (default on), `phishtank_enabled` (default
on), `min_confidence` 0–1 (default 0) and `min_alert_risk` 0–100 (default
0). Below `min_alert_risk`, the event is stored without an incident.

They are validated by the API (`validatePhishingConfig`), by a table CHECK
and by agent-side clamping, delivered in the agent's effective policy (a
change bumps the resolved hash), and editable in the console's policy form.
With the defaults, every rule detection and alert behaves as before. The
one default-on addition is ML-only detections above 0.975.

## Database (migration 0035)

- `policies.phishing_config`, with shape and range checks; only on `detect_phishing_url`.
- New `phishing_url_events` columns: `confidence`, `risk_score`, `risk_band`, `ml_score`, `model_version`, `feature_version`, `evidence` (jsonb array, ≤ 8 KB), `policy_id`, and `event_id` (unique). Consistency checks enforce that the scores arrive together and the band matches the score.
- `match_type` gains `ml`, and the unnamed 0025 shape check is restated with `ml`.
- Incident trigger: risk-band severity, `min_alert_risk`, and a summary that includes risk and confidence.
- `clipboard_events` / `screen_text_events`: URL findings may carry confidence/risk and `ml`; their triggers use the same severity mapping.
- Additive and idempotent. 0025 and 0031 were not edited.

## Security / performance audit

- **URL parsing** is bounded (4,096 chars analyzed, 253-char hosts) and never throws. Free-text extraction keeps its bounds and regex timeout. Feature extraction is linear, and the bounded Levenshtein stops early.
- **Feeds:** 64 MB download cap, 2M-entry cap, private/local entries rejected, atomic cache (temp + move), invalid caches ignored, feed URLs (which may contain a key) never logged. Lookups are in-memory set probes; feeds refresh on their own timers, never per URL.
- **Model:** about 5 KB, loaded once, inference is microseconds. A tampered file is refused by hash, and the loader caps the file at 1 MB.
- **Privacy:** events carry a redacted URL (query values, fragment and credentials removed). Evidence holds no URL. Logs show the host only. The clipboard/OCR URL is used in memory only, and findings carry the host only.
- **Queues:** fixed the same unreadable-line bug found in the PII queue: removal now covers exactly the lines a batch spanned, and an all-unreadable head is dropped instead of blocking. `event_id` makes re-sends idempotent.
- **Repeat analysis:** the same address isn't re-analyzed within 5 minutes; flagged hosts keep the 30-minute cooldown; the repeat-detection map is bounded.

## Tests (run 2026-10-06)

| Suite | Before | After |
|---|---|---|
| Agent `dotnet test EndpointDlp.Agent.Tests` | 835 | **916 passed, 0 failed** |
| Server `npm test` (includes PGlite tests with every migration applied) | 296 | **313 passed, 0 failed** |
| Frontend `vite build`, `oxlint` | builds | builds; 0 lint errors (1 pre-existing warning) |

New and extended tests:
- **Agent:** `PhishingAnalysisTests` (parsing/domains, each feature group, determinism, PhishTank/URLhaus parsing and poisoning, feed cache/restart/fail-soft/oversize/stale, model load/missing/corrupt/tampered/incompatible/NaN, shipped model sanity, analyzer rules, ML-only, fallbacks, bounds, confidence ≠ risk, `min_confidence`, settings, redaction, free-text pipeline). `PhishingDetectorIntegrationTests` (detector → encrypted queue → upload, policy-off gate, re-analysis suppression, cooldown, repeats, retry with stable `event_id`s, unreadable lines, restart).
- **Server:** `phishingScoring.test.js` (config validation, event validation, migration constraints, risk-band severity, `min_alert_risk`, idempotent re-send, legacy rows, clipboard scores, effective policy and hash change).
- **Updated tests:** the reliability test's detector construction, and two tests that used `ml` as their example of an invalid match type.

## Live verification (synthetic data only)

The real manager `agents` router was served over HTTP, backed by PGlite with
migrations 0001–0035 and triggers. The same server hosted synthetic URLhaus
and PhishTank fixtures. Real agent code (`ManagerApiClient`,
`PhishingUrlDetector`, `PhishingAnalyzer`, the shipped model, the encrypted
queue) fetched the policy over HTTP and applied it exactly as `PolicyWorker`
does.

| Step | Result |
|---|---|
| A. Policy ON (ML, PhishTank on) | applied, hash received |
| B–E. Synthetic malicious URLs extracted, normalized, rule-checked | PhishTank fixture URL, URLhaus fixture host, `paypa1.com` typosquat, an IP-hosted Office365 login page |
| F–I. Features → ML → confidence → risk | 0.99/100, 0.99/94, 0.97/78, 0.95/76 (ML-only, p = 1.00); all critical, with structured evidence |
| J. Queued encrypted | 4 events; the queue file contains no URL text |
| K–L. Uploaded, rows created | 4 rows with scores, model/feature versions, evidence, `policy_id`, `event_id`; query values redacted |
| M. Incidents/alerts | 4 incidents + 4 `critical` alerts, with risk and confidence in the summary |
| Idempotency | the same batch was re-sent: still 4 rows and 4 incidents |
| Benign URL (`en.wikipedia.org/wiki/Phishing`) | confidence 0.00, ML 0.156, no event |
| N–P. Policy OFF, repeat | detector tick does nothing, no event generated |

**Not performed:**
- The hosted Supabase project and the installed agent service were not touched. That would require applying migration 0035 to the hosted database and replacing the service binaries.
- A real browser was not driven; the address-bar reader is unchanged code.
- No real PhishTank or URLhaus download was made during verification; synthetic fixtures were used. The real PhishTank CSV was parsed during training.

**Deployment order:** apply 0035, then deploy the manager (its phishing ingest names the new columns), then update agents.

## Remaining limitations

- **Lexical-only model.** It sees the URL, not the page: no HTML, certificate, WHOIS or DNS age. Phishing on compromised legitimate sites with clean URLs, or on shared platforms with innocuous paths, is hard for it; feeds remain the main signal there.
- **Training data is a snapshot** (PhishTank and Common Crawl, October 2026). Phishing patterns drift, so retrain periodically with the documented pipeline. Benign data is Tranco-listed crawl pages, so long-tail personal sites are under-represented.
- **Registrable domains** use a curated suffix list, not the full Public Suffix List.
- **PhishTank without a key** is rate-limited per IP; fleets should configure `PhishTankAppKey`.
- **`min_alert_risk`** applies to browser events (`phishing_url_events`). Clipboard/on-screen URL findings follow the risk bands but have no per-policy alert minimum, because they're filed under the clipboard policy.
- No email phishing (see CEAS), no display-text-vs-href checks, and no navigation blocking: all by scope.
