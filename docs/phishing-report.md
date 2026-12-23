# Phishing Detection — Completion Report (2026-10-06)

**Branch:** `main`. **Migrations added:** `0035_phishing_scoring.sql` (URL scoring), `0036_email_phishing.sql` (email / CEAS).
**Models:** `phish-lr-2026.10.06` URL classifier (`agent/PhishingModel/phishing-url-model.json`, 4.8 KB, SHA-256 pinned in `agent/Services/PhishingModelManifest.cs`) and `email-lr-2026.10.06` email classifier (`agent/PhishingModel/email-phishing-model.json`, 42 KB, pinned in `agent/Services/EmailModelManifest.cs`).

Detection stays **detection and logging only**. No navigation blocking was
added; nothing in the agent blocks, redirects or delays a page.

## Status of the 10 items

| # | Item | Status | Implementation |
|---|---|---|---|
| 1 | URL extraction | DONE (kept, extended) | Browser address bar (`PhishingUrlDetector`; read by the per-session helper, since the service in Session 0 can't see the desktop), clipboard/on-screen text (`FreeTextUrlExtractor`, unchanged rules: http(s) and `www.` only, no bare `example.com`, no file names, bounded). The extractor now also carries the matched URL in memory so the analyzer can use path/query features. |
| 2 | Domain extraction / normalization | DONE (extended) | `PhishingUrlParser`: lowercase host, Unicode **and** punycode forms, registrable domain (multi-label suffixes like `co.uk`/`com.pk`; shared-hosting platforms like `*.github.io`, `*.web.app` as separate registrable domains), subdomain, path/query/fragment/port, IPv4/IPv6, private/local hosts, bounded length. |
| 3 | Suspicious URL detection | DONE (rules kept, now one input to scoring) | URLhaus, typosquat near-miss, brand + keyword: unchanged, each still a detection on its own. New PhishTank feed. All of them, plus ML and lexical indicators, now produce **structured evidence** (`{code, weight, detail}`). |
| 4 | Phishing feature extraction | DONE (new) | `PhishingFeatureExtractor` (`lexical-v1`): 48 deterministic features. Structural (lengths, dots/hyphens/underscores/digits/specials, digit ratio, %-encoding, subdomain/path depth, query params, label count). Host (IPv4/IPv6, punycode, suspicious TLD, subdomain length, host/URL entropy, unusual chars, host digit ratio, longest label, shared hosting). Security (non-standard port, HTTPS, userinfo, `@`, redirect parameters, shorteners, executable downloads, double extensions, encoded host/path, `//` in path). Brand (brand off its own domain, near-brand edit distance, brand in subdomain/path/registrable name, brand + keyword). Keywords (credential/financial/action counts). Keywords alone never make a detection. |
| 5 | PhishTank dataset | DONE | Runtime feed (`PhishTankFeed`) via the reusable `ThreatFeed` base (URLhaus now uses it too). Verified + online rows only. Exact-URL matching always; host matching only for attacker-owned hosts. Size-capped download, validation, private/local entries rejected as poisoned, dedup, atomic on-disk cache, cache reload on restart, periodic refresh (6h), stale marking (48h), fail-soft. Optional application key via `Agent:PhishTankAppKey` (never committed or logged); without it, the public rate-limited download. Toggle: policy `phishtank_enabled`. Also the positive class for training. |
| 6 | CEAS | **DONE** (email scanning, 2026-10-06 second round) | Email ingestion (`.eml` drop folder, policy-gated) → defensive MIME parser → email features → email classifier trained on **CEAS_08** (+ Nazario, SpamAssassin, Enron) → every URL through the URL pipeline → the same confidence/risk → one `source = 'email'` event → manager → `phishing_url_events` → `phishing_email` incident/alert. Tested end to end. See "Email phishing (CEAS)" below. It is a custom Aegis classifier trained on CEAS data, **not** the original CEAS challenge model. |
| 7 | Phishing ML classifier | DONE | Local logistic regression (`PhishingMlModel`), deterministic in-process inference (dot product + sigmoid), works offline. Model file with version, feature version, standardization and weights. Hash-pinned. Integrated into every phishing analysis. |
| 8 | Phishing confidence score | DONE | 0–1 noisy-OR evidence combination (below). Stored as `confidence`. |
| 9 | Phishing risk score | DONE | 0–100 plus band, separate from confidence (below). Stored as `risk_score` / `risk_band`; drives alert severity. |
| 10 | Phishing event generation | DONE (extended) | `PhishingUrlEventQueue` (encrypted, unchanged) now carries confidence, risk, band, ML score, model and feature versions, evidence, `policy_id`, `event_id`. URL redacted to scheme/host/port/path plus query parameter *names*. Idempotent ingest. Clipboard/on-screen URL findings carry the same scores. |

## Email phishing (CEAS)

The first round of this report marked CEAS "not applicable" because Aegis had
no email scanning. This round added an email scanning pipeline, so CEAS now
has a real job: it is the primary training corpus of the email classifier.

### Prior art audited

An archived, never-merged branch (`archive/feature-OCR-2026-07-29`, commit
`ac77620`) had `ml-models/email-phishing/train_email.py`. That was a TF-IDF
classifier on `data/CEAS_08.csv`, served by a separate Python service, and
fed "email-like" fields guessed from OCR'd screen text by
`EmailContentExtractor.cs`. It was **not reused**:
- It needs a second runtime: Python and scikit-learn on the endpoint.
- It has no pinned model integrity.
- Its input (OCR'd screens) doesn't exist on `main`.
- It was evaluated only on CEAS's own split, which (as measured below)
  badly overstates real-world performance.

It informed the choice of corpus and features only.

### Ingestion architecture

```
.eml file in %ProgramData%\EndpointDLP\email-inbox          (EmailPhishingWorker, policy-gated)
  -> EmailMessageParser   headers, RFC 2047, MIME, base64/QP, charsets, HTML text/links,
                          hidden text, forms, scripts, attachment METADATA; never executes,
                          renders, fetches or opens anything; 10 MB / 256 KB headers /
                          depth 8 / 100 parts / 1M chars / 50 attachments
  -> EmailFeatureExtractor  email-v1 (36 dense + 4,096 hashed word bins; URL signals reuse
                            PhishingFeatureExtractor)
  -> EmailMlModel           CEAS-trained logistic regression, hash-pinned, offline
  -> PhishingAnalyzer       for every URL in the message (URLhaus, PhishTank, typosquat, URL model)
  -> EmailPhishingAnalyzer  deterministic email indicators + one decision, the shared
                            PhishingAnalyzer.ComputeConfidence / ComputeRisk
  -> PhishingUrlEventQueue (encrypted) -> POST /api/agents/phishing-url-events (source = 'email')
  -> phishing_url_events -> incident source 'phishing_email' + alert
```

Aegis has no Outlook/IMAP integration. The ingestion interface is an
agent-owned inbox folder that anything able to export `.eml` can feed: a
mail gateway's journaling/BCC export, a "report phishing" add-in, or an
admin. Each message is scanned once (dedup by message hash), then deleted;
raw mail is never kept. A locked file is retried on the next poll.

### Model and data

`tools/phishing-model/email-model-card.md` has the full card; the training
procedure is in `tools/phishing-model/README.md`.

- **Data:** "Phishing Email Curated Datasets" (Champa et al., Zenodo record
  8339691, CC BY 4.0), downloaded and MD5-verified by
  `fetch_email_datasets.py`; none of it is committed.
  - Training: **CEAS_08** (39,154 messages, primary), Nazario (1,565 phishing), SpamAssassin (5,809), Enron (29,767).
  - External hold-outs, never trained on: Ling (2,859), Nigerian_Fraud (3,332), TREC_06 (16,399).
- **Labels:** 1 = spam or phishing, 0 = legitimate, using each corpus's own
  labels. CEAS's positives are mostly spam; phishing is a subset.
- **Why not CEAS_08 alone.** Trained on it alone, the model looked perfect
  on CEAS's own test split (ROC-AUC 0.999), but it caught only **32%** of
  Nazario phishing and flagged **10.7%** of SpamAssassin legitimate mail.
  Adding Nazario and SpamAssassin fixed recall but still flagged **26%** of
  Enron corporate mail at the threshold, so Enron was added too. Each step
  was measured on corpora outside training. This is the honest reason the
  shipped model is "CEAS-primary" rather than "CEAS-only".
- **Split** by SHA-256 of the sender's registrable domain, 70/10/20; no
  sender domain is in two splits.
- **Algorithm:** class-balanced logistic regression (L2 1e-4 dense, 3e-3
  hashed), full-batch Adam, 600 epochs. Deterministic: two runs produced a
  byte-identical model (SHA-256 `D93F97E3…F8B6`).
- **Threshold 0.895:** the lowest with validation false-positive rate ≤ 0.5%
  and precision ≥ 0.98.

Test split (sender domains unseen), 14,196 messages:

| Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR | TP / FP / TN / FN |
|---|---|---|---|---|---|---|---|
| 0.50 | 0.960 | 0.952 | 0.975 | 0.963 | 5.85% | 2.51% | 7502 / 380 / 6121 / 193 |
| 0.895 | 0.870 | 0.989 | 0.769 | 0.865 | 1.03% | 23.1% | 5919 / 67 / 6434 / 1776 |

ROC-AUC **0.9905**. Results per training corpus and threshold are in the card.

External corpora, never trained on (recall at 0.5 / at threshold; legitimate-mail FPR at 0.5 / at threshold):

| Corpus | Recall | FPR |
|---|---|---|
| Nigerian_Fraud (fraud only) | 95.5% / 74.5% | n/a |
| Ling | 92.8% / 69.0% | 13.5% / 0.83% |
| TREC_06 | 86.9% / 49.2% | 6.1% / 0.78% |

**Consequence for the decision rule.** About 1% of independent legitimate
mail still scores above the threshold. So the model alone **never** raises
an event: it also needs a concrete phishing indicator (see below). Below the
threshold, its score only feeds confidence.

### Email features and evidence

- **Learned** (from what CEAS-style corpora contain):
  - subject and body language: urgency, credential, financial, security, threat, call to action, password reset;
  - money amounts, capitalisation, exclamation marks, reply/forward prefix;
  - sender shape: display name, digits, free-mail, suspicious TLD, brand in display name off its own domain;
  - body URLs, through the URL feature extractor: count, distinct domains, IP hosts, shorteners, suspicious TLDs, brand off its domain, credential paths, downloads, none on the sender's domain;
  - hashed words.
- **Deterministic** (not in the corpora). Each is evidence with a strength:

| Indicator | Strength |
|---|---|
| Look-alike sender domain (typosquat rule) | 0.65 |
| Double-extension attachment | 0.50 |
| Link text shows one domain, link goes to another | 0.45 |
| Display name names a brand sent from another domain | 0.40 |
| Dangerous attachment type (executable, script, HTML page, macro document, disk image, shortcut) | 0.35 |
| Reply-to on a different registrable domain | 0.30 |
| Credential request (credential language + a link or call to action) | 0.25 |
| HTML form in the message | 0.25 |
| Hidden text (> 50 characters) | 0.20 |
| Password-reset language | 0.15 |
| Script in the message | 0.15 |
| Several suspicious URLs | 0.15 |
| Urgency or threat language (2+ phrases) | 0.12 |
| Archive attachment | 0.10 |
| Financial language (2+ phrases) | 0.10 |

  Attachments are judged by **static metadata only**: name, extension, size
  and MIME type. No attachment content is decoded, scanned or opened, and
  CEAS does not "scan attachments".
- **URL evidence:** the strongest URL's own evidence (feed listing, URL
  model, brand impersonation, IP host…) is carried into the email decision.
  A message with many URLs is still one event.

### Integration with confidence and risk

There is one scoring system:
- **Confidence** is `PhishingAnalyzer.ComputeConfidence` over all evidence:
  email model `0.9 × (p − 0.5)/0.5`, the deterministic indicators above, and
  URL evidence. If the email model is clearly benign (p < 0.1) and no feed
  lists a URL, the result is damped × 0.85.
- **Risk** is `PhishingAnalyzer.ComputeRisk` (refactored into one shared
  function, browser behaviour unchanged): confidence × 70, plus 15 for a feed
  listing, 10 for credential harvesting (credential request, password reset,
  impersonation, look-alike sender, link mismatch or a typosquat URL), 8 for
  financial signals, and 10 for a dangerous attachment or download URL. Risk
  is capped at 49 while confidence < 0.5, so a weak result can't become
  high or critical.

**Reported** when one of these holds, checked in this order:
1. a URL rule match (feed or typosquat);
2. a look-alike sender;
3. the email model at or above 0.895 **plus** at least one concrete
   indicator (reply-to mismatch, impersonation, link mismatch, credential
   request, password reset, hidden text, form, dangerous attachment, or a URL
   scoring ≥ 0.5);
4. a URL the URL classifier alone flags.

Then `email_min_confidence` applies.

### Policy, events, privacy

- **Settings** (`phishing_config`, migration 0036): `email_scanning_enabled`
  (**default off**, because reading mail content must be an explicit admin
  decision and needs an ingestion source), `email_model_enabled`,
  `email_url_checks_enabled`, `email_min_confidence` and
  `email_min_alert_risk`. They are validated by the API and a table check,
  delivered in the effective policy (a change changes the hash), and
  editable in the console.
- **Policy off:** with the policy disabled or email scanning off, no file is
  read.
- **Event:** the existing `phishing_url_events` row with `source = 'email'`.
  It stores the sender domain, the subject with addresses, URLs and digit
  runs masked, the SHA-256 of the Message-ID (never the ID), the email and
  URL model scores and versions, evidence, the strongest URL (redacted like
  browser URLs), the URL count, and attachment metadata.
- **Never stored:** bodies, recipients, the sender's local part, or
  attachment contents.
- **Idempotency:** `event_id` is derived from the message hash, so
  re-submitting the same message is one row and one incident.
- **Incidents:** source `phishing_email`, with severity from the risk band
  and `email_min_alert_risk` applied by the trigger.

### Feeds and datasets by role

| Source | Runtime threat feed | Training data | Evaluation data |
|---|---|---|---|
| URLhaus | yes (host blocklist) | no | no |
| PhishTank online-valid | yes (URL / attacker-host blocklist) | yes: phishing | yes: test split |
| OpenPhish | no | no | yes: external hold-out (unseen domains) |
| Tranco top-1M + Common Crawl CDX | no | yes: benign | yes: test split |
| CEAS_08 (+ Nazario, SpamAssassin, Enron) | no | yes: email classifier | yes: email test split |
| Ling, Nigerian_Fraud, TREC_06 | no | no | yes: email external hold-outs |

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

**When a warning is recorded (`ml_suspicious`, migration 0089):** no rule,
ML from 0.5 up to 0.975, and a concrete sign in the address: an IP host,
punycode, `user@` before the host, a suspicious ending, many subdomains,
encoded characters, an unusual port, a program download, a double extension,
a brand name on a foreign domain, free hosting, or a login word in the host.
Its risk is at most 24 (low). It is stored and shown in the central timeline
as low severity. It raises no incident or alert and adds no risk score.
Browser addresses only.

The sign is needed because the score alone is not usable at 0.5. On 3,000 popular domains (Tranco list) the score alone passed 0.5 on 91% of plain home pages, because the training pages mostly had paths. Measured on 23 December 2026, feeds off:

| Addresses | Detection (0.975) | Warning, score alone | Warning, with a sign |
|---|---|---|---|
| Popular home pages, with `www` | 3.5% | 90.5% | 2.0% |
| Popular domains, `/login` | 2.7% | 88.0% | 2.7% |
| Popular domains, an article page | 1.3% | 2.5% | 2.4% |
| PhishTank sample (4,000) | 46.3% | 31.0% | 4.7% |

The PhishTank file is from July 2026 and may contain addresses used in
training, so the last row is a comparison between rules, not an accuracy
result.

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

## Database (migration 0089, warnings)

- `match_type` gains `ml_suspicious`: browser rows only, with a confidence and no feed.
- The incident trigger returns early for it. Everything else is as in 0036.
- Apply it before the manager and the agents. An older manager refuses a batch that contains a warning.

## Database (migration 0036, email)

- `phishing_url_events` changes:
  - New columns: `source` (`browser` default | `email`), `email_sender_domain`, `email_subject` (≤ 150, masked), `email_message_hash` (64 hex), `email_model_score`, `email_model_version`, `email_url_count`, and `email_attachments` (jsonb metadata, ≤ 8 KB).
  - `url` and `browser_process_*` are now nullable, but a `source_shape` check still requires them for browser rows and forbids them for email rows.
  - `match_type` gains `email_model`, which is allowed for email rows only.
- `policies_phishing_config_shape` is restated through `phishing_config_is_valid()` with the email keys and their ranges; unknown keys are rejected.
- `incidents_source_check` restates the full list plus `phishing_email`.
- The trigger writes email summaries and uses `email_min_alert_risk` for email rows. Severity still comes from the risk bands.
- Additive and idempotent; 0025, 0031 and 0035 were not edited.
- Also fixed: the console's incident filter (`routes/incidents.js`) rejected the existing `phishing_url` and `pii_discovery` sources; it now accepts every source, including `phishing_email`.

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
| Agent `dotnet test EndpointDlp.Agent.Tests` | 835 | 916 (URL round) → **955 passed, 0 failed** (email round) |
| Server `npm test` (includes PGlite tests with every migration applied) | 296 | 313 (URL round) → **324 passed, 0 failed** (email round) |
| Frontend `vite build`, `oxlint` | builds | builds; 0 lint errors (1 pre-existing warning) |

New and extended tests:
- **Agent:** `PhishingAnalysisTests` (parsing/domains, each feature group, determinism, PhishTank/URLhaus parsing and poisoning, feed cache/restart/fail-soft/oversize/stale, model load/missing/corrupt/tampered/incompatible/NaN, shipped model sanity, analyzer rules, ML-only, fallbacks, bounds, confidence ≠ risk, `min_confidence`, settings, redaction, free-text pipeline). `PhishingDetectorIntegrationTests` (detector → encrypted queue → upload, policy-off gate, re-analysis suppression, cooldown, repeats, retry with stable `event_id`s, unreadable lines, restart).
- **Server:** `phishingScoring.test.js` (config validation, event validation, migration constraints, risk-band severity, `min_alert_risk`, idempotent re-send, legacy rows, clipboard scores, effective policy and hash change).
- **Updated tests:** the reliability test's detector construction, and two tests that used `ml` as their example of an invalid match type.
- **Email round, agent:** `EmailPhishingTests` (39 tests):
  - **parser:** plain, HTML (scripts/styles excluded, hidden text, forms, links), multipart/alternative with QP + base64 and charsets, RFC 2047 headers, attachments as metadata (RFC 2231 names, path stripping, never parsed), malformed and garbage input, missing headers, reply-to, size/depth/part limits, random-byte fuzz;
  - **features and model:** feature determinism, shipped email model pinned and separating phishing from benign, and missing / corrupt / tampered / incompatible models;
  - **analyzer:** credential, financial, password-reset, impersonation/threat, benign colleague / newsletter / marketing, URL feed match / typosquat link / multiple URLs / no URLs, look-alike sender, dangerous attachments, model off / URL checks off / model unavailable, model alone not enough, min confidence, privacy masking, stable message hash and event id, settings defaults;
  - **worker:** policy off reads nothing, policy on queues one email event and removes messages, upload carries no body/recipient/local part, duplicates, locked files.
- **Email round, server:** `phishingEmail.test.js` (email settings, email event validation, browser/email field separation, 0036 table shape, `phishing_email` incidents and wording, idempotent re-submission, `email_min_alert_risk` vs `min_alert_risk`, existing rows default to `browser`). Updated: the 0031 test that asserted `phishing_url_events.url` / `browser_process_*` are `NOT NULL` now asserts that browser rows still can't omit them (0036 relaxed the column constraint for email rows only).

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

### Email live verification (second round, synthetic messages only)

Same setup as above: the real manager router over HTTP on PGlite with
migrations 0001–0036, and synthetic URLhaus/PhishTank fixtures. Real agent
code (`EmailPhishingWorker`, `EmailMessageParser`, the shipped email and URL
models, `EmailPhishingAnalyzer`, the encrypted queue and upload) applied the
fetched policy as `PolicyWorker` does. Messages were written into the drop
folder.

| # | Scenario | Result |
|---|---|---|
| 1 | Credential phishing (impersonated display name, reply-to elsewhere, link text ≠ target) | detected `email_model`; email model 1.00; confidence 0.99, risk 87 critical |
| 2 | Financial phishing (overdue invoice, wire transfer) | detected `email_model`; 0.99 / 87 critical |
| 3 | Password-reset phishing | detected `email_model`; 0.99 / 79 critical |
| 4 | Benign colleague email | email model 0.28, confidence 0.00, **no event** |
| 5 | Phishing with a PhishTank-listed synthetic URL | detected `blocklist` / `phishtank`; 0.99 / 84 critical |
| 6 | Duplicate submission (same Message-ID) | not re-scanned by the agent; re-sending the stored events directly to the manager created no new rows or incidents |
| 7 | Email scanning OFF | nothing read; the message stayed in the folder; no event |
| 8 | CEAS model OFF | still detected (`ml`: URL classifier + deterministic indicators); email model score null, status `disabled` |

The database ended with 5 email rows, each `source = 'email'` with
redacted URLs, masked subjects (`Overdue invoice ####### - …`), message
hashes, scores, evidence and model versions, and no browser fields. There
were 5 `phishing_email` incidents, all `critical`. A full-dump search found
no recipient address, body text, sender local part, query value or amount.
Every scanned message was removed from the drop folder after scanning.

## Remaining limitations

- **Lexical-only model.** It sees the URL, not the page: no HTML, certificate, WHOIS or DNS age. Phishing on compromised legitimate sites with clean URLs, or on shared platforms with innocuous paths, is hard for it; feeds remain the main signal there.
- **Training data is a snapshot** (PhishTank and Common Crawl, October 2026). Phishing patterns drift, so retrain periodically with the documented pipeline. Benign data is Tranco-listed crawl pages, so long-tail personal sites are under-represented.
- **Registrable domains** use a curated suffix list, not the full Public Suffix List.
- **PhishTank without a key** is rate-limited per IP; fleets should configure `PhishTankAppKey`.
- **`min_alert_risk`** applies to browser events (`phishing_url_events`). Clipboard/on-screen URL findings follow the risk bands but have no per-policy alert minimum, because they're filed under the clipboard policy.
- **Email ingestion is a drop folder**, not a mailbox connector: no Outlook/IMAP/Graph integration. Messages must be exported as `.eml` (Outlook `.msg` is not parsed).
- **The email model is content-based and corpus-limited.** About 1% false positives on independent legitimate mail at its threshold (hence the indicator requirement), lower stand-alone recall at that threshold (49–75% on external corpora), and its positives are mostly spam rather than phishing. CEAS_08 is from 2008; the newest training corpus is older than current phishing styles.
- **No header authentication:** SPF, DKIM and DMARC results are not checked; there is no sending-infrastructure reputation.
- **Attachments: static metadata only.** No content scanning, sandboxing or macro analysis.
- No browser display-text-vs-href checks (that applies only to email HTML links), and no navigation blocking: by scope.
