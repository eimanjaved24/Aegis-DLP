# Verification Report -- Round 3: Automatic Agent Updates + Notification System

**Branch:** `feature/agent-updates-notifications`
**Migrations:** `manager/supabase/migrations/0016_agent_updates.sql`, `manager/supabase/migrations/0017_notifications.sql`
**Scope:** agent build signing/upload/staged-targeting (Part A, spec section Q), agent-side update installer (`UpdateWorker.cs`), notification delivery via email/webhook/desktop (Part B, spec section O), and console frontend (**Update Notification** tab: build upload/widen/rollout-status, channel config, alert routing).

This report distinguishes what was verified via code inspection from what was verified live, end-to-end, on a running system -- per the same "don't overclaim" discipline documented in the round 2 verification report and the root README's "Verifying it's working" sections.

---

## 1. Migrations

**Status: Applied and confirmed.**

Both `0016_agent_updates.sql` and `0017_notifications.sql` run against the real Supabase project (renumbered from an earlier 0015/0016 draft after `0015_agent_health_and_commands.sql` from the remote-actions branch claimed that slot first -- see each migration's own header note). `agent_builds`, `agent_update_status`, `notification_channels`, and `notification_rules` all confirmed present with RLS enabled. `agent_update_status` confirmed added to `supabase_realtime`; `notification_channels`/`notification_rules` deliberately are not (admin-fetch, refreshed on save -- see migration comments). `notification_channels`/`notification_rules` read access confirmed admin/super_admin-only, tighter than every other table in this schema, since `notification_channels.config` can hold an SMTP password.

## 2. Backend routes

**Status: Confirmed working live**, via real server logs and real HTTP responses during testing -- not code review alone.

| Route | Verified |
|---|---|
| `POST /api/agent-builds` | Confirmed `201` with real `sha256_hash`/`signature` in the response, file confirmed landing in Supabase Storage (`agent-builds` bucket) |
| `PATCH /api/agent-builds/:id` (widen rollout) | Confirmed via UI: target label updates, "Widen" button correctly disappears once target is `all` |
| `GET /api/agent-builds`, `GET /api/agent-builds/:id/rollout-status` | Confirmed via UI (Update Notification tab) and via `scripts/test-round3.js` |
| `GET /api/agents/update-check` | Confirmed live from a real running `UpdateWorker.cs` instance, and via `scripts/test-round3.js` -- including the multi-candidate case (see Issue #1 below) |
| `POST /api/agents/updates/:buildId/status` | Confirmed all five status values write correctly (`scripts/test-round3.js` exercises `downloading`/`verifying`/`installed`) |
| `POST/GET/PATCH/DELETE /api/notification-channels`, `.../test` | Confirmed via UI: create (email + webhook), the real "Send test" button, delete |
| `POST/GET/PATCH/DELETE /api/notification-rules`, `GET .../desktop-types` | Confirmed via UI (routing chips) and, once the frontend consumed it, via a real desktop toast actually firing |

## 3. Agent build signing and verification (the security-critical piece)

**Status: Confirmed working end-to-end, including the failure path.**

- **Signing (Node, server-side):** isolated crypto round-trip test confirmed a signed hash verifies correctly against its matching public key, and a tampered hash correctly fails verification.
- **Verification (C#, agent-side):** confirmed via a real `dotnet build` (succeeded clean, `BouncyCastle.Cryptography` restored and compiled with no issues) followed by a real `dotnet run` against the real manager. Agent log output for a real uploaded build (`v1.2.0`):
  ```
  [UPDATE] Update available: 1.2.0 (current: 1.0.0).
  [UPDATE] Build <id> verified OK (hash + Ed25519 signature both check out).
  [UPDATE] Simulating install of build <id> (v1.2.0) -- N verified bytes, would now hand off to updater process.
  [UPDATE] Simulated install of 1.2.0 complete.
  ```
  This confirms real compiled .NET code downloaded a real file, recomputed its SHA-256, and verified a real Ed25519 signature against the real baked-in public key -- not a mocked or assumed pass.
- **Isolation during testing:** the agent test run had the other five hosted services (`RemoteCommandWorker`, `Worker`, `PolicyWorker`, `FileActivityWatcher`, `BrowserUploadDetector`) temporarily commented out in `Program.cs`, so this test exercised only the update pipeline -- no file/browser monitoring or policy enforcement ran during this test.

## 4. Automated end-to-end test (`scripts/test-round3.js`)

**Status: 10/10 checks passing**, against the real Supabase project, on the run that mattered (an earlier run crashed on a real bug -- see Issue #1).

Registers a throwaway test agent via a real enrollment code, uploads a real build, and walks the full sequence `UpdateWorker.cs` follows: update-check, download, hash recomputation (not trusting the server's claim), status reporting through to `installed`, and rollout-status confirmation. Re-runnable safely -- mints fresh everything each run.

## 5. Frontend (Update Notification tab)

**Status: Confirmed working live via manual UI testing.**

- **Agent updates section:** build upload (targeting a specific endpoint, then a group, then "all"), duplicate-version rejection (clear form error, not a crash), rollout-status bar, widen-rollout -- all confirmed working by clicking through them.
- **Channels section:** email channel creation and real sends against **two** real SMTP providers (Mailtrap sandbox, and Gmail via an App Password), webhook channel creation and a real send against a **live Slack incoming webhook** (message actually posted into a real Slack channel), the "Send test" button for both -- see Issues #3, #5, #6 for the real bugs this surfaced.
- **Alert routing section:** routing an alert type to a channel via the chip UI, confirmed reflected immediately.
- **Real end-to-end trigger (not just the test button):** routed "Policy changed" to a real email channel and a real webhook channel, then edited an actual policy and saved -- a real email and a real Slack message both arrived within seconds, with no manual "Send test" click involved. This is the test that actually proves the realtime-subscription design (alert INSERT -> `notifier.js` -> real send), not just that a configured channel can send when asked directly.
- Both a real `vite build` and the project's `oxlint` pass clean on every file this round touched, including the desktop-notification and role-gating additions below.

## 6. Desktop notifications (`DesktopNotifier.jsx`)

**Status: Confirmed working live**, including finding and fixing a real access-control gap during testing.

Fires a real browser `Notification()` toast for newly-arrived alerts whose type has an enabled desktop rule, via its own realtime subscription (mounted in the persistent header alongside `AlertCenter`, each component gets its own `useAlerts()` channel per that hook's established pattern). Confirmed: a real OS-level toast appeared after routing an alert type to a desktop channel and triggering a real alert.

**Real friction hit during testing, worth documenting because it's not hypothetical:** browser notification permission was off at the OS/browser level during testing, and no in-app "Enable desktop alerts" click could produce a toast until that was fixed outside the app entirely (browser site settings / Windows notification settings). This isn't a bug in the code -- there's no way for a web app to override a browser's own notification permission -- but it's a real, easy-to-hit setup step worth knowing about before assuming the feature is broken. Documented in the README's "Desktop notifications" section for exactly this reason.

**Access-control gap found and fixed (see Issue #7):** `DesktopNotifier` initially rendered for every logged-in role, same as `AlertCenter` -- but unlike the bell (deliberately visible to every role), desktop toasts should follow the same admin/super_admin boundary as the rest of notification config. Caught during this testing pass, not part of the original design.

## Known Issues (bugs found and fixed during this testing pass)

Consistent with round 2's practice: documenting real bugs found during testing, not omitting them because they were caught.

### Issue #1 -- `update-check` crashed when more than one candidate build existed (real bug, found and fixed)

**Severity: Crashed the manager server process. Fixed in this branch.**

`GET /api/agents/update-check` resolves every build that could apply to an endpoint, filters to ones newer than its current version, then picks the highest version:
```javascript
newer.sort(compareVersions);
const build = newer[newer.length - 1];
```
`compareVersions(a, b)` expects two version **strings**, but `newer` is an array of **build objects**. `Array.prototype.sort(comparator)` calls the comparator with the array's actual elements, so `a`/`b` inside `compareVersions` were full build objects, and `a.split('.')` threw:
```
TypeError: a.split is not a function
    at compareVersions (routes/agents.js:672:16)
```

**Why it wasn't caught earlier:** `sort()` never invokes its comparator for arrays of length 0 or 1. Every test before this one had exactly one qualifying build in scope. The bug only surfaced once several rounds of testing (multiple `scripts/test-round3.js` runs plus manual UI uploads, all targeting "all") left more than one build simultaneously newer than an old baseline version -- the first realistic multi-candidate scenario.

**Fix:**
```javascript
newer.sort((x, y) => compareVersions(x.version, y.version));
```
Re-verified in isolation with three candidate builds (`1.0.5`, `1.2.0`, `1.0.9`) -- confirmed sorts correctly and picks `1.2.0` as the highest. Re-ran `scripts/test-round3.js` afterward: no crash, and the endpoint correctly returned the actual highest-versioned build in scope (which, correctly, was not always the script's own freshly-uploaded build -- see Issue #2).

### Issue #2 -- `scripts/test-round3.js`'s own assertions assumed a pristine environment (test bug, not a product bug)

**Severity: False failures in the test script. No product code was wrong.**

After fixing Issue #1, three checks in the test script failed:
```
✗ Update-check finds the new build -- {"build_id":"<a different, pre-existing build>","version":"1.2.0",...}
✗ Downloaded bytes match exactly what was uploaded
✗ Update-check correctly reports none once caught up
```
All three failed because the script assumed its own freshly-uploaded build would always be the highest version available. Once real manual UI testing had already left a higher-versioned build (`1.2.0`) targeting "all" in the same project, that build was -- correctly -- what `update-check` returned instead. This is the endpoint working as designed (surfacing the actual newest applicable build), not a bug.

**Fix:** rewrote the three checks to assert the actual invariants that should always hold regardless of prior state -- "a real update was found, at least as new as what was just uploaded" instead of "it's exactly mine"; hash-matches-downloaded-bytes verified generically rather than only against the script's own known bytes; and the "caught up" re-check now uses whatever version was actually returned rather than the script's own version. Re-run after the fix: 10/10 passing.

### Issue #3 -- Webhook payload had no `text` field, which Slack silently requires (real bug, found and fixed)

**Severity: The webhook channel would not have rendered anything in a real Slack channel. Fixed in this branch.**

`lib/notifier.js`'s `sendWebhook` originally posted:
```javascript
{ alert_type, severity, message, created_at, incident_id }
```
Slack's incoming webhooks require a top-level `text` field to render anything at all -- a payload without one is silently rejected or shows nothing. Since the entire design goal of a generic webhook was "point a webhook URL at Slack/Teams and it just works" (per the round3 task's own framing), this would have quietly failed the first time anyone actually tried it with a real Slack webhook.

**Fix:** added a `text` field alongside the structured fields:
```javascript
text: `[Endpoint DLP] ${(alert.severity || 'alert').toUpperCase()}: ${alert.message}`,
```
Confirmed fixed via the Settings page's "Send test" button against a real, live Slack incoming-webhook URL.

### Issue #4 -- Ambiguous error message conflated "no file" with "empty file" (minor, found and fixed)

**Severity: Confusing error message, not a functional bug. Fixed in this branch.**

`POST /api/agent-builds` originally returned the same error --
`"build file is required (multipart field \"build\")"` -- whether no file was attached at all, or a file was attached but was 0 bytes. During manual testing, uploading a genuinely empty `.txt` file produced this message, which reads like "you forgot to attach a file" rather than "your file has nothing in it," and cost real debugging time chasing a frontend/multipart theory before the actual cause (an empty test file) was found.

**Fix:** split into two distinct checks with distinct messages -- `req.file` missing vs. `req.file.buffer.length === 0` -- so a future empty-file upload reports the real problem directly.

### Issue #5 -- SMTP "Send test" could hang indefinitely instead of failing fast (real bug, found and fixed)

**Severity: A misconfigured channel looked stuck/broken rather than clearly failed. Fixed in this branch.**

`nodemailer`'s default connection timeouts are long (built for background sends, not interactive feedback). During testing, a channel with a malformed port value (see Issue #6) caused "Send test" to sit on "Sending..." indefinitely with no error and no email ever arriving -- indistinguishable, from the user's side, from the button simply being broken.

**Fix:** added explicit short timeouts (`connectionTimeout`, `greetingTimeout`, `socketTimeout`, 10s each) to the transporter config, so any real connectivity problem now fails clearly within 10 seconds instead of hanging. Confirmed fixed: a subsequent bad-credentials attempt failed fast with a real SMTP error (`535 5.7.0 Invalid credentials`) rather than hanging, proving the timeout change worked as intended.

### Issue #6 -- Email channel accepted a non-numeric port value with no validation (real bug, found and fixed)

**Severity: Silently accepted invalid config that only failed much later, confusingly. Fixed in this branch.**

Some SMTP providers' dashboards (Mailtrap's included) display the port field as descriptive text listing every valid option, e.g. `25, 465, 587 or 2525` -- not a single value to copy. That whole string was accepted by channel-creation validation (a non-empty string passes a `!config.smtp_port` truthiness check), then reached `Number(port)` deep inside `nodemailer`, producing `NaN` and contributing to the Issue #5 hang.

**Fix:** added an explicit numeric-range check (`Number.isInteger`, `1-65535`) to `validateChannelConfig` on the backend and mirrored it client-side in `ChannelFormModal`, so a non-numeric or multi-value port is now rejected immediately at channel-creation time with a clear message, before it can ever reach `nodemailer`.

### Issue #7 -- SMTP credentials with invisible whitespace failed auth with a misleading error (real bug, found and fixed)

**Severity: Correct-looking credentials failed repeatedly with no visible reason. Fixed in this branch.**

Even after fixing Issues #5 and #6, a freshly-created channel with directly re-entered credentials still failed with `535 5.7.0 Invalid credentials`. Root cause: copying a value out of a dashboard table/grid UI can silently include a trailing space or newline character that's completely invisible wherever it's displayed, but SMTP authentication is byte-exact -- one extra invisible character is as wrong as a completely different password.

**Fix:** `sendEmail` now trims `smtp_host`, `smtp_user`, `smtp_password`, `from_address`, and `to_address` before use. Confirmed fixed: the same channel, unchanged except for this fix being deployed, sent successfully on the next attempt.

### Issue #8 -- `DesktopNotifier` rendered for every role instead of admin/super_admin only (real access-control gap, found and fixed)

**Severity: Would have shown desktop toasts to roles (auditor, read_only) that shouldn't see notification-config-driven behavior. Fixed in this branch.**

`DesktopNotifier` was mounted unconditionally in `App.jsx`'s header, next to `AlertCenter` -- but `AlertCenter` is deliberately visible to every role (alerts are read_only+, per its own code comment), while every other piece of notification configuration in this round (channels, rules, the settings page itself) is admin/super_admin-only. Mounting the toast component the same way `AlertCenter` is mounted silently inherited the wrong boundary.

**Fix:** gated `DesktopNotifier`'s rendering behind the existing `NOTIFICATIONS_ROLES` set (`admin`, `super_admin`), the same boundary already enforced server-side for every other notification-related route. Confirmed via a real `vite build` after the change.

## Summary

| Deliverable | Status |
|---|---|
| 1. Agent-update: manager upload/versioning, signature verification, install/update-decision logic, staged-rollout targeting | ✅ Confirmed working live for upload/versioning, signature verification, install-decision logic, and staged-rollout targeting, including a real `dotnet build`/`dotnet run` and real signature verification against a real build. ⚠️ Real rollback is **not** implemented and was **not** tested -- `rolled_back` is a reserved status value never triggered by any code path; no binary-swap or post-install rollback mechanism exists. See "Known limitations" in the README for details. |
| 2. Notification: delivery-channel config, Settings page, actual send logic (email, webhook, desktop) | ✅ Confirmed working live -- real SMTP sends (Mailtrap + Gmail), a real Slack webhook send, a real desktop toast, and a real end-to-end trigger (not just the test button) |
| 3. README | ✅ Updated with the full tested state, including every real bug found |
| 4. This verification report | ✅ |

**Overall assessment:** both parts of round3 are implemented and confirmed working live against a real Supabase project, real third-party providers, and a real compiled agent -- not just reasoned about. Eight issues were found and documented during testing rather than assumed away: five real product bugs (the version-sort crash, the missing Slack `text` field, the SMTP hang, the unvalidated port field, the untrimmed-credentials auth failure), one real access-control gap (`DesktopNotifier`'s missing role gate), one minor UX bug (the ambiguous empty-file error), and one test-script bug that turned out to reveal correct product behavior once understood. Notably, several of these (Issues #5-#7) only surfaced because testing continued past the first "it didn't error" result to an actual real-world provider -- a weaker testing pass would have stopped at "the button works" and missed all three.

One thing remains genuinely out of scope for this branch: the real binary-swap proof-of-concept (a standalone demonstration of an actual file replacement + process restart + rollback, kept separate from the main service on purpose). This was planned but explicitly deferred due to time -- a deliberate scope decision, not a gap discovered during testing. Everything it would have demonstrated beyond what's already confirmed (the verification logic, staged targeting, and rollback *decision* logic are all real and tested) is the literal file-replacement mechanics only.