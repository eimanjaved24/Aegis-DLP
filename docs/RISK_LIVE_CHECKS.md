# Live checks still open for the risk engine

Use synthetic data only. The manager must be running and the agent service online.

1. In Policies, enable the five "TEMP live test 2026-12-19" policies for PII discovery, phishing,
   screenshots, network and user activity. Check that they target this computer. Wait until the
   endpoint shows them as synced.
2. Trigger each event:

| Source | What to do | Expected score |
|---|---|---|
| PII | Save a text file in Documents containing the test card number 4111 1111 1111 1111 | Agent score x 0.8 x confidence; at most 80 |
| Phishing | Open `http://paypal-login.test/` in Chrome and keep that window in front for 30 seconds. `.test` is reserved, so no real site opens; the browser error page is expected | 34, medium (typosquat rule) |
| Screenshot | Take a screenshot with Win+Shift+S | 28, medium, for a detected capture; 14 for a shortcut only |
| Network | Add `example.com` to Blocked domains in the network policy, wait for sync, then run `Resolve-DnsName example.com` in PowerShell. Do not test with Chrome: see below | About 35, medium (rule score 50 x 0.7) |
| Session | With user activity on, lock with Win+L, unlock, then take a screenshot (or copy the test card number with a clipboard policy enabled) | One scored session |

   The agent learns domain names from Windows DNS lookups. Chrome can do its own lookups, and then
   the agent sees only an IP address, so a blocked domain opened in Chrome may not be detected.

   Ordinary browsing does not produce a network score: only events the network module scores at
   25 or more are stored.
3. In `manager/server` run `node scripts/risk-live-check.js --minutes 30`. It only reads.
4. Open UEBA, risk scores, and choose Sessions, then the session, to check its explanation.
5. Disable the five policies again and remove `example.com` from the blocked domains.

Record a source that stays at "nothing yet" as not verified, with the reason if known.
