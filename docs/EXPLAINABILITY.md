# Incident explanations

Every incident has an **Explanation** panel that says in plain language what happened, why it was
flagged, what was done, who was involved, what is not known and what to check next.

| Where | Who can see it |
|---|---|
| Incidents → open an incident | admin, super_admin |
| Security Intelligence → Correlated incidents → open one | admin, super_admin, auditor |

No database migration is needed. Explanations are built when the panel opens and are not stored.

User risk scores (UEBA) have their own explanation, which is separate work and not covered here.

## 1. Plain-language explanation (always on)

The server finds the record behind the incident and turns its fields into sentences. No AI is involved.
If the record is gone, or two records cannot be told apart, the panel says so.

A person is only named when the source recorded a user for that event, and the panel says how the user
is known. "Signed in at the time" is not proof of who acted.

## 2. User role from Active Directory or LDAP (optional)

Shows job title, department, manager and groups, and marks administrator and disabled accounts. The
role is context only. It never changes a severity or a score.

Set these in `manager/server/.env` and restart the manager. Use a read-only service account.

| Setting | Example |
|---|---|
| `LDAP_URL` | `ldaps://dc1.corp.example:636` |
| `LDAP_BIND_DN` | `CN=aegis-reader,OU=Service Accounts,DC=corp,DC=example` |
| `LDAP_BIND_PASSWORD` | |
| `LDAP_BASE_DN` | `DC=corp,DC=example` |
| `LDAP_DOMAIN` | `CORP,corp.example` (the part before `\` or after `@` in user names) |
| `LDAP_STARTTLS=true` | for `ldap://` with an upgrade to TLS |
| `LDAP_CA_FILE` | path to your own CA certificate (PEM), if needed |
| `LDAP_USER_ATTRIBUTE` | `uid` for OpenLDAP; default `sAMAccountName` |

An unencrypted `ldap://` connection is refused. `LDAP_ALLOW_INSECURE=true` allows it for a lab only.
Local Windows accounts are not looked up, because a domain user could have the same name. Results are
kept in memory for 10 minutes.

## 3. AI summary (optional, off by default)

Adds a **Summarise with AI** button. Claude retells the facts as a short summary with reasons and
questions. It runs only when somebody presses the button, and each use costs money.

```
EXPLAIN_AI_ENABLED=true
ANTHROPIC_API_KEY=...
# EXPLAIN_AI_MODEL=claude-opus-5-6
```

- **Sent:** the facts with names, file names, paths, addresses, hosts, programs and policy names
  removed. A job title and department are sent if known.
- **Never sent:** the content that was detected, and the incident summary.
- **Checked:** each reason must cite facts that were sent, and every number in digits must appear in
  them. Otherwise the answer is thrown away. This does not catch every mistake, so the panel labels the
  text as AI-written and shows the facts behind each reason.
- **Limits:** 20 requests per user in 10 minutes. The same facts are only asked once until the manager
  restarts.
- The default model, Claude Opus 5.6, requires Anthropic's 30-day data retention. If it declines a
  request, another Claude model may answer; the panel shows which one did.

## Code and tests

| File | Purpose |
|---|---|
| `manager/server/src/routes/explanations.js` | API, access and rate limit |
| `manager/server/src/lib/explain/evidence.js` | finds the record behind an incident |
| `manager/server/src/lib/explain/narrative.js` | the sentences, and their masked version for the AI |
| `manager/server/src/lib/explain/directory.js` | role lookup |
| `manager/server/src/lib/explain/ai.js` | AI request and checks |
| `manager/frontend/src/components/IncidentExplanation.jsx` | the panel |

A new incident source needs an entry in `evidence.js` and `narrative.js`. Until then its incidents show
their summary only.

```
cd manager/server
node --test test/explainRoutes.test.js test/explainDirectory.test.js test/explainAi.test.js
```

The tests use synthetic data, a small local LDAP server and a stand-in for the Claude API. They do not
cover a real Active Directory or the quality of real AI answers.
