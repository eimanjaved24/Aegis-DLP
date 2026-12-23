# Alert Triage Assistant

A chat panel in the console for admin and super_admin. The **Assistant** button in the top bar
opens it over any page; closing it keeps the conversation. It answers:

- what to look at first, and why
- what happened in an incident, and what to check next
- who changed a policy, role, device or incident (audit log)
- which alerts nobody has acknowledged
- what is known about a device or a person

It only reads. To change an incident, open it from the answer and decide yourself. No database
migration is needed.

## Two ways to answer

| | Built-in answers | AI answers |
|---|---|---|
| Setting | none, always on | `TRIAGE_AI_ENABLED=true` and `ANTHROPIC_API_KEY` in `manager/server/.env` |
| Understands | the kinds of question listed above | free questions and follow-ups |
| Data sent out | none | masked records and the masked question, to Anthropic |
| Cost | none | each question costs money, usually several requests |

If the AI fails or its answer is refused, the page shows the built-in answer and says why. Each person
can switch the AI off with the checkbox under the question.

`TRIAGE_AI_MODEL` changes the model. The default, Claude Opus 5.6, requires Anthropic's 30-day data
retention. If it declines a request, another Claude model may answer; the page shows which one did.

## How the order is decided

Open incidents of the same kind on the same device are one entry. Points are added up, and the reasons
are always shown:

| Reason | Points |
|---|---|
| Correlated incident rated critical / high / medium / low / informational | 60 / 45 / 25 / 10 / 5 |
| Otherwise, its alert is critical / warning / info | 40 / 20 / 5 |
| The action was not blocked (not used for correlated incidents) | 20 |
| Device importance critical / high | 15 / 10 |
| Three or more open incidents of this kind on the device | 10 |
| Three or more kinds of incident on the device in 24 hours | 10 |
| Raised in the last 24 hours | 5 |
| Somebody is already investigating | −15 |
| At least 80% of three or more earlier ones were false positives (30 days) | −15 |

60 or more: look at first. 35 or more: soon. Below: can wait. The weights are our own choice and have not
been measured against real incidents. They only sort this list; no severity or risk score is changed.

## What the AI gets

- Names of devices, people, console accounts and policies are replaced by stand-ins such as `DEVICE-1`.
  The server puts the names back into the answer.
- File names, paths, summaries, alert texts, notes and detected content are not sent. A job title and
  department are sent if a directory is connected (see `EXPLAINABILITY.md`).
- In a typed question, known names, paths, addresses, e-mail addresses and file names are replaced. A
  name the system does not know is sent as typed.
- Its tools are the same read-only lookups the built-in answers use. It has none that change anything.
- An answer that names an incident, device or person no lookup returned is thrown away. This does not
  catch every mistake, so the page labels AI text and says what was looked at.

## Limits

- The newest 500 open incidents are ranked. The page says so when there may be more.
- 40 questions per person in 10 minutes; 30 AI answers per conversation.
- Conversations are kept in the manager's memory only. They end after 60 minutes without a question, on
  a restart, or when somebody has more than five.
- An incident on a device does not prove that the person signed in there caused it. Answers say so.

## Code and tests

| File | Purpose |
|---|---|
| `manager/server/src/routes/triage.js` | API, access and rate limit |
| `manager/server/src/lib/triage/index.js` | conversations; AI or built-in answer |
| `manager/server/src/lib/triage/records.js` | the lookups, each with a masked version |
| `manager/server/src/lib/triage/priority.js` | the order of the queue |
| `manager/server/src/lib/triage/builtIn.js` | recognises questions without AI |
| `manager/server/src/lib/triage/aliases.js` | stand-ins for names |
| `manager/server/src/lib/triage/ai.js` | AI requests, tools and checks |
| `manager/frontend/src/components/TriageAssistant.jsx` | the panel |

```
cd manager/server
node --test test/triageAssistant.test.js
```

The tests use synthetic data and a stand-in for the Claude API. They do not cover the quality of real AI
answers.
