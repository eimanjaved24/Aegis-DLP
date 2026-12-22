# Risk configuration (settings v1)
Migration `0064_risk_settings.sql`; code `lib/ueba/risk/riskSettings.js`.

Settings are `{ event, user, device }` overrides on the code defaults:
- `event`: sourceWeights, severityPoints, sensitivity, confidence, bonus, levels
- `user` and `device`: windowDays, halfLifeDays, minEventScore, repeatStep,
  repeatMax, sourceBoost, partBoost, and the medium/high/critical thresholds

User and device thresholds are separate. Every value is range-checked and
thresholds must ascend; an invalid change is rejected whole.

## API
- `GET /api/ueba/risk/settings`: admin, auditor, super_admin. Active version and history.
- `PUT /api/ueba/risk/settings` `{ settings, note }`: admin and super_admin only, MFA required.

Each save is a new immutable version with who, when, a note and config hashes.
Scores record the config hash they were calculated with; the version-to-hash
mapping is in the table. Roll back by saving the earlier settings again.
Changes apply within 30 seconds (cache). Unreadable settings at ingest fall
back to defaults and log an error.

## Not done
No settings screen yet, no impact preview, no session threshold (no session risk),
no escalation, no migration of the old environment-variable thresholds.

## History and preview

Migration 0069 (`0069_risk_score_history.sql`) stores user, device and session score history. Rows are added during escalation evaluation when a score, level or configuration changes. Rollback: the app works without the table; drop `risk_score_history` and `risk_history_record` to remove it.

"Preview impact" shows which user and device scores would change and writes nothing. Event scoring settings apply only to events scored after saving.
