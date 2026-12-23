# Webcam event schema (version 1)

`POST /api/agents/webcam-events`, with the agent's existing bearer token. Body: `{ "events": [ ... ] }`, 1 to 500 events
(the agent sends up to 100). The endpoint comes from the token; an event that names one is refused. If any event in a
batch is invalid, the whole batch is refused with 400 and nothing is stored.

Defined in `agent/Models/WebcamModels.cs`, checked in `manager/server/src/lib/webcamSecurity.js`, enforced again by
the constraints on `public.webcam_events` (migration 0067). A test compares the agent's field list with the server's.

## Event types

| `event_type` | Meaning | `status_reason` |
|---|---|---|
| `phone_detected` | The model saw a phone in at least 2 of 3 checks | null |
| `camera_device_detected` | The model saw a camera in at least 2 of 3 checks | null |
| `webcam_monitoring_started` | The webcam is open and being analysed | null |
| `webcam_monitoring_stopped` | Monitoring ended | `policy_disabled`, `session_locked`, `session_not_eligible`, `helper_ended`, `agent_stopping`, `settings_changed` |
| `webcam_unavailable` | No picture | `camera_not_opened`, `camera_disconnected` |
| `webcam_detection_error` | Monitoring failed | `model_unavailable`, `model_rejected`, `inference_failed`, `capture_failed`, `worker_crashed`, `worker_stalled` |

### What detection really covers

| Class | Supported by the installed (pretrained) model | Implemented in the code | Tested with a real camera here |
|---|---|---|---|
| Phone | Yes | Yes | **No** |
| Camera | **No**, only the fine-tuned model has it, and that file is absent | Yes, with synthetic events | **No** |

`supported_classes` on `webcam_monitoring_started` reports what the loaded model can detect, so the console shows it
per endpoint. A `camera` result from a model without that class is dropped.

## Fields

| Field | Type | Detection | Status event |
|---|---|---|---|
| `event_id` | UUID, unique | required | required |
| `schema_version` | 1 | required | required |
| `event_type` | see above | required | required |
| `occurred_at` | ISO 8601, at most 10 minutes ahead of the manager | last sighting in the row | when it happened |
| `windows_session_id` | 1-65535 | session | session |
| `user_attribution` | `console_session` or `unresolved` | required | required |
| `user_name`, `user_sid` | `DOMAIN\user`, Windows SID | only with `console_session` | same |
| `webcam_device_id` | `camera-0` ... `camera-15` | the camera number | if known |
| `detection_class` | `phone`, `camera` | must match the type | null |
| `confidence` | 0 to 1 | highest in the row | null |
| `model_name`, `model_version` | letters, digits, `.`, `_`, `-` | required | if known |
| `supported_classes` | list | null | `webcam_monitoring_started` only |
| `detection_source` | `webcam_model` or `agent` | `webcam_model` | `agent` |
| `status_reason` | see above | null | required, except for started |
| `recurrence_count` | 1 to 1,000,000 | sightings in this row | null |
| `first_seen_at`, `last_seen_at` | ISO 8601 | required | null |
| `mode` | `log_only`, nothing else | required | required |
| `policy_id`, `policy_version`, `policy_content_hash`, `policy_decision_id` | provenance, as in migration 0060 | policy it ran under | same |

Added by the manager: `id`, `endpoint_id`, `received_at`, `incident_id`.

**There is no generic `metadata` field.** Every accepted value has its own typed column, because a free-form field is
where an image or a file path could slip in. Any other key is refused.

`webcam_device_id` is the number OpenCV uses. It is not a hardware identity: numbers can change when cameras are
plugged in or out.

`confidence` is the model's own score. It is not a calibrated probability, and it says nothing about whether the
screen was photographed.

## Throttling and duplicates

* The first sighting is sent at once. Repeats within `throttle_seconds` are counted, then sent as **one** event with
  `recurrence_count`, `first_seen_at` and `last_seen_at`. Pending counts are sent before a stop is reported.
* Status events are sent on change only, at most 60 per session and hour.
* `event_id` is unique, and re-sending a batch changes nothing: no second row, incident, or risk score.
* The agent keeps up to 20,000 unsent events, encrypted with DPAPI, and deletes them only after the manager accepts
  them. If a batch is refused with 400, the events are sent one by one and only the refused ones are dropped (logged).

## Example (synthetic)

```json
{ "event_id": "5c0f7c1e-6a0b-4d0f-9d55-0a4a7f0f2a11", "schema_version": 1, "event_type": "phone_detected",
  "occurred_at": "2026-12-21T09:15:30.000Z", "windows_session_id": 2, "user_name": "CORP\\alice",
  "user_sid": "S-1-5-21-1004336348-1177238915-682003330-1001", "user_attribution": "console_session",
  "webcam_device_id": "camera-0", "detection_class": "phone", "confidence": 0.61,
  "model_name": "webcam-detector-pretrained", "model_version": "pretrained-6ac2849833dc", "supported_classes": null,
  "detection_source": "webcam_model", "status_reason": null, "recurrence_count": 1,
  "first_seen_at": "2026-12-21T09:15:30.000Z", "last_seen_at": "2026-12-21T09:15:30.000Z", "mode": "log_only",
  "policy_id": null, "policy_version": null, "policy_content_hash": null, "policy_decision_id": null }
```

## Console API

Roles admin (with MFA), super_admin (with MFA) and auditor. read_only gets 403; the table's row-level security says the same.

| Route | Purpose |
|---|---|
| `GET /api/webcam-events` | List. Filters: `endpoint_id`, `user_name`, `event_type`, `from`, `to`, `min_confidence`, `max_confidence`. `sort` = `occurred_at`, `received_at`, `confidence`, `event_type`; `order`; `page`; `pageSize` (at most 200) |
| `GET /api/webcam-events/:id` | One event with its incident, alerts and event risk |
| `GET /api/webcam-security/status` | Counts in a window (7 days by default), and per endpoint the effective policy, its acknowledgement and the last reported state |
