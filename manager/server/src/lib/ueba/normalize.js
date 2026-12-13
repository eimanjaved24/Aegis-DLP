// Event normalization: existing Aegis source rows -> the canonical UEBA event.
//
// Pure and deterministic -- the same row (and the same `now`/`enabledAt`
// context) always yields the same event, and nothing here touches the
// database, so future baseline code can reuse it as-is.
//
// Input rows are the privacy-minimal projections produced by the SQL
// function ueba_source_batch (migration 0044): no file paths/names, URLs,
// masked values, document names or text. Output carries only coarse
// categories.
//
// Contract: normalizeSourceRow() never throws. It returns either
//   { ok: true,  event }                    -- ready for ueba_ingest_batch
//   { ok: false, reason, sourceEventId }    -- malformed; counted and logged by
//                                              the sync, never silently dropped
// Unknown event types are NOT rejected: they are kept under
// 'other.unknown' with the raw type (sanitized) in metadata and flagged.

const {
  SOURCES, NORMALIZER_VERSION, QUALITY_FLAGS,
} = require('./constants');
const { normalizeUserId, normalizeDeviceId, normalizeSid } = require('./identity');
const { resolveOccurredAt, parseInstant } = require('./timestamps');

function str(value, max) {
  if (typeof value !== 'string') return null;
  const t = value.trim();
  return t ? t.slice(0, max) : null;
}

function num(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

// A vocabulary token safe to store and compare: lower-case [a-z0-9_].
function token(value, max = 32) {
  const t = str(value, 128);
  if (!t) return null;
  const s = t.toLowerCase().replace(/[^a-z0-9_]/g, '_').replace(/_+/g, '_').slice(0, max);
  return s || null;
}

function cleanMetadata(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v === null || v === undefined || v === '') continue;
    out[k] = typeof v === 'string' ? v.slice(0, 128) : v;
  }
  return out;
}

const FILE_EVENT_TYPES = new Set(['create', 'delete', 'rename', 'modify', 'move', 'copy']);
const CLIPBOARD_EVENT_TYPES = new Set(['copy', 'paste', 'paste_blocked']);
// 'allowed' since migration 0038 (print security); before it only the other two.
const PRINT_OUTCOMES = new Set(['allowed', 'blocked', 'attempted']);

// -- Per-source mappers ------------------------------------------------------
// Each returns the source-specific part of the event:
//   { eventType, category, applicationName?, fileCategory?, fileExtension?,
//     success?, metadata?, userName?, unknownType? }

function mapFileEvent(row) {
  const type = token(row.event_type);
  const known = type && FILE_EVENT_TYPES.has(type);
  return {
    eventType: known ? `file.${type}` : 'other.unknown',
    category: known ? 'file_access' : 'other_security_activity',
    unknownType: known ? null : type || '(missing)',
    fileCategory: token(row.location_type, 64),
    fileExtension: str(row.extension, 32)?.toLowerCase().replace(/^\./, '') || null,
    userName: row.user_name,
    metadata: cleanMetadata({
      detected_file_type: token(row.detected_file_type, 64),
      size_bytes: num(row.file_size_bytes),
    }),
  };
}

function mapPrintEvent(row) {
  const outcome = token(row.outcome);
  const known = outcome && PRINT_OUTCOMES.has(outcome);
  return {
    eventType: known ? `print.${outcome}` : 'other.unknown',
    // Printing is data leaving the endpoint, not an application or file
    // read: closest canonical home is "other security activity".
    category: 'other_security_activity',
    unknownType: known ? null : outcome || '(missing)',
    // success = the user's action completed: a blocked job did not; an
    // 'attempted' one may have printed (see migration 0012); an 'allowed' one
    // was let through by policy (0038).
    success: known ? outcome !== 'blocked' : null,
    userName: row.user_name,
    metadata: cleanMetadata({ printer_name: str(row.printer_name, 128), page_count: num(row.page_count) }),
  };
}

function mapBrowserUpload(row) {
  return {
    eventType: 'browser.upload_selected',
    category: 'file_access',
    applicationName: str(row.browser_process_name, 260),
    fileExtension: str(row.selected_file_extension, 32)?.toLowerCase().replace(/^\./, '') || null,
    // Since 0058: the browser process's own account (process token), when the
    // agent could read it. Never the console user.
    ...processUser(row),
    metadata: cleanMetadata({ confidence: token(row.confidence, 16) }),
  };
}

function mapPiiScan(row) {
  return {
    eventType: 'pii.detected',
    category: 'other_security_activity',
    fileCategory: token(row.location_type, 64),
    fileExtension: str(row.extension, 32)?.toLowerCase().replace(/^\./, '') || null,
    userName: null, // no user on the source table
    metadata: cleanMetadata({ detection_type: token(row.detection_type, 32), risk_score: num(row.risk_score) }),
  };
}

function mapPhishingUrl(row) {
  return {
    eventType: 'phishing.url_detected',
    category: 'other_security_activity',
    applicationName: str(row.browser_process_name, 260),
    ...processUser(row), // 0058, as for browser uploads
    metadata: cleanMetadata({ match_type: token(row.match_type, 16), risk_band: token(row.risk_band, 16) }),
  };
}

function mapClipboard(row) {
  const type = token(row.event_type);
  const known = type && CLIPBOARD_EVENT_TYPES.has(type);
  return {
    eventType: known ? `clipboard.${type}` : 'other.unknown',
    category: known ? 'clipboard_activity' : 'other_security_activity',
    unknownType: known ? null : type || '(missing)',
    applicationName: str(row.destination_process, 260),
    success: known && type !== 'copy' ? type !== 'paste_blocked' : null,
    userName: row.user_name,
    metadata: cleanMetadata({
      finding_kind: token(row.finding_kind, 16),
      content_kind: token(row.content_kind, 16),
      detection_type: token(row.detection_type, 32),
      risk_score: num(row.risk_score),
    }),
  };
}

function mapScreenText(row) {
  return {
    eventType: 'screen_text.detected',
    // The foreground application the user had on screen.
    category: 'application_usage',
    applicationName: str(row.foreground_process, 260),
    userName: row.user_name,
    metadata: cleanMetadata({
      finding_kind: token(row.finding_kind, 16),
      detection_type: token(row.detection_type, 32),
      risk_score: num(row.risk_score),
    }),
  };
}

// Browser upload / phishing rows (0058): a user only when the agent read it
// from the browser process's own token.
function processUser(row) {
  if (row.user_attribution !== 'process_token') return { userName: null };
  return { userName: row.user_name, userSid: row.user_sid, windowsSessionId: num(row.windows_session_id) };
}

// Session events that are an authentication (a credential was presented or
// a session was resumed), versus the rest of the session lifecycle.
const AUTH_SESSION_TYPES = new Set(['session.logon', 'session.unlock', 'session.reconnect']);
const OTHER_SESSION_TYPES = new Set(['session.logoff', 'session.lock', 'session.disconnect', 'session.observed', 'session.end_unobserved']);

function mapUserActivity(row) {
  const type = typeof row.event_type === 'string' ? row.event_type : '';
  const resolved = row.user_resolution !== 'unresolved';
  const common = {
    userName: resolved ? row.user_name : null,
    userSid: resolved ? row.user_sid : null,
    windowsSessionId: num(row.windows_session_id),
  };
  const meta = {
    session_kind: token(row.session_kind, 16),
    confidence: token(row.confidence, 16),
    account_scope: token(row.account_scope, 16),
  };
  if (type === 'app.usage') {
    return {
      ...common,
      eventType: 'app.usage',
      category: 'application_usage',
      applicationName: str(row.process_name, 260),
      metadata: cleanMetadata({
        ...meta,
        foreground_seconds: num(row.foreground_seconds),
        activations: num(row.activations),
        publisher: str(row.publisher, 128),
      }),
    };
  }
  if (AUTH_SESSION_TYPES.has(type) || OTHER_SESSION_TYPES.has(type)) {
    return {
      ...common,
      eventType: type,
      category: AUTH_SESSION_TYPES.has(type) ? 'authentication_activity' : 'session_activity',
      // A session event is an action that completed.
      success: true,
      metadata: cleanMetadata({ ...meta, duration_seconds: num(row.duration_seconds), end_reason: token(row.end_reason, 32) }),
    };
  }
  return { ...common, eventType: 'other.unknown', category: 'other_security_activity', unknownType: token(type) || '(missing)', metadata: cleanMetadata(meta) };
}

const USB_UEBA_EVENT_TYPES = new Set(['connected', 'removed']);

function mapUsbEvent(row) {
  const type = token(row.event_type);
  const known = type && USB_UEBA_EVENT_TYPES.has(type);
  const attributed = row.user_attribution === 'console_session';
  return {
    eventType: known ? `usb.${type}` : 'other.unknown',
    category: known ? 'device_activity' : 'other_security_activity',
    unknownType: known ? null : type || '(missing)',
    // A blocked device did not get to do what the user plugged it in for.
    success: known ? row.decision !== 'block' : null,
    // Console-session user only (a USB device is plugged in physically), and
    // only ever as an INFERENCE: identity_source 'inferred'.
    userName: attributed ? row.user_name : null,
    userSid: attributed ? row.user_sid : null,
    windowsSessionId: attributed ? num(row.windows_session_id) : null,
    inferredIdentity: attributed,
    metadata: cleanMetadata({
      device_class: token(row.device_class, 32),
      decision: token(row.decision, 16),
      enforcement_status: token(row.enforcement_status, 32),
      essential: typeof row.essential === 'boolean' ? row.essential : null,
      attribution: token(row.user_attribution, 32) || 'none',
    }),
  };
}

const MAPPERS = Object.freeze({
  file_events: mapFileEvent,
  print_events: mapPrintEvent,
  browser_upload_events: mapBrowserUpload,
  pii_scan_events: mapPiiScan,
  phishing_url_events: mapPhishingUrl,
  clipboard_events: mapClipboard,
  screen_text_events: mapScreenText,
  user_activity_events: mapUserActivity,
  usb_device_events: mapUsbEvent,
});

// -- Public ------------------------------------------------------------------

// ctx: { now?: Date, enabledAt?: Date|string }  (both injectable for tests)
function normalizeSourceRow(source, row, ctx = {}) {
  const now = ctx.now || new Date();

  if (!SOURCES.includes(source)) {
    return { ok: false, reason: 'unknown_source', sourceEventId: null };
  }
  if (!row || typeof row !== 'object') {
    return { ok: false, reason: 'row_not_object', sourceEventId: null };
  }
  const sourceEventId = str(row.id === undefined || row.id === null ? null : String(row.id), 64);
  if (!sourceEventId) {
    return { ok: false, reason: 'missing_source_id', sourceEventId: null };
  }

  let mapped;
  try {
    mapped = MAPPERS[source](row);
  } catch (err) {
    // A mapper bug must not take the batch down or lose the row silently.
    return { ok: false, reason: `mapper_error:${err.message}`.slice(0, 120), sourceEventId };
  }

  const flags = new Set();

  const time = resolveOccurredAt(row.occurred_at, row.ingest_ts, now);
  time.flags.forEach((f) => flags.add(f));
  if (!time.occurredAt) {
    return { ok: false, reason: 'no_usable_timestamp', sourceEventId };
  }

  let identity = normalizeUserId(mapped.userName);
  const sid = normalizeSid(mapped.userSid);
  if (sid.service) {
    // The token says SYSTEM / a service: not a person, whatever the name says.
    identity = { userId: null, identitySource: 'unresolved', flags: [QUALITY_FLAGS.USER_UNRESOLVED, QUALITY_FLAGS.SERVICE_ACCOUNT] };
  } else if (identity.userId && mapped.inferredIdentity) {
    identity = { ...identity, identitySource: 'inferred', flags: [...identity.flags, QUALITY_FLAGS.IDENTITY_INFERRED] };
  }
  identity.flags.forEach((f) => flags.add(f));
  const sessionId = Number.isInteger(mapped.windowsSessionId) && mapped.windowsSessionId >= 0 && mapped.windowsSessionId <= 65535
    ? mapped.windowsSessionId : null;

  const device = normalizeDeviceId(row.endpoint_id);
  device.flags.forEach((f) => flags.add(f));

  if (mapped.unknownType !== undefined && mapped.unknownType !== null) {
    flags.add(QUALITY_FLAGS.UNKNOWN_EVENT_TYPE);
  }

  // Rows that reached the source before the sync first ran for it.
  const enabledAt = parseInstant(ctx.enabledAt);
  const ingest = parseInstant(row.ingest_ts);
  if (enabledAt && ingest && ingest.getTime() < enabledAt.getTime()) {
    flags.add(QUALITY_FLAGS.PRE_UEBA);
  }

  const metadata = { ...(mapped.metadata || {}) };
  if (mapped.unknownType) metadata.source_event_type = mapped.unknownType;
  if (time.originalOccurredAt) metadata.original_occurred_at = time.originalOccurredAt;

  return {
    ok: true,
    event: {
      user_id: identity.userId,
      identity_source: identity.identitySource,
      device_id: device.deviceId,
      event_type: mapped.eventType,
      activity_category: mapped.category,
      occurred_at: time.occurredAt,
      source,
      source_event_id: sourceEventId,
      application_name: mapped.applicationName || null,
      file_category: mapped.fileCategory || null,
      file_extension: mapped.fileExtension || null,
      customer_profile_id: null, // no Aegis source records customer/profile access yet
      success: typeof mapped.success === 'boolean' ? mapped.success : null,
      metadata,
      quality_flags: [...flags].sort(),
      normalizer_version: NORMALIZER_VERSION,
      // 0058. Only alongside a resolved person: a SID without a user_id
      // would be identity data with nobody to attribute it to.
      user_sid: identity.userId ? sid.sid : null,
      windows_session_id: sessionId,
    },
  };
}

// Normalizes a batch; returns { events, rejected: [{sourceEventId, reason}] }.
function normalizeBatch(source, rows, ctx = {}) {
  const events = [];
  const rejected = [];
  for (const row of Array.isArray(rows) ? rows : []) {
    const r = normalizeSourceRow(source, row, ctx);
    if (r.ok) events.push(r.event);
    else rejected.push({ sourceEventId: r.sourceEventId, reason: r.reason });
  }
  return { events, rejected };
}

module.exports = { normalizeSourceRow, normalizeBatch, MAPPERS };
