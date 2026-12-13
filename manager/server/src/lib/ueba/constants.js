// UEBA-Lite foundation (migration 0044): shared vocabulary. The category and
// source lists mirror the CHECK constraints on public.ueba_events -- the
// single place the application reads them from, so validation, routes and
// the normalizer cannot drift from what the database accepts.

const ACTIVITY_CATEGORIES = Object.freeze([
  'application_usage',
  'file_access',
  'clipboard_activity',
  'customer_profile_access',
  'authentication_activity',
  'after_hours_activity',
  'other_security_activity',
  // Migration 0058: Windows session lifecycle other than authentication
  // (logoff, lock, disconnect, observed / unobserved ends) and device
  // (USB plug / unplug) activity.
  'session_activity',
  'device_activity',
]);

// Existing Aegis tables the sync reads. Order is only the order they are
// visited in a run.
const SOURCES = Object.freeze([
  'file_events',
  'print_events',
  'browser_upload_events',
  'pii_scan_events',
  'phishing_url_events',
  'clipboard_events',
  'screen_text_events',
  // Migration 0058.
  'user_activity_events',
  'usb_device_events',
]);

const NORMALIZER_VERSION = 1;

// Quality flags the normalizer can attach. Nothing is corrected silently:
// every judgement it makes is recorded on the row.
const QUALITY_FLAGS = Object.freeze({
  USER_UNRESOLVED: 'user_unresolved',
  SERVICE_ACCOUNT: 'service_account',
  DEVICE_UNKNOWN: 'device_unknown',
  TIMESTAMP_MISSING: 'timestamp_missing',
  TIMESTAMP_FUTURE: 'timestamp_future',
  TIMESTAMP_IMPLAUSIBLE: 'timestamp_implausible',
  UNKNOWN_EVENT_TYPE: 'unknown_event_type',
  PRE_UEBA: 'pre_ueba',
  // The user is inferred from context, not the event's own account (USB:
  // the active, unlocked console session's user). identity_source 'inferred'.
  IDENTITY_INFERRED: 'identity_inferred',
});

// A source clock this far ahead of the manager's is treated as wrong.
const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;
// Anything before this is a defaulted/zero clock, not a real event time.
const MIN_PLAUSIBLE_TIME_MS = Date.UTC(2000, 0, 1);

const MAX_QUERY_RANGE_DAYS = 90;
const DEFAULT_QUERY_RANGE_DAYS = 7;
const MAX_PAGE_SIZE = 500;
const DEFAULT_PAGE_SIZE = 100;

module.exports = {
  ACTIVITY_CATEGORIES,
  SOURCES,
  NORMALIZER_VERSION,
  QUALITY_FLAGS,
  MAX_FUTURE_SKEW_MS,
  MIN_PLAUSIBLE_TIME_MS,
  MAX_QUERY_RANGE_DAYS,
  DEFAULT_QUERY_RANGE_DAYS,
  MAX_PAGE_SIZE,
  DEFAULT_PAGE_SIZE,
};
