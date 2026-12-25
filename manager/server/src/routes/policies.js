const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { resolveEffectivePolicies, computeResolvedHash } = require('../lib/policyResolver');
const { unsupportedIds } = require('../lib/endpointPlatform');
const { createAlert } = require('../lib/alerts');
const { logAuditAction } = require('../lib/auditLog');
const { BUILT_IN_DETECTORS, MIN_CONFIDENCE_RANGE } = require('../lib/piiDetectionTypes');
const { validateClipboardConfig } = require('../lib/clipboardSecurity');
const { validatePrintConfig } = require('../lib/printSecurity');
const { validateUsbConfig } = require('../lib/usbSecurity');
const { validateBluetoothConfig } = require('../lib/bluetoothSecurity');
const { validateScreenshotConfig } = require('../lib/screenshotSecurity');
const { validateBrowserUploadConfig } = require('../lib/browserUploadSecurity');
const { validateNetworkConfig } = require('../lib/networkMonitoring');
const { validateUserActivityConfig } = require('../lib/userActivity');
const { validateWebcamConfig } = require('../lib/webcamSecurity');
const { validateEmailDlpConfig } = require('../lib/emailDlp');

const router = express.Router();

// Optional free-text reason stored on the next policy version (migration 0059).
const CHANGE_NOTE_MAX = 500;
function readChangeNote(body) {
  const raw = body ? body.change_note : undefined;
  if (raw === undefined || raw === null) return { value: null };
  if (typeof raw !== 'string') return { error: 'change_note must be a string' };
  const v = raw.trim();
  if (v.length === 0) return { value: null };
  if (v.length > CHANGE_NOTE_MAX) return { error: `change_note must be at most ${CHANGE_NOTE_MAX} characters` };
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(v)) return { error: 'change_note contains control characters' };
  return { value: v };
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// Every policy type the manager accepts; must match the policies_type_check
// constraint (latest restatement: migrations 0024/0025).
const VALID_TYPES = new Set([
  'block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url',
  // Migration 0031. block_sensitive_clipboard implies clipboard monitoring
  // on the agent. The two clipboard types carry clipboard_config (0037).
  'monitor_clipboard', 'block_sensitive_clipboard', 'detect_screen_text',
  // Migration 0038. Print security: monitoring and sensitive-print blocking
  // as separate controls, both carrying print_config. block_printing above
  // keeps its legacy block-every-job behavior.
  'monitor_printing', 'block_sensitive_printing',
  // Migration 0039. USB device security: inventory/monitoring and
  // per-device blocking, both carrying usb_config. block_usb_storage above
  // keeps its legacy USBSTOR-driver behavior.
  'monitor_usb_devices', 'block_usb_devices',
  // Migration 0040. Bluetooth device security: monitoring and post-pairing
  // remediation, both carrying bluetooth_config.
  'monitor_bluetooth_devices', 'block_bluetooth_devices',
  // Migration 0041. Browser upload security, Phase 1: analysis and
  // warn-only policy evaluation, carrying browser_upload_config. Never
  // blocks an upload; block_file_copy keeps its own meaning.
  'monitor_browser_uploads',
  // Migration 0043. Network monitoring, Phase 1: connection / DNS metadata
  // and alerting, carrying network_config. Never blocks traffic.
  'monitor_network',
  // Migration 0056. Screenshot security: detection (monitor) and opt-in,
  // honestly-reported enforcement (block), both carrying screenshot_config.
  'monitor_screenshots', 'block_screenshots',
  // Migration 0058. User activity monitoring (feeds UEBA): session
  // lifecycle, input-idle state and application foreground usage, carrying
  // user_activity_config. Metadata only; never blocks anything.
  'monitor_user_activity',
  // Migration 0067. Webcam security: phone / camera detection, carrying
  // webcam_config. Log-only; there is no enforcing mode.
  'monitor_webcam',
  // Migration 0074. Outbound email DLP over the agent's pickup folder,
  // carrying email_dlp_config.
  'email_dlp',
]);
const CLIPBOARD_TYPES = new Set(['monitor_clipboard', 'block_sensitive_clipboard']);
const PRINT_TYPES = new Set(['monitor_printing', 'block_sensitive_printing']);
const USB_TYPES = new Set(['monitor_usb_devices', 'block_usb_devices']);
const BLUETOOTH_TYPES = new Set(['monitor_bluetooth_devices', 'block_bluetooth_devices']);
const BROWSER_UPLOAD_TYPES = new Set(['monitor_browser_uploads']);
const NETWORK_TYPES = new Set(['monitor_network']);
const SCREENSHOT_TYPES = new Set(['monitor_screenshots', 'block_screenshots']);
const USER_ACTIVITY_TYPES = new Set(['monitor_user_activity']);
const WEBCAM_TYPES = new Set(['monitor_webcam']);
const EMAIL_DLP_TYPES = new Set(['email_dlp']);
const VALID_TARGET_TYPES = new Set(['all', 'device', 'group']);

const VALID_LOCATION_TYPES = new Set(['desktop', 'downloads', 'documents', 'network_drive', 'usb']);
// Built-in detector names, from the one shared list (lib/piiDetectionTypes.js).
const VALID_DETECTORS = new Set(BUILT_IN_DETECTORS);
const VALID_TRIGGERS = new Set(['on_change']); // 'on_demand' is a future addition, see migration 0022
// Level for a scanned file with no findings (migration 0033). Only the two
// non-sensitive levels: confidential/restricted always come from findings.
const VALID_UNMATCHED_CLASSIFICATIONS = new Set(['public', 'internal']);

router.use(requireAuth);

// Normalizes a raw extensions array into the stored convention: lowercase,
// no leading '.' or '*' (e.g. "pdf", not "*.pdf" or ".PDF") -- same
// convention file_events.extension already uses (migration 0007), so the
// agent can compare a newly-created file's extension against a policy's
// blocked list with a plain string match. Drops non-string/empty entries
// and de-dupes; returns [] (not null) for non-array input so callers can
// treat "no valid extensions survived" uniformly whether the input was
// missing, empty, or garbage.
function normalizeExtensions(rawExtensions) {
  if (!Array.isArray(rawExtensions)) return [];
  const seen = new Set();
  const normalized = [];
  for (const raw of rawExtensions) {
    if (typeof raw !== 'string') continue;
    const cleaned = raw.trim().toLowerCase().replace(/^\*?\.*/, '');
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    normalized.push(cleaned);
  }
  return normalized;
}

// Validates a discovery_config payload for pii_discovery policies. Returns
// { error } or { value }. Unlike normalizeExtensions (silently drops bad
// entries), this rejects the whole request on an invalid shape -- a
// silently-dropped custom regex or a silently-emptied location_types list
// would leave an admin believing discovery is scoped/configured
// differently than it actually is, which is a much worse failure mode for
// a discovery feature than for a file-copy extension list.
function validateDiscoveryConfig(rawConfig) {
  if (typeof rawConfig !== 'object' || rawConfig === null || Array.isArray(rawConfig)) {
    return { error: 'discovery_config must be an object' };
  }

  const { location_types: locationTypes, detectors, custom_regex_rules: customRegexRules,
    custom_keyword_rules: customKeywordRules, trigger, unmatched_classification: unmatchedClassification,
    min_confidence: minConfidence } = rawConfig;

  if (!Array.isArray(locationTypes) || locationTypes.length === 0) {
    return { error: 'discovery_config.location_types must be a non-empty array' };
  }
  for (const loc of locationTypes) {
    if (!VALID_LOCATION_TYPES.has(loc)) {
      return { error: `discovery_config.location_types contains an invalid value: ${loc}` };
    }
  }

  const detectorList = detectors === undefined ? [] : detectors;
  if (!Array.isArray(detectorList)) {
    return { error: 'discovery_config.detectors must be an array' };
  }
  for (const d of detectorList) {
    if (!VALID_DETECTORS.has(d)) {
      return { error: `discovery_config.detectors contains an invalid value: ${d}` };
    }
  }

  const regexRules = customRegexRules === undefined ? [] : customRegexRules;
  if (!Array.isArray(regexRules)) {
    return { error: 'discovery_config.custom_regex_rules must be an array' };
  }
  for (const rule of regexRules) {
    if (!rule || typeof rule.name !== 'string' || !rule.name.trim()) {
      return { error: 'each custom_regex_rules entry needs a non-empty name' };
    }
    if (typeof rule.pattern !== 'string' || !rule.pattern) {
      return { error: `custom_regex_rules entry "${rule.name}" needs a non-empty pattern` };
    }
    try {
      // Compile-check only, using JS RegExp -- .NET regex syntax the
      // agent will actually use is a superset for everything this admin
      // UI is expected to produce, so this catches the common case
      // (typo'd/unbalanced pattern) without needing a .NET runtime here.
      // eslint-disable-next-line no-new
      new RegExp(rule.pattern);
    } catch (e) {
      return { error: `custom_regex_rules entry "${rule.name}" has an invalid pattern: ${e.message}` };
    }
  }

  const keywordRules = customKeywordRules === undefined ? [] : customKeywordRules;
  if (!Array.isArray(keywordRules)) {
    return { error: 'discovery_config.custom_keyword_rules must be an array' };
  }
  for (const rule of keywordRules) {
    if (!rule || typeof rule.name !== 'string' || !rule.name.trim()) {
      return { error: 'each custom_keyword_rules entry needs a non-empty name' };
    }
    if (!Array.isArray(rule.keywords) || rule.keywords.length === 0 || !rule.keywords.every((k) => typeof k === 'string' && k.trim())) {
      return { error: `custom_keyword_rules entry "${rule.name}" needs a non-empty array of non-empty keyword strings` };
    }
  }

  if (detectorList.length === 0 && regexRules.length === 0 && keywordRules.length === 0) {
    return { error: 'discovery_config must enable at least one built-in detector or one custom rule' };
  }

  const triggerValue = trigger === undefined ? 'on_change' : trigger;
  if (!VALID_TRIGGERS.has(triggerValue)) {
    return { error: `discovery_config.trigger must be one of: ${[...VALID_TRIGGERS].join(', ')}` };
  }

  // Optional; the agent defaults to 'internal' when it's absent, so a policy
  // saved before this setting existed keeps exactly its stored config.
  if (unmatchedClassification !== undefined && !VALID_UNMATCHED_CLASSIFICATIONS.has(unmatchedClassification)) {
    return {
      error: `discovery_config.unmatched_classification must be one of: ${[...VALID_UNMATCHED_CLASSIFICATIONS].join(', ')}`,
    };
  }

  // Optional detection threshold (migration 0034): the agent drops any
  // detection scoring below it before it becomes an event, incident or
  // classification. Absent/null = report everything (what every policy
  // saved before this setting did), so it is only stored when given.
  // Rounded to 2 decimals -- the precision detection confidence itself has.
  const hasMinConfidence = minConfidence !== undefined && minConfidence !== null;
  if (hasMinConfidence && (typeof minConfidence !== 'number' || !Number.isFinite(minConfidence)
    || minConfidence < MIN_CONFIDENCE_RANGE.min || minConfidence > MIN_CONFIDENCE_RANGE.max)) {
    return {
      error: `discovery_config.min_confidence must be a number between ${MIN_CONFIDENCE_RANGE.min} and ${MIN_CONFIDENCE_RANGE.max}`,
    };
  }

  return {
    value: {
      location_types: [...new Set(locationTypes)],
      detectors: [...new Set(detectorList)],
      custom_regex_rules: regexRules.map((r) => ({ name: r.name.trim(), pattern: r.pattern })),
      custom_keyword_rules: keywordRules.map((r) => ({ name: r.name.trim(), keywords: r.keywords.map((k) => k.trim()) })),
      trigger: triggerValue,
      ...(unmatchedClassification !== undefined && { unmatched_classification: unmatchedClassification }),
      ...(hasMinConfidence && { min_confidence: Math.round(minConfidence * 100) / 100 }),
    },
  };
}

// Validates a phishing_config payload for detect_phishing_url policies
// (migration 0035). Every field is optional and absent means the default
// (ML on, PhishTank on, min_confidence 0, min_alert_risk 0) -- i.e. a policy
// without phishing_config behaves exactly as before. Returns { error } or
// { value } (null/{} -> null: nothing to store).
function validatePhishingConfig(rawConfig) {
  if (rawConfig === undefined || rawConfig === null) {
    return { value: null };
  }
  if (typeof rawConfig !== 'object' || Array.isArray(rawConfig)) {
    return { error: 'phishing_config must be an object' };
  }
  const allowed = new Set([
    'ml_enabled', 'phishtank_enabled', 'min_confidence', 'min_alert_risk',
    // Email phishing (migration 0036). email_scanning_enabled defaults to
    // false: reading message content is opt-in.
    'email_scanning_enabled', 'email_model_enabled', 'email_url_checks_enabled', 'email_min_confidence', 'email_min_alert_risk',
  ]);
  for (const key of Object.keys(rawConfig)) {
    if (!allowed.has(key)) return { error: `phishing_config.${key} is not a recognized setting` };
  }
  const value = {};
  for (const key of ['ml_enabled', 'phishtank_enabled', 'email_scanning_enabled', 'email_model_enabled', 'email_url_checks_enabled']) {
    const v = rawConfig[key];
    if (v === undefined || v === null) continue;
    if (typeof v !== 'boolean') return { error: `phishing_config.${key} must be a boolean` };
    value[key] = v;
  }
  for (const key of ['min_confidence', 'email_min_confidence']) {
    const v = rawConfig[key];
    if (v === undefined || v === null) continue;
    if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 1) {
      return { error: `phishing_config.${key} must be a number between 0 and 1` };
    }
    value[key] = Math.round(v * 100) / 100;
  }
  for (const key of ['min_alert_risk', 'email_min_alert_risk']) {
    const v = rawConfig[key];
    if (v === undefined || v === null) continue;
    if (!Number.isInteger(v) || v < 0 || v > 100) {
      return { error: `phishing_config.${key} must be an integer between 0 and 100` };
    }
    value[key] = v;
  }
  return { value: Object.keys(value).length === 0 ? null : value };
}

// Validates the {name, type, enabled, target_type, target_id, extensions,
// excluded_group_id, discovery_config} shape shared by create and update,
// including that target_id/excluded_group_id actually reference existing
// rows (there's no DB-level FK for target_id -- see migration 0006, it's
// polymorphic; excluded_group_id does have a real FK, migration 0008, but
// is checked here too so the error message is immediate and specific
// rather than a raw Postgres FK violation). Returns an error string, or
// null if valid; `partial` allows PATCH to omit fields it isn't changing.
//
// extensions is only required "in the same request" that sets
// type = 'block_file_copy' -- a PATCH that changes unrelated fields on an
// existing block_file_copy policy without resending extensions is valid
// and leaves the stored extensions untouched (matches how the console form
// actually submits: it always sends the full field set on both create and
// edit, so this only matters for direct API callers). discovery_config
// follows the identical same-request-only rule for type = 'pii_discovery'.
async function validatePolicyInput(body, { partial } = { partial: false }) {
  const {
    name,
    type,
    enabled,
    target_type: targetType,
    target_id: targetId,
    extensions,
    excluded_group_id: excludedGroupId,
    discovery_config: discoveryConfig,
    phishing_config: phishingConfig,
    clipboard_config: clipboardConfig,
    print_config: printConfig,
    usb_config: usbConfig,
    bluetooth_config: bluetoothConfig,
    browser_upload_config: browserUploadConfig,
    network_config: networkConfig,
    screenshot_config: screenshotConfig,
    user_activity_config: userActivityConfig,
    webcam_config: webcamConfig,
    email_dlp_config: emailDlpConfig,
  } = body || {};

  if (!partial || name !== undefined) {
    if (!name || typeof name !== 'string' || !name.trim()) {
      return 'name is required';
    }
  }
  if (!partial || type !== undefined) {
    if (!type || !VALID_TYPES.has(type)) {
      return `type must be one of: ${[...VALID_TYPES].join(', ')}`;
    }
  }
  if (!partial || enabled !== undefined) {
    if (typeof enabled !== 'boolean') {
      return 'enabled must be a boolean';
    }
  }
  if (!partial || targetType !== undefined || targetId !== undefined) {
    if (!targetType || !VALID_TARGET_TYPES.has(targetType)) {
      return `target_type must be one of: ${[...VALID_TARGET_TYPES].join(', ')}`;
    }
    if (targetType === 'all') {
      if (targetId !== null && targetId !== undefined) {
        return 'target_id must be null when target_type is "all"';
      }
    } else {
      if (!targetId || !UUID_RE.test(targetId)) {
        return 'target_id must be a valid id when target_type is "device" or "group"';
      }
      const table = targetType === 'device' ? 'endpoints' : 'endpoint_groups';
      const { data, error } = await supabase.from(table).select('id').eq('id', targetId).maybeSingle();
      if (error) {
        console.error('[policies] target validation lookup failed:', error.message);
        return 'internal error validating target_id';
      }
      if (!data) {
        return `target_id does not reference an existing ${targetType === 'device' ? 'endpoint' : 'group'}`;
      }
    }
  }

  // Only enforced when *this request* sets type to block_file_copy -- a
  // partial update that doesn't touch type is validated purely on
  // whatever extensions it does/doesn't send, never against whether the
  // *existing* row happens to already be block_file_copy (see doc comment
  // above for why).
  if (type === 'block_file_copy') {
    if (extensions === undefined) {
      return 'extensions is required in the same request that sets type to "block_file_copy"';
    }
    if (normalizeExtensions(extensions).length === 0) {
      return 'extensions must include at least one valid extension when type is "block_file_copy"';
    }
  } else if (extensions !== undefined && extensions !== null && !Array.isArray(extensions)) {
    return 'extensions must be an array of strings';
  }

  // Same same-request-only rule as extensions above, for pii_discovery.
  if (type === 'pii_discovery') {
    if (discoveryConfig === undefined) {
      return 'discovery_config is required in the same request that sets type to "pii_discovery"';
    }
    const result = validateDiscoveryConfig(discoveryConfig);
    if (result.error) {
      return result.error;
    }
  } else if (discoveryConfig !== undefined && discoveryConfig !== null) {
    const result = validateDiscoveryConfig(discoveryConfig);
    if (result.error) {
      return result.error;
    }
  }

  // phishing_config: optional, and only meaningful for detect_phishing_url.
  if (phishingConfig !== undefined && phishingConfig !== null) {
    if (type !== undefined && type !== 'detect_phishing_url') {
      return 'phishing_config can only be set on a detect_phishing_url policy';
    }
    const result = validatePhishingConfig(phishingConfig);
    if (result.error) {
      return result.error;
    }
  }

  // clipboard_config: optional, only for the two clipboard policy types.
  // Independent of pii_discovery: nothing here looks at discovery_config.
  if (clipboardConfig !== undefined && clipboardConfig !== null) {
    if (type !== undefined && !CLIPBOARD_TYPES.has(type)) {
      return 'clipboard_config can only be set on a monitor_clipboard or block_sensitive_clipboard policy';
    }
    const result = validateClipboardConfig(clipboardConfig);
    if (result.error) {
      return result.error;
    }
  }

  // print_config: optional, only for the two print policy types.
  if (printConfig !== undefined && printConfig !== null) {
    if (type !== undefined && !PRINT_TYPES.has(type)) {
      return 'print_config can only be set on a monitor_printing or block_sensitive_printing policy';
    }
    const result = validatePrintConfig(printConfig);
    if (result.error) {
      return result.error;
    }
  }

  // usb_config: optional, only for the two USB device policy types.
  if (usbConfig !== undefined && usbConfig !== null) {
    if (type !== undefined && !USB_TYPES.has(type)) {
      return 'usb_config can only be set on a monitor_usb_devices or block_usb_devices policy';
    }
    const result = validateUsbConfig(usbConfig);
    if (result.error) {
      return result.error;
    }
  }

  // bluetooth_config: optional, only for the two Bluetooth policy types.
  if (bluetoothConfig !== undefined && bluetoothConfig !== null) {
    if (type !== undefined && !BLUETOOTH_TYPES.has(type)) {
      return 'bluetooth_config can only be set on a monitor_bluetooth_devices or block_bluetooth_devices policy';
    }
    const result = validateBluetoothConfig(bluetoothConfig, type);
    if (result.error) {
      return result.error;
    }
  }

  // browser_upload_config: optional, only for monitor_browser_uploads.
  if (browserUploadConfig !== undefined && browserUploadConfig !== null) {
    if (type !== undefined && !BROWSER_UPLOAD_TYPES.has(type)) {
      return 'browser_upload_config can only be set on a monitor_browser_uploads policy';
    }
    const result = validateBrowserUploadConfig(browserUploadConfig);
    if (result.error) {
      return result.error;
    }
  }

  // network_config: optional, only for monitor_network.
  if (networkConfig !== undefined && networkConfig !== null) {
    if (type !== undefined && !NETWORK_TYPES.has(type)) {
      return 'network_config can only be set on a monitor_network policy';
    }
    const result = validateNetworkConfig(networkConfig);
    if (result.error) {
      return result.error;
    }
  }

  // user_activity_config: optional, only for monitor_user_activity.
  if (userActivityConfig !== undefined && userActivityConfig !== null) {
    if (type !== undefined && !USER_ACTIVITY_TYPES.has(type)) {
      return 'user_activity_config can only be set on a monitor_user_activity policy';
    }
    const result = validateUserActivityConfig(userActivityConfig);
    if (result.error) {
      return result.error;
    }
  }

  // email_dlp_config: optional, only for email_dlp.
  if (emailDlpConfig !== undefined && emailDlpConfig !== null) {
    if (type !== undefined && !EMAIL_DLP_TYPES.has(type)) {
      return 'email_dlp_config can only be set on an email_dlp policy';
    }
    const result = validateEmailDlpConfig(emailDlpConfig);
    if (result.error) {
      return result.error;
    }
  }

  // webcam_config: optional, only for monitor_webcam.
  if (webcamConfig !== undefined && webcamConfig !== null) {
    if (type !== undefined && !WEBCAM_TYPES.has(type)) {
      return 'webcam_config can only be set on a monitor_webcam policy';
    }
    const result = validateWebcamConfig(webcamConfig);
    if (result.error) {
      return result.error;
    }
  }

  // screenshot_config: optional, only for the two screenshot policy types;
  // enforcement keys only on block_screenshots.
  if (screenshotConfig !== undefined && screenshotConfig !== null) {
    if (type !== undefined && !SCREENSHOT_TYPES.has(type)) {
      return 'screenshot_config can only be set on a monitor_screenshots or block_screenshots policy';
    }
    const result = validateScreenshotConfig(screenshotConfig, type);
    if (result.error) {
      return result.error;
    }
  }

  if (excludedGroupId !== undefined && excludedGroupId !== null) {
    if (!UUID_RE.test(excludedGroupId)) {
      return 'excluded_group_id must be a valid id';
    }
    if (targetType === 'group' && targetId === excludedGroupId) {
      return 'excluded_group_id cannot be the same group this policy targets -- that would exclude every endpoint it applies to';
    }
    const { data, error } = await supabase.from('endpoint_groups').select('id').eq('id', excludedGroupId).maybeSingle();
    if (error) {
      console.error('[policies] excluded_group_id validation lookup failed:', error.message);
      return 'internal error validating excluded_group_id';
    }
    if (!data) {
      return 'excluded_group_id does not reference an existing group';
    }
  }

  return null;
}

// GET /api/policies
router.get('/policies', requireRole(null), async (req, res) => {
  const { data, error } = await supabase.from('policies').select('*').order('name', { ascending: true });

  if (error) {
    console.error('[policies] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json(data);
});

// POST /api/policies
router.post('/policies', requireRole(['admin', 'super_admin']), async (req, res) => {
  const validationError = await validatePolicyInput(req.body);
  if (validationError) {
    return res.status(400).json({ error: validationError });
  }
  const note = readChangeNote(req.body);
  if (note.error) return res.status(400).json({ error: note.error });

  const {
    name,
    type,
    enabled,
    target_type: targetType,
    target_id: targetId,
    extensions,
    excluded_group_id: excludedGroupId,
    discovery_config: discoveryConfig,
    phishing_config: phishingConfig,
    clipboard_config: clipboardConfig,
    print_config: printConfig,
    usb_config: usbConfig,
    bluetooth_config: bluetoothConfig,
    browser_upload_config: browserUploadConfig,
    network_config: networkConfig,
    screenshot_config: screenshotConfig,
    user_activity_config: userActivityConfig,
    webcam_config: webcamConfig,
    email_dlp_config: emailDlpConfig,
  } = req.body;

  const { data, error } = await supabase
    .from('policies')
    .insert({
      name: name.trim(),
      type,
      enabled,
      target_type: targetType,
      target_id: targetType === 'all' ? null : targetId,
      extensions: type === 'block_file_copy' ? normalizeExtensions(extensions) : null,
      // discovery_config only ever means something for pii_discovery --
      // forced null for every other type, same reasoning as extensions.
      discovery_config: type === 'pii_discovery' ? validateDiscoveryConfig(discoveryConfig).value : null,
      phishing_config: type === 'detect_phishing_url' ? validatePhishingConfig(phishingConfig).value : null,
      // Only clipboard types carry the column (0037), so other policy types
      // still insert on a database without that migration.
      ...(CLIPBOARD_TYPES.has(type) ? { clipboard_config: validateClipboardConfig(clipboardConfig).value } : {}),
      // Same for the print types (0038).
      ...(PRINT_TYPES.has(type) ? { print_config: validatePrintConfig(printConfig).value } : {}),
      // And the USB device types (0039).
      ...(USB_TYPES.has(type) ? { usb_config: validateUsbConfig(usbConfig).value } : {}),
      // And the Bluetooth types (0040).
      ...(BLUETOOTH_TYPES.has(type) ? { bluetooth_config: validateBluetoothConfig(bluetoothConfig, type).value } : {}),
      // And the browser upload type (0041).
      ...(BROWSER_UPLOAD_TYPES.has(type) ? { browser_upload_config: validateBrowserUploadConfig(browserUploadConfig).value } : {}),
      // And the network type (0043).
      ...(NETWORK_TYPES.has(type) ? { network_config: validateNetworkConfig(networkConfig).value } : {}),
      // And the screenshot types (0056).
      ...(SCREENSHOT_TYPES.has(type) ? { screenshot_config: validateScreenshotConfig(screenshotConfig, type).value } : {}),
      // And the user activity type (0058).
      ...(USER_ACTIVITY_TYPES.has(type) ? { user_activity_config: validateUserActivityConfig(userActivityConfig).value } : {}),
      // And the webcam type (0067).
      ...(WEBCAM_TYPES.has(type) ? { webcam_config: validateWebcamConfig(webcamConfig).value } : {}),
      // And the email DLP type (0074).
      ...(EMAIL_DLP_TYPES.has(type) ? { email_dlp_config: validateEmailDlpConfig(emailDlpConfig).value } : {}),
      excluded_group_id: excludedGroupId || null,
      created_by: req.user.id,
      // Version 1 is recorded by the database (0059) with this author and note.
      updated_by: req.user.id,
      change_note: note.value,
    })
    .select()
    .single();

  if (error) {
    console.error('[policies] create failed:', error.message);
    return res.status(500).json({ error: 'failed to create policy' });
  }

  await createAlert({
    type: 'policy_changed',
    message: `Policy "${data.name}" (${data.type}) was created.`,
    severity: 'info',
  });

  await logAuditAction(req, {
    action: 'policy.create',
    targetType: 'policy',
    targetId: data.id,
    newValue: data,
  });

  return res.status(201).json(data);
});

// PATCH /api/policies/:id
router.patch('/policies/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid policy id' });
  }

  const validationError = await validatePolicyInput(req.body, { partial: true });
  if (validationError) {
    return res.status(400).json({ error: validationError });
  }
  const patchNote = readChangeNote(req.body);
  if (patchNote.error) return res.status(400).json({ error: patchNote.error });

  const {
    name,
    type,
    enabled,
    target_type: targetType,
    target_id: targetId,
    extensions,
    excluded_group_id: excludedGroupId,
    discovery_config: discoveryConfig,
    phishing_config: phishingConfig,
    clipboard_config: clipboardConfig,
    print_config: printConfig,
    usb_config: usbConfig,
    bluetooth_config: bluetoothConfig,
    browser_upload_config: browserUploadConfig,
    network_config: networkConfig,
    screenshot_config: screenshotConfig,
    user_activity_config: userActivityConfig,
    webcam_config: webcamConfig,
    email_dlp_config: emailDlpConfig,
  } = req.body || {};
  // updated_by / change_note describe the version this write creates, if it
  // changes the policy at all (0059 creates no version for a no-op save).
  const update = { updated_at: new Date().toISOString(), updated_by: req.user.id, change_note: patchNote.value };
  if (name !== undefined) update.name = name.trim();
  if (enabled !== undefined) update.enabled = enabled;
  if (targetType !== undefined) {
    update.target_type = targetType;
    update.target_id = targetType === 'all' ? null : targetId;
  }
  if (type !== undefined) {
    update.type = type;
    // Switching away from block_file_copy/pii_discovery clears any stale
    // type-specific config; switching to either was already validated
    // above to include its config in this same request.
    update.extensions = type === 'block_file_copy' ? normalizeExtensions(extensions) : null;
    update.discovery_config = type === 'pii_discovery' ? validateDiscoveryConfig(discoveryConfig).value : null;
    update.phishing_config = type === 'detect_phishing_url' ? validatePhishingConfig(phishingConfig).value : null;
    if (CLIPBOARD_TYPES.has(type)) {
      update.clipboard_config = validateClipboardConfig(clipboardConfig).value;
    }
    if (PRINT_TYPES.has(type)) {
      update.print_config = validatePrintConfig(printConfig).value;
    }
    if (USB_TYPES.has(type)) {
      update.usb_config = validateUsbConfig(usbConfig).value;
    }
    if (BLUETOOTH_TYPES.has(type)) {
      update.bluetooth_config = validateBluetoothConfig(bluetoothConfig, type).value;
    }
    if (BROWSER_UPLOAD_TYPES.has(type)) {
      update.browser_upload_config = validateBrowserUploadConfig(browserUploadConfig).value;
    }
    if (NETWORK_TYPES.has(type)) {
      update.network_config = validateNetworkConfig(networkConfig).value;
    }
    if (SCREENSHOT_TYPES.has(type)) {
      update.screenshot_config = validateScreenshotConfig(screenshotConfig, type).value;
    }
    if (USER_ACTIVITY_TYPES.has(type)) {
      update.user_activity_config = validateUserActivityConfig(userActivityConfig).value;
    }
    if (WEBCAM_TYPES.has(type)) {
      update.webcam_config = validateWebcamConfig(webcamConfig).value;
    }
    if (EMAIL_DLP_TYPES.has(type)) {
      update.email_dlp_config = validateEmailDlpConfig(emailDlpConfig).value;
    }
  } else {
    if (extensions !== undefined) {
      update.extensions = normalizeExtensions(extensions);
    }
    if (discoveryConfig !== undefined) {
      update.discovery_config = validateDiscoveryConfig(discoveryConfig).value;
    }
    if (phishingConfig !== undefined) {
      update.phishing_config = validatePhishingConfig(phishingConfig).value;
    }
    if (clipboardConfig !== undefined) {
      update.clipboard_config = validateClipboardConfig(clipboardConfig).value;
    }
    if (printConfig !== undefined) {
      update.print_config = validatePrintConfig(printConfig).value;
    }
    if (usbConfig !== undefined) {
      update.usb_config = validateUsbConfig(usbConfig).value;
    }
    if (bluetoothConfig !== undefined) {
      update.bluetooth_config = validateBluetoothConfig(bluetoothConfig).value;
    }
    if (browserUploadConfig !== undefined) {
      update.browser_upload_config = validateBrowserUploadConfig(browserUploadConfig).value;
    }
    if (networkConfig !== undefined) {
      update.network_config = validateNetworkConfig(networkConfig).value;
    }
    if (userActivityConfig !== undefined) {
      update.user_activity_config = validateUserActivityConfig(userActivityConfig).value;
    }
    if (webcamConfig !== undefined) {
      update.webcam_config = validateWebcamConfig(webcamConfig).value;
    }
    if (emailDlpConfig !== undefined) {
      update.email_dlp_config = validateEmailDlpConfig(emailDlpConfig).value;
    }
    // screenshot_config without a type change: validated against the stored
    // type below, then set.
  }
  if (excludedGroupId !== undefined) {
    update.excluded_group_id = excludedGroupId || null;
  }

  const { data: before } = await supabase.from('policies').select('*').eq('id', id).maybeSingle();
  // Leaving a print type drops its print_config (only print types may carry one).
  if (type !== undefined && !PRINT_TYPES.has(type) && before && PRINT_TYPES.has(before.type)) {
    update.print_config = null;
  }
  // Same for the USB device types' usb_config.
  if (type !== undefined && !USB_TYPES.has(type) && before && USB_TYPES.has(before.type)) {
    update.usb_config = null;
  }
  // And the Bluetooth types' bluetooth_config.
  if (type !== undefined && !BLUETOOTH_TYPES.has(type) && before && BLUETOOTH_TYPES.has(before.type)) {
    update.bluetooth_config = null;
  }
  // And the browser upload type's browser_upload_config.
  if (type !== undefined && !BROWSER_UPLOAD_TYPES.has(type) && before && BROWSER_UPLOAD_TYPES.has(before.type)) {
    update.browser_upload_config = null;
  }
  // And the network type's network_config.
  if (type !== undefined && !NETWORK_TYPES.has(type) && before && NETWORK_TYPES.has(before.type)) {
    update.network_config = null;
  }
  // And the user activity type's user_activity_config.
  if (type !== undefined && !USER_ACTIVITY_TYPES.has(type) && before && USER_ACTIVITY_TYPES.has(before.type)) {
    update.user_activity_config = null;
  }
  // And the webcam type's webcam_config.
  if (type !== undefined && !WEBCAM_TYPES.has(type) && before && WEBCAM_TYPES.has(before.type)) {
    update.webcam_config = null;
  }
  // And the email DLP type's email_dlp_config.
  if (type !== undefined && !EMAIL_DLP_TYPES.has(type) && before && EMAIL_DLP_TYPES.has(before.type)) {
    update.email_dlp_config = null;
  }
  if (type === undefined && emailDlpConfig !== undefined && emailDlpConfig !== null && before && !EMAIL_DLP_TYPES.has(before.type)) {
    return res.status(400).json({ error: 'email_dlp_config can only be set on an email_dlp policy' });
  }
  if (type === undefined && webcamConfig !== undefined && webcamConfig !== null && before && !WEBCAM_TYPES.has(before.type)) {
    return res.status(400).json({ error: 'webcam_config can only be set on a monitor_webcam policy' });
  }
  if (type === undefined && userActivityConfig !== undefined && userActivityConfig !== null && before && !USER_ACTIVITY_TYPES.has(before.type)) {
    return res.status(400).json({ error: 'user_activity_config can only be set on a monitor_user_activity policy' });
  }
  if (type === undefined && networkConfig !== undefined && networkConfig !== null && before && !NETWORK_TYPES.has(before.type)) {
    return res.status(400).json({ error: 'network_config can only be set on a monitor_network policy' });
  }
  if (type === undefined && browserUploadConfig !== undefined && browserUploadConfig !== null && before && !BROWSER_UPLOAD_TYPES.has(before.type)) {
    return res.status(400).json({ error: 'browser_upload_config can only be set on a monitor_browser_uploads policy' });
  }
  // A config-only update is checked against the stored type (e.g.
  // remediation is only valid on block_bluetooth_devices).
  if (type === undefined && bluetoothConfig !== undefined && bluetoothConfig !== null && before) {
    if (!BLUETOOTH_TYPES.has(before.type)) {
      return res.status(400).json({ error: 'bluetooth_config can only be set on a monitor_bluetooth_devices or block_bluetooth_devices policy' });
    }
    const checked = validateBluetoothConfig(bluetoothConfig, before.type);
    if (checked.error) return res.status(400).json({ error: checked.error });
  }

  // And the screenshot types' screenshot_config. Moving from
  // block_screenshots to monitor_screenshots must not carry enforcement keys
  // across: the new config was validated against the new type above, and a
  // stored one is re-checked here.
  if (type !== undefined && !SCREENSHOT_TYPES.has(type) && before && SCREENSHOT_TYPES.has(before.type)) {
    update.screenshot_config = null;
  }
  if (type !== undefined && SCREENSHOT_TYPES.has(type) && (screenshotConfig === undefined) && before && SCREENSHOT_TYPES.has(before.type)) {
    const kept = validateScreenshotConfig(before.screenshot_config, type);
    if (kept.error) {
      return res.status(400).json({ error: `${kept.error} (send a screenshot_config that fits ${type})` });
    }
    update.screenshot_config = kept.value;
  }
  if (type === undefined && screenshotConfig !== undefined && before) {
    if (screenshotConfig !== null && !SCREENSHOT_TYPES.has(before.type)) {
      return res.status(400).json({ error: 'screenshot_config can only be set on a monitor_screenshots or block_screenshots policy' });
    }
    const checked = validateScreenshotConfig(screenshotConfig, before.type);
    if (checked.error) return res.status(400).json({ error: checked.error });
    if (SCREENSHOT_TYPES.has(before.type)) update.screenshot_config = checked.value;
  }

  const { data, error } = await supabase.from('policies').update(update).eq('id', id).select().maybeSingle();

  if (error) {
    console.error('[policies] update failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'policy not found' });
  }

  await createAlert({
    type: 'policy_changed',
    message: `Policy "${data.name}" (${data.type}) was changed.`,
    severity: 'info',
  });

  await logAuditAction(req, {
    action: 'policy.update',
    targetType: 'policy',
    targetId: id,
    oldValue: before || null,
    newValue: data,
  });

  return res.json(data);
});

// DELETE /api/policies/:id -- UNCHANGED from main, included for completeness.
router.delete('/policies/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid policy id' });
  }

  const { data: before } = await supabase.from('policies').select('*').eq('id', id).maybeSingle();
  if (before) {
    // Names the deleting user on the 'delete' version row (0059). Changes no
    // behaviour content, so it creates no version of its own.
    await supabase.from('policies').update({ updated_by: req.user.id }).eq('id', id).select('id').maybeSingle();
  }

  const { data, error } = await supabase.from('policies').delete().eq('id', id).select('id').maybeSingle();

  if (error) {
    console.error('[policies] delete failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'policy not found' });
  }

  await logAuditAction(req, {
    action: 'policy.delete',
    targetType: 'policy',
    targetId: id,
    oldValue: before || null,
  });

  return res.status(204).end();
});

// ---------------------------------------------------------------------------
// Policy versions (migration 0059, docs/POLICY_VERSIONING.md)
// ---------------------------------------------------------------------------
// Reads follow GET /policies (any signed-in role; MFA for admins via
// requireRole). History stays readable after the policy is deleted. Rollback
// is admin/super_admin only, like every other policy write.

const VERSION_SUMMARY_COLUMNS =
  'version, operation, content_hash, policy_name, policy_type, enabled, author_id, change_note, previous_version, restored_from_version, created_at';
// The snapshot fields a rollback restores (and that the comparison shows).
const RESTORABLE_FIELDS = [
  'name', 'type', 'enabled', 'target_type', 'target_id', 'excluded_group_id', 'extensions',
  'discovery_config', 'phishing_config', 'clipboard_config', 'print_config', 'usb_config', 'bluetooth_config',
  'browser_upload_config', 'network_config', 'screenshot_config', 'user_activity_config', 'webcam_config',
  'email_dlp_config',
];
const AUTHOR_EMAIL_ROLES = new Set(['admin', 'super_admin', 'auditor']);

function parseVersion(raw) {
  const n = typeof raw === 'number' ? raw : /^[1-9][0-9]{0,8}$/.test(String(raw)) ? Number(raw) : NaN;
  return Number.isInteger(n) && n >= 1 && n <= 999999999 ? n : null;
}

// Author e-mail only for roles that may see who administers the console.
async function authorEmails(req, rows) {
  const ids = [...new Set(rows.map((r) => r.author_id).filter(Boolean))];
  if (ids.length === 0) return new Map();
  const { data: me } = await supabase.from('profiles').select('role').eq('id', req.user.id).maybeSingle();
  if (!me || !AUTHOR_EMAIL_ROLES.has(me.role)) return new Map();
  const { data } = await supabase.from('profiles').select('id, email').in('id', ids);
  return new Map((data || []).map((p) => [p.id, p.email]));
}

// Field-level differences between two snapshots (top-level fields; a config
// object that differs is reported with the changed keys inside it).
function diffSnapshots(a, b) {
  const changes = [];
  const same = (x, y) => JSON.stringify(x ?? null) === JSON.stringify(y ?? null);
  for (const f of RESTORABLE_FIELDS) {
    const from = a ? a[f] ?? null : null;
    const to = b ? b[f] ?? null : null;
    if (same(from, to)) continue;
    const change = { field: f, from, to };
    if (from && to && typeof from === 'object' && typeof to === 'object' && !Array.isArray(from) && !Array.isArray(to)) {
      change.keys = [...new Set([...Object.keys(from), ...Object.keys(to)])].filter((k) => !same(from[k], to[k])).sort();
    }
    changes.push(change);
  }
  return changes;
}

router.get('/policies/:id/versions', requireRole(null), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) return res.status(400).json({ error: 'invalid policy id' });
  const [{ data: versions, error }, { data: policy, error: policyError }] = await Promise.all([
    supabase.from('policy_versions').select(VERSION_SUMMARY_COLUMNS).eq('policy_id', id).order('version', { ascending: false }),
    supabase.from('policies').select('id, version, content_hash').eq('id', id).maybeSingle(),
  ]);
  if (error || policyError) {
    console.error('[policies] versions lookup failed:', (error || policyError).message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!policy && (!versions || versions.length === 0)) return res.status(404).json({ error: 'policy not found' });
  const emails = await authorEmails(req, versions || []);
  return res.json({
    policy_id: id,
    deleted: !policy,
    current_version: policy ? policy.version : null,
    current_content_hash: policy ? policy.content_hash : null,
    versions: (versions || []).map((v) => ({ ...v, author_email: emails.get(v.author_id) || null })),
  });
});

router.get('/policies/:id/versions/compare', requireRole(null), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) return res.status(400).json({ error: 'invalid policy id' });
  const from = parseVersion(req.query.from);
  const to = parseVersion(req.query.to);
  if (!from || !to) return res.status(400).json({ error: 'from and to must be version numbers' });
  const { data, error } = await supabase.from('policy_versions').select('version, snapshot, content_hash, operation')
    .eq('policy_id', id).in('version', [from, to]);
  if (error) {
    console.error('[policies] version compare failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  const a = (data || []).find((v) => v.version === from);
  const b = (data || []).find((v) => v.version === to);
  if (!a || !b) return res.status(404).json({ error: 'version not found for this policy' });
  return res.json({
    policy_id: id,
    from: { version: from, content_hash: a.content_hash, operation: a.operation },
    to: { version: to, content_hash: b.content_hash, operation: b.operation },
    behaviour_changed: a.content_hash !== b.content_hash,
    changes: diffSnapshots(a.snapshot, b.snapshot),
  });
});

router.get('/policies/:id/versions/:version', requireRole(null), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) return res.status(400).json({ error: 'invalid policy id' });
  const version = parseVersion(req.params.version);
  if (!version) return res.status(400).json({ error: 'invalid version' });
  const { data, error } = await supabase.from('policy_versions').select(`${VERSION_SUMMARY_COLUMNS}, snapshot`)
    .eq('policy_id', id).eq('version', version).maybeSingle();
  if (error) {
    console.error('[policies] version lookup failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) return res.status(404).json({ error: 'version not found for this policy' });
  const emails = await authorEmails(req, [data]);
  return res.json({ policy_id: id, ...data, author_email: emails.get(data.author_id) || null });
});

// POST /api/policies/:id/rollback { version, change_note? }
// Restores a historical snapshot as a NEW version (versions are never
// rewritten or deleted). The snapshot is validated against TODAY's rules
// first; the database re-checks every constraint. Agents receive it through
// the normal policy poll: the console must wait for their acknowledgement.
router.post('/policies/:id/rollback', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) return res.status(400).json({ error: 'invalid policy id' });
  const version = parseVersion(req.body ? req.body.version : undefined);
  if (!version) return res.status(400).json({ error: 'version must be a positive integer' });
  const note = readChangeNote(req.body);
  if (note.error) return res.status(400).json({ error: note.error });

  const [{ data: current, error: currentError }, { data: target, error: targetError }] = await Promise.all([
    supabase.from('policies').select('*').eq('id', id).maybeSingle(),
    supabase.from('policy_versions').select('version, operation, snapshot').eq('policy_id', id).eq('version', version).maybeSingle(),
  ]);
  if (currentError || targetError) {
    console.error('[policies] rollback lookup failed:', (currentError || targetError).message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!current) return res.status(404).json({ error: 'policy not found (a deleted policy cannot be rolled back)' });
  if (!target) return res.status(404).json({ error: 'version not found for this policy' });
  if (target.operation === 'delete') return res.status(400).json({ error: 'a delete record cannot be restored' });
  if (target.version === current.version) return res.status(409).json({ error: `version ${version} is already the current version` });

  const body = {};
  for (const f of RESTORABLE_FIELDS) {
    const v = target.snapshot[f];
    if (v !== null && v !== undefined) body[f] = v;
  }
  const invalid = await validatePolicyInput(body);
  if (invalid) {
    return res.status(422).json({ error: `version ${version} cannot be restored under the current policy rules: ${invalid}` });
  }

  const { data: restored, error } = await supabase.rpc('policy_rollback', {
    p_policy_id: id, p_version: version, p_actor: req.user.id, p_note: note.value,
  });
  if (error) {
    if (error.code === '22023') return res.status(409).json({ error: `the policy already matches version ${version}` });
    if (error.code === 'P0002') return res.status(404).json({ error: 'policy or version not found' });
    if (error.code === '23503' || error.code === '23514') {
      return res.status(422).json({ error: `version ${version} cannot be restored: it references something that no longer exists or no longer passes a database rule` });
    }
    console.error('[policies] rollback failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  await createAlert({
    type: 'policy_changed',
    message: `Policy "${restored.name}" (${restored.type}) was rolled back to version ${version} (now version ${restored.version}).`,
    severity: 'info',
  });
  await logAuditAction(req, {
    // audit_logs' action list has no separate rollback action; the operation
    // and source version are recorded in new_value (and in policy_versions).
    action: 'policy.update',
    targetType: 'policy',
    targetId: id,
    oldValue: current,
    newValue: { ...restored, operation: 'rollback', restored_from_version: version },
  });
  return res.json({ policy: restored, version: restored.version, restored_from_version: version, content_hash: restored.content_hash });
});

function targetSetForPolicy(policy, allEndpoints) {
  if (policy.target_type === 'all') return allEndpoints;
  if (policy.target_type === 'device') return allEndpoints.filter((e) => e.id === policy.target_id);
  if (policy.target_type === 'group') return allEndpoints.filter((e) => e.group_id === policy.target_id);
  return [];
}

// GET /api/policies/:id/sync-status -- UNCHANGED from main.
router.get('/policies/:id/sync-status', requireRole(null), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid policy id' });
  }

  const [{ data: policy, error: policyError }, { data: allPolicies, error: allPoliciesError }, { data: allEndpoints, error: endpointsError }] =
    await Promise.all([
      supabase.from('policies').select('*').eq('id', id).maybeSingle(),
      supabase.from('policies').select('*'),
      // '*': unsupported_policies exists only once migration 0091 is applied.
      supabase.from('endpoints').select('*'),
    ]);

  if (policyError || allPoliciesError || endpointsError) {
    console.error(
      '[policies] sync-status lookup failed:',
      policyError?.message || allPoliciesError?.message || endpointsError?.message
    );
    return res.status(500).json({ error: 'internal error' });
  }
  if (!policy) {
    return res.status(404).json({ error: 'policy not found' });
  }

  const targets = targetSetForPolicy(policy, allEndpoints || []);
  const targetIds = targets.map((e) => e.id);

  const { data: acks, error: ackError } = await supabase
    .from('policy_acknowledgments')
    .select('endpoint_id, policy_id, applied_hash, acknowledged_at')
    .eq('policy_id', id)
    .in('endpoint_id', targetIds.length > 0 ? targetIds : ['00000000-0000-0000-0000-000000000000']);

  if (ackError) {
    console.error('[policies] sync-status ack lookup failed:', ackError.message);
    return res.status(500).json({ error: 'internal error' });
  }

  const ackByEndpoint = new Map((acks || []).map((a) => [a.endpoint_id, a]));
  const summary = { synced: 0, pending: 0, never_synced: 0, overridden: 0, excluded: 0, unsupported: 0, total: targets.length };

  const endpointStatuses = targets.map((endpoint) => {
    let status;
    const winners = resolveEffectivePolicies(allPolicies || [], endpoint);
    const winner = winners.find((w) => w.type === policy.type);

    if (winner && winner.id === policy.id) {
      const resolvedHash = computeResolvedHash(winners);
      const ack = ackByEndpoint.get(endpoint.id);
      if (policy.enabled && unsupportedIds(endpoint).has(policy.id)) status = 'unsupported';
      else if (!ack) status = 'never_synced';
      else if (ack.applied_hash === resolvedHash) status = 'synced';
      else status = 'pending';
    } else if (!winner) {
      status = 'excluded';
    } else {
      status = 'overridden';
    }

    summary[status] += 1;
    return {
      endpoint_id: endpoint.id,
      hostname: endpoint.display_name || endpoint.hostname,
      status,
      acknowledged_at: status === 'excluded' || status === 'unsupported' ? null : ackByEndpoint.get(endpoint.id)?.acknowledged_at || null,
    };
  });

  return res.json({ policy_id: id, summary, endpoints: endpointStatuses });
});

// GET /api/endpoints/sync-status -- UNCHANGED from main.
router.get('/endpoints/sync-status', requireRole(null), async (req, res) => {
  const [{ data: allEndpoints, error: endpointsError }, { data: allPolicies, error: policiesError }, { data: allAcks, error: acksError }] =
    await Promise.all([
      supabase.from('endpoints').select('*'),
      supabase.from('policies').select('*'),
      supabase.from('policy_acknowledgments').select('endpoint_id, policy_id, applied_hash'),
    ]);

  if (endpointsError || policiesError || acksError) {
    console.error(
      '[endpoints] sync-status lookup failed:',
      endpointsError?.message || policiesError?.message || acksError?.message
    );
    return res.status(500).json({ error: 'internal error' });
  }

  const ackByKey = new Map((allAcks || []).map((a) => [`${a.endpoint_id}:${a.policy_id}`, a]));

  const statuses = (allEndpoints || []).map((endpoint) => {
    const winners = resolveEffectivePolicies(allPolicies || [], endpoint);
    if (winners.length === 0) {
      return { endpoint_id: endpoint.id, status: 'no_policies' };
    }
    const resolvedHash = computeResolvedHash(winners);
    const unsupported = unsupportedIds(endpoint);
    const possible = winners.filter((w) => !(w.enabled && unsupported.has(w.id)));
    if (possible.length === 0) return { endpoint_id: endpoint.id, status: 'unsupported' };
    const ackEntries = possible.map((w) => ackByKey.get(`${endpoint.id}:${w.id}`));
    const allSynced = ackEntries.every((a) => a && a.applied_hash === resolvedHash);
    const anyAcked = ackEntries.some((a) => a !== undefined);

    let status;
    if (allSynced) status = possible.length < winners.length ? 'partly_unsupported' : 'synced';
    else if (anyAcked) status = 'pending';
    else status = 'never_synced';

    return { endpoint_id: endpoint.id, status };
  });

  return res.json(statuses);
});

module.exports = router;

// For tests (test/fileClassification.test.js); the router is still the default export.
module.exports.validateDiscoveryConfig = validateDiscoveryConfig;
module.exports.validatePhishingConfig = validatePhishingConfig;
module.exports.validatePolicyInput = validatePolicyInput;
