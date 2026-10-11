// Browser upload security settings (policies.browser_upload_config,
// migration 0041): form state <-> stored config, conflicts, and the notices
// shown before saving. Lists must match the manager's
// lib/browserUploadSecurity.js (server/test/browserUploadConfigForm.test.js).
//
// Phase 1 never blocks an upload: "block" is recorded as the policy's
// decision and raised as a warning.

export const BU_ACTION_OPTIONS = [
  { value: 'monitor', label: 'Monitor', hint: 'record decisions; alert only above the risk threshold' },
  { value: 'warn', label: 'Warn (default)', hint: 'record and alert on every violation' },
  { value: 'block', label: 'Block (recorded only)', hint: 'records a block decision and warns -- Phase 1 cannot block uploads' },
];
export const BU_RULE_ACTIONS = ['allow', 'warn', 'block'];

export const BU_FILE_CATEGORY_OPTIONS = [
  { value: 'document', label: 'Documents', hint: 'Word / OpenDocument text' },
  { value: 'spreadsheet', label: 'Spreadsheets' },
  { value: 'presentation', label: 'Presentations', hint: 'content not scanned' },
  { value: 'pdf', label: 'PDF' },
  { value: 'text', label: 'Text / CSV / JSON' },
  { value: 'archive', label: 'Archives', hint: 'contents not scanned' },
  { value: 'executable', label: 'Executables' },
  { value: 'image', label: 'Images', hint: 'not scanned (no OCR)' },
  { value: 'legacy_office', label: 'Legacy or password-protected Office', hint: 'content not scanned' },
  { value: 'empty', label: 'Empty files' },
  { value: 'unknown', label: 'Unrecognized formats' },
];
export const BU_FILE_CATEGORIES = BU_FILE_CATEGORY_OPTIONS.map((c) => c.value);

// Same list and order as the manager's BUILT_IN_DETECTORS.
export const BU_PII_DETECTORS = [
  { value: 'card_number', label: 'Card numbers' },
  { value: 'iban', label: 'IBAN' },
  { value: 'bank_account', label: 'Bank accounts' },
  { value: 'national_id', label: 'CNIC' },
  { value: 'phone', label: 'Phone numbers' },
  { value: 'email', label: 'Email addresses' },
  { value: 'passport_number', label: 'Passport numbers' },
  { value: 'customer_id', label: 'Customer IDs' },
  { value: 'order_id', label: 'Order IDs' },
  { value: 'address', label: 'Postal addresses' },
  { value: 'date_of_birth', label: 'Dates of birth' },
];
const ALL_DETECTORS = BU_PII_DETECTORS.map((d) => d.value);

export const BU_DEFAULTS = {
  action: 'warn', scope: 'monitored_extensions', minClassification: 'confidential', piiMinConfidence: 0, piiMinFindings: 1,
  unknownDestinationAction: 'allow', incompleteScanAction: 'warn', alertMinRisk: 50,
};

export const BU_BLOCKING_NOTICE =
  'Phase 1 does not block uploads. A "block" decision is recorded on the event and raised as a warning; the upload itself is not affected.';

const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function normalizeDestination(raw) {
  if (typeof raw !== 'string') return null;
  let r = raw.trim().toLowerCase();
  if (r.startsWith('*.')) r = r.slice(2);
  r = r.replace(/^\.+/, '').replace(/\.+$/, '');
  return HOST_RE.test(r) ? r : null;
}

export function normalizeExtension(raw) {
  if (typeof raw !== 'string') return null;
  const e = raw.trim().toLowerCase().replace(/^\*?\.*/, '');
  return /^[a-z0-9]{1,16}$/.test(e) ? e : null;
}

const hostMatches = (host, rule) => host === rule || host.endsWith(`.${rule}`);

export function browserUploadFormState(config) {
  const c = config || {};
  return {
    action: c.action || BU_DEFAULTS.action,
    scope: c.scope || BU_DEFAULTS.scope,
    monitoredExtensions: c.monitored_extensions || [],
    minClassification: c.min_classification || BU_DEFAULTS.minClassification,
    piiDetectors: c.pii_detectors || [...ALL_DETECTORS],
    piiMinConfidence: String(c.pii_min_confidence ?? BU_DEFAULTS.piiMinConfidence),
    piiMinFindings: String(c.pii_min_findings ?? BU_DEFAULTS.piiMinFindings),
    blockedFileCategories: c.blocked_file_categories || [],
    allowedFileCategories: c.allowed_file_categories || [],
    blockedDestinations: c.blocked_destinations || [],
    allowedDestinations: c.allowed_destinations || [],
    unknownDestinationAction: c.unknown_destination_action || BU_DEFAULTS.unknownDestinationAction,
    incompleteScanAction: c.incomplete_scan_action || BU_DEFAULTS.incompleteScanAction,
    alertMinRisk: String(c.alert_min_risk ?? BU_DEFAULTS.alertMinRisk),
  };
}

// Settings that can't be saved together.
export function browserUploadConflicts(state) {
  const out = [];
  const cat = state.allowedFileCategories.find((c) => state.blockedFileCategories.includes(c));
  if (cat) out.push(`The ${cat.replace('_', ' ')} category is both allowed and blocked.`);
  for (const a of state.allowedDestinations) {
    const b = state.blockedDestinations.find((rule) => hostMatches(a, rule));
    if (b) {
      out.push(a === b ? `${a} is both an allowed and a blocked destination.` : `Allowed destination ${a} is inside blocked destination ${b}, so it would never apply.`);
    }
  }
  if (state.piiDetectors.length === 0) out.push('Select at least one PII detector.');
  return out;
}

// Form state -> { config } (null when everything is at its default) or { error }.
export function buildBrowserUploadConfig(state) {
  const conflicts = browserUploadConflicts(state);
  if (conflicts.length > 0) return { error: conflicts[0] };
  for (const [key, label] of [['blockedDestinations', 'blocked destinations'], ['allowedDestinations', 'allowed destinations']]) {
    if (state[key].length > 500) return { error: `At most 500 ${label}.` };
    const bad = state[key].find((d) => normalizeDestination(d) !== d);
    if (bad) return { error: `"${bad}" is not a valid host name.` };
  }
  const badExt = state.monitoredExtensions.find((e) => normalizeExtension(e) !== e);
  if (badExt) return { error: `"${badExt}" is not a valid extension.` };
  const conf = String(state.piiMinConfidence).trim() === '' ? 0 : Number(state.piiMinConfidence);
  if (!Number.isFinite(conf) || conf < 0 || conf > 1) return { error: 'Minimum PII confidence must be between 0 and 1.' };
  const findings = String(state.piiMinFindings).trim() === '' ? 1 : Number(state.piiMinFindings);
  if (!Number.isInteger(findings) || findings < 1 || findings > 100000) return { error: 'Minimum findings must be a whole number of at least 1.' };
  const risk = String(state.alertMinRisk).trim() === '' ? BU_DEFAULTS.alertMinRisk : Number(state.alertMinRisk);
  if (!Number.isInteger(risk) || risk < 0 || risk > 100) return { error: 'The alert risk threshold must be a whole number between 0 and 100.' };

  const config = {};
  if (state.action !== BU_DEFAULTS.action) config.action = state.action;
  if (state.scope !== BU_DEFAULTS.scope) config.scope = state.scope;
  if (state.scope === 'monitored_extensions' && state.monitoredExtensions.length > 0) config.monitored_extensions = [...state.monitoredExtensions];
  if (state.minClassification !== BU_DEFAULTS.minClassification) config.min_classification = state.minClassification;
  if (state.piiDetectors.length < ALL_DETECTORS.length) config.pii_detectors = ALL_DETECTORS.filter((d) => state.piiDetectors.includes(d));
  if (conf !== 0) config.pii_min_confidence = conf;
  if (findings !== 1) config.pii_min_findings = findings;
  if (state.blockedFileCategories.length > 0) config.blocked_file_categories = BU_FILE_CATEGORIES.filter((c) => state.blockedFileCategories.includes(c));
  if (state.allowedFileCategories.length > 0) config.allowed_file_categories = BU_FILE_CATEGORIES.filter((c) => state.allowedFileCategories.includes(c));
  if (state.blockedDestinations.length > 0) config.blocked_destinations = [...state.blockedDestinations];
  if (state.allowedDestinations.length > 0) config.allowed_destinations = [...state.allowedDestinations];
  if (state.unknownDestinationAction !== BU_DEFAULTS.unknownDestinationAction) config.unknown_destination_action = state.unknownDestinationAction;
  if (state.incompleteScanAction !== BU_DEFAULTS.incompleteScanAction) config.incomplete_scan_action = state.incompleteScanAction;
  if (risk !== BU_DEFAULTS.alertMinRisk) config.alert_min_risk = risk;
  return { config: Object.keys(config).length === 0 ? null : config };
}

// What the policy's decisions will be, and what Phase 1 will actually do.
export function browserUploadNotices(state) {
  const n = [];
  const usesBlock = state.action === 'block' || state.incompleteScanAction === 'block' || state.unknownDestinationAction === 'block';
  if (usesBlock) n.push(BU_BLOCKING_NOTICE);
  if (state.unknownDestinationAction !== 'allow') {
    n.push('"Unknown destination" applies whenever the page could not be read from the browser\'s address bar -- this can be frequent.');
  }
  if (state.scope === 'all_files') n.push('Every file selected in a browser upload dialog is hashed and, where the format is supported, scanned.');
  if (state.blockedDestinations.length + state.allowedDestinations.length > 0) {
    n.push('Destination rules match the page the browser showed when the file was selected -- not a confirmed upload target.');
  }
  return n;
}
