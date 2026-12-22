import { useState } from 'react';
import Modal from './Modal';
import { useEndpoints } from '../hooks/useEndpoints';
import { useGroups } from '../hooks/useGroups';
import { createPolicy, updatePolicy } from '../lib/api';
import ClipboardSecuritySettings from './ClipboardSecuritySettings';
import { buildClipboardConfig, clipboardFormState } from '../lib/clipboardConfig';
import PrintSecuritySettings from './PrintSecuritySettings';
import { broadBlockingWarnings, buildPrintConfig, printFormState } from '../lib/printConfig';
import UsbSecuritySettings from './UsbSecuritySettings';
import { buildUsbConfig, usbBlockingWarnings, usbFormState } from '../lib/usbConfig';
import BluetoothSecuritySettings from './BluetoothSecuritySettings';
import { bluetoothFormState, bluetoothImpactWarnings, buildBluetoothConfig } from '../lib/bluetoothConfig';
import BrowserUploadSecuritySettings from './BrowserUploadSecuritySettings';
import NetworkSecuritySettings from './NetworkSecuritySettings';
import { buildNetworkConfig, networkFormState } from '../lib/networkConfig';
import ScreenshotSecuritySettings from './ScreenshotSecuritySettings';
import { buildScreenshotConfig, screenshotFormState, screenshotImpactWarnings } from '../lib/screenshotConfig';
import UserActivitySettings from './UserActivitySettings';
import { buildUserActivityConfig, userActivityFormState } from '../lib/uebaView';
import WebcamSecuritySettings from './WebcamSecuritySettings';
import { buildWebcamConfig, webcamFormState } from '../lib/webcamConfig';
import EmailDlpSettings from './EmailDlpSettings';
import { buildEmailDlpConfig, emailDlpFormState } from '../lib/emailDlpConfig';
import { BU_BLOCKING_NOTICE, browserUploadFormState, browserUploadNotices, buildBrowserUploadConfig } from '../lib/browserUploadConfig';

const POLICY_TYPES = [
  { value: 'block_usb_storage', label: 'Block USB storage (legacy: USBSTOR driver for every drive; not UASP drives)' },
  { value: 'monitor_usb_devices', label: 'USB device security: monitor devices (inventory and events, never blocks)' },
  { value: 'block_usb_devices', label: 'USB device security: block devices (per device / class; essential devices protected)' },
  { value: 'monitor_bluetooth_devices', label: 'Bluetooth security: monitor paired devices (inventory, events, risk; never acts)' },
  { value: 'block_bluetooth_devices', label: 'Bluetooth security: remediate devices after pairing (not pre-pairing; input devices protected)' },
  { value: 'block_file_copy', label: 'Block file copy (USB, by extension)' },
  { value: 'monitor_browser_uploads', label: 'Browser upload security: analyze uploads; blocks only with browser-extension enforcement' },
  { value: 'monitor_network', label: 'Network monitoring: connections, DNS, alerts (metadata only; never blocks traffic)' },
  { value: 'monitor_screenshots', label: 'Screenshot security: detect shortcuts, tools and clipboard images (never blocks)' },
  { value: 'monitor_user_activity', label: 'User activity: Windows sessions, idle time and application usage for UEBA (metadata only; never blocks)' },
  { value: 'block_screenshots', label: 'Screenshot security: detect, plus opt-in shortcut suppression / clipboard clearing (best effort)' },
  { value: 'monitor_webcam', label: 'Webcam security: detect a phone in front of the screen (log only or screen blackout; no images leave the endpoint)' },
  { value: 'email_dlp', label: 'Email DLP: scan outgoing mail in the agent\'s outbound folder; quarantine sensitive data to untrusted domains' },
  { value: 'block_printing', label: 'Block all printing (legacy: deletes every job, no inspection)' },
  { value: 'monitor_printing', label: 'Print security: monitor print jobs (never blocks)' },
  { value: 'block_sensitive_printing', label: 'Print security: block sensitive printing (per-job decisions)' },
  { value: 'pii_discovery', label: 'PII / sensitive data discovery' },
  { value: 'detect_phishing_url', label: 'Detect phishing (browser URLs, optional email)' },
  { value: 'monitor_clipboard', label: 'Clipboard security: monitor (independent of PII discovery)' },
  { value: 'block_sensitive_clipboard', label: 'Clipboard security: block pasting sensitive data (best effort; also monitors)' },
];

// Types the API and database accept but the agent does not implement yet
// (detect_screen_text: no screen capture/OCR in this build). Not offered
// for new policies; an existing one (only creatable via the API) can be
// edited, but only ever saved disabled.
const UNAVAILABLE_TYPES = {
  detect_screen_text: 'Detect on-screen text (OCR) -- not available yet',
};

// "*.pdf", ".PDF", "pdf" all normalize to "pdf" for display -- Express
// re-normalizes on submit regardless (see routes/policies.js), this is
// just so the chip list looks consistent as you type.
function normalizeExtensionInput(value) {
  return value.trim().toLowerCase().replace(/^\*?\.*/, '');
}

const LOCATION_TYPES = [
  { value: 'desktop', label: 'Desktop' },
  { value: 'downloads', label: 'Downloads' },
  { value: 'documents', label: 'Documents' },
  { value: 'network_drive', label: 'Mapped network drives' },
  { value: 'usb', label: 'USB drives' },
];

// Must list exactly the manager's BUILT_IN_DETECTORS
// (manager/server/src/lib/piiDetectionTypes.js) -- the server test
// piiDetectionTypesConsistency.test.js checks this list against it.
const DETECTORS = [
  { value: 'card_number', label: 'Credit/debit card numbers', hint: 'checksum-verified' },
  { value: 'iban', label: 'IBAN', hint: 'checksum-verified' },
  { value: 'bank_account', label: 'Bank account numbers', hint: 'only after a label like "Account no:"' },
  { value: 'national_id', label: 'CNIC (national ID)' },
  { value: 'phone', label: 'Phone numbers', hint: 'Pakistani and +international' },
  { value: 'email', label: 'Email addresses' },
  { value: 'passport_number', label: 'Passport numbers' },
  { value: 'customer_id', label: 'Customer IDs', hint: 'only after a label like "Customer ID:"' },
  { value: 'order_id', label: 'Order IDs', hint: 'only after a label like "Order #:"' },
  { value: 'address', label: 'Postal addresses', hint: 'heuristic: house/street/sector + city' },
  { value: 'date_of_birth', label: 'Dates of birth', hint: 'only after a label like "DOB:"' },
];

function emptyRegexRule() {
  return { name: '', pattern: '' };
}

function emptyKeywordRule() {
  return { name: '', keywordsInput: '' };
}

export default function PolicyFormModal({ policy, onClose, onSaved }) {
  const { endpoints } = useEndpoints();
  const { groups } = useGroups();
  const isEdit = Boolean(policy);

  const [name, setName] = useState(policy?.name || '');
  // Optional reason, kept on the policy version this save creates (0059).
  const [changeNote, setChangeNote] = useState('');
  const [type, setType] = useState(policy?.type || POLICY_TYPES[0].value);
  const [enabled, setEnabled] = useState(policy ? policy.enabled : true);
  const unavailable = Object.prototype.hasOwnProperty.call(UNAVAILABLE_TYPES, type);
  const [targetType, setTargetType] = useState(policy?.target_type || 'all');
  const [targetId, setTargetId] = useState(policy?.target_type === 'all' ? '' : policy?.target_id || '');
  const [extensions, setExtensions] = useState(policy?.extensions || []);
  const [extensionInput, setExtensionInput] = useState('');
  const [excludedGroupId, setExcludedGroupId] = useState(policy?.excluded_group_id || '');

  // PII discovery fields -- hydrated from policy.discovery_config when
  // editing an existing pii_discovery policy, same "read the existing
  // value in useState's initializer" pattern extensions/excludedGroupId
  // already use above.
  const [locationTypes, setLocationTypes] = useState(policy?.discovery_config?.location_types || []);
  const [detectors, setDetectors] = useState(policy?.discovery_config?.detectors || []);
  // Level for a scanned file with no findings (migration 0033); 'internal'
  // is also what the agent assumes when a policy has no value.
  const [unmatchedClassification, setUnmatchedClassification] = useState(
    policy?.discovery_config?.unmatched_classification || 'internal'
  );
  // Minimum detection confidence, 0-1 (migration 0034). 0 reports every
  // detection, which is also what a policy without the setting does.
  const [minConfidence, setMinConfidence] = useState(String(policy?.discovery_config?.min_confidence ?? 0));
  const [customRegexRules, setCustomRegexRules] = useState(
    policy?.discovery_config?.custom_regex_rules?.length
      ? policy.discovery_config.custom_regex_rules.map((r) => ({ name: r.name, pattern: r.pattern }))
      : []
  );
  const [customKeywordRules, setCustomKeywordRules] = useState(
    policy?.discovery_config?.custom_keyword_rules?.length
      ? policy.discovery_config.custom_keyword_rules.map((r) => ({
          name: r.name,
          keywordsInput: (r.keywords || []).join(', '),
        }))
      : []
  );

  // detect_phishing_url settings (migration 0035). Defaults = the behavior
  // before these settings existed.
  const [phishingMlEnabled, setPhishingMlEnabled] = useState(policy?.phishing_config?.ml_enabled ?? true);
  const [phishTankEnabled, setPhishTankEnabled] = useState(policy?.phishing_config?.phishtank_enabled ?? true);
  const [phishingMinConfidence, setPhishingMinConfidence] = useState(String(policy?.phishing_config?.min_confidence ?? 0));
  const [phishingMinAlertRisk, setPhishingMinAlertRisk] = useState(String(policy?.phishing_config?.min_alert_risk ?? 0));
  // Email phishing (migration 0036). Off by default: scanning mail content is opt-in.
  const [emailScanning, setEmailScanning] = useState(policy?.phishing_config?.email_scanning_enabled ?? false);
  const [emailModelEnabled, setEmailModelEnabled] = useState(policy?.phishing_config?.email_model_enabled ?? true);
  const [emailUrlChecks, setEmailUrlChecks] = useState(policy?.phishing_config?.email_url_checks_enabled ?? true);
  const [emailMinConfidence, setEmailMinConfidence] = useState(String(policy?.phishing_config?.email_min_confidence ?? 0));
  const [emailMinAlertRisk, setEmailMinAlertRisk] = useState(String(policy?.phishing_config?.email_min_alert_risk ?? 0));

  // Clipboard security settings (migration 0037) -- their own section,
  // not part of PII discovery.
  const [clipboardState, setClipboardState] = useState(() => clipboardFormState(policy?.clipboard_config));
  const isClipboardType = type === 'monitor_clipboard' || type === 'block_sensitive_clipboard';

  // Print security settings (migration 0038). inspect_content left unset
  // follows the type's default (on only for blocking, matching the agent).
  const [printState, setPrintState] = useState(() => printFormState(policy?.print_config));
  const isPrintType = type === 'monitor_printing' || type === 'block_sensitive_printing';

  // USB device security settings (migration 0039).
  const [usbState, setUsbState] = useState(() => usbFormState(policy?.usb_config));
  const isUsbType = type === 'monitor_usb_devices' || type === 'block_usb_devices';

  // Bluetooth device security settings (migration 0040).
  const [btState, setBtState] = useState(() => bluetoothFormState(policy?.bluetooth_config));
  const isBluetoothType = type === 'monitor_bluetooth_devices' || type === 'block_bluetooth_devices';

  // Browser upload security settings (migration 0041).
  const [buState, setBuState] = useState(() => browserUploadFormState(policy?.browser_upload_config));
  const isBrowserUploadType = type === 'monitor_browser_uploads';

  // Network monitoring settings (migration 0043).
  const [netState, setNetState] = useState(() => networkFormState(policy?.network_config));
  const isNetworkType = type === 'monitor_network';

  // Screenshot security settings (migration 0056).
  const [ssState, setSsState] = useState(() => screenshotFormState(policy?.screenshot_config));
  const isScreenshotType = type === 'monitor_screenshots' || type === 'block_screenshots';

  // User activity monitoring (migration 0058).
  const [uaState, setUaState] = useState(() => userActivityFormState(policy?.user_activity_config));
  const isUserActivityType = type === 'monitor_user_activity';
  // Webcam security settings (migration 0067).
  const [wcState, setWcState] = useState(() => webcamFormState(policy?.webcam_config));
  const isWebcamType = type === 'monitor_webcam';
  // Outbound email DLP settings (migration 0074).
  const [edState, setEdState] = useState(() => emailDlpFormState(policy?.email_dlp_config));
  const isEmailDlpType = type === 'email_dlp';

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  function addExtensionChip() {
    const cleaned = normalizeExtensionInput(extensionInput);
    if (cleaned && !extensions.includes(cleaned)) {
      setExtensions((current) => [...current, cleaned]);
    }
    setExtensionInput('');
  }

  function handleExtensionInputKeyDown(e) {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault();
      addExtensionChip();
    } else if (e.key === 'Backspace' && !extensionInput && extensions.length > 0) {
      setExtensions((current) => current.slice(0, -1));
    }
  }

  function removeExtension(ext) {
    setExtensions((current) => current.filter((e) => e !== ext));
  }

  function toggleLocationType(value) {
    setLocationTypes((current) =>
      current.includes(value) ? current.filter((v) => v !== value) : [...current, value]
    );
  }

  function toggleDetector(value) {
    setDetectors((current) =>
      current.includes(value) ? current.filter((v) => v !== value) : [...current, value]
    );
  }

  function addRegexRule() {
    setCustomRegexRules((current) => [...current, emptyRegexRule()]);
  }

  function updateRegexRule(index, field, value) {
    setCustomRegexRules((current) =>
      current.map((rule, i) => (i === index ? { ...rule, [field]: value } : rule))
    );
  }

  function removeRegexRule(index) {
    setCustomRegexRules((current) => current.filter((_, i) => i !== index));
  }

  function addKeywordRule() {
    setCustomKeywordRules((current) => [...current, emptyKeywordRule()]);
  }

  function updateKeywordRule(index, field, value) {
    setCustomKeywordRules((current) =>
      current.map((rule, i) => (i === index ? { ...rule, [field]: value } : rule))
    );
  }

  function removeKeywordRule(index) {
    setCustomKeywordRules((current) => current.filter((_, i) => i !== index));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (targetType !== 'all' && !targetId) {
      setError(`Select a ${targetType === 'device' ? 'endpoint' : 'group'} to target.`);
      return;
    }
    if (type === 'block_file_copy' && extensions.length === 0) {
      setError('Add at least one file extension to block.');
      return;
    }
    if (excludedGroupId && targetType === 'group' && excludedGroupId === targetId) {
      setError('The excluded group cannot be the same group this policy targets.');
      return;
    }

    let discoveryConfig = null;
    if (type === 'pii_discovery') {
      if (locationTypes.length === 0) {
        setError('Select at least one location to scan.');
        return;
      }

      const regexRules = [];
      for (const rule of customRegexRules) {
        const trimmedName = rule.name.trim();
        if (!trimmedName && !rule.pattern) continue; // blank row from "Add rule" left untouched -- skip silently
        if (!trimmedName) {
          setError('Every custom regex rule needs a name.');
          return;
        }
        if (!rule.pattern) {
          setError(`Custom regex rule "${trimmedName}" needs a pattern.`);
          return;
        }
        try {
          // eslint-disable-next-line no-new
          new RegExp(rule.pattern);
        } catch (err) {
          setError(`Custom regex rule "${trimmedName}" has an invalid pattern: ${err.message}`);
          return;
        }
        regexRules.push({ name: trimmedName, pattern: rule.pattern });
      }

      const keywordRules = [];
      for (const rule of customKeywordRules) {
        const trimmedName = rule.name.trim();
        const keywords = rule.keywordsInput
          .split(',')
          .map((k) => k.trim())
          .filter(Boolean);
        if (!trimmedName && keywords.length === 0) continue; // blank row -- skip silently
        if (!trimmedName) {
          setError('Every custom keyword rule needs a name.');
          return;
        }
        if (keywords.length === 0) {
          setError(`Custom keyword rule "${trimmedName}" needs at least one keyword.`);
          return;
        }
        keywordRules.push({ name: trimmedName, keywords });
      }

      if (detectors.length === 0 && regexRules.length === 0 && keywordRules.length === 0) {
        setError('Enable at least one built-in detector or add a custom rule.');
        return;
      }

      const threshold = minConfidence.trim() === '' ? 0 : Number(minConfidence);
      if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
        setError('Minimum confidence must be a number between 0 and 1.');
        return;
      }

      discoveryConfig = {
        location_types: locationTypes,
        detectors,
        custom_regex_rules: regexRules,
        custom_keyword_rules: keywordRules,
        // Only value supported this round -- see PolicyModels.cs's
        // DiscoveryConfig.Trigger doc comment. No UI control for it yet
        // since there's nothing else to choose.
        trigger: 'on_change',
        unmatched_classification: unmatchedClassification,
        min_confidence: threshold,
      };
    }

    let phishingConfig = null;
    if (type === 'detect_phishing_url') {
      const minConfidence = phishingMinConfidence.trim() === '' ? 0 : Number(phishingMinConfidence);
      if (!Number.isFinite(minConfidence) || minConfidence < 0 || minConfidence > 1) {
        setError('Phishing minimum confidence must be a number between 0 and 1.');
        return;
      }
      const minAlertRisk = phishingMinAlertRisk.trim() === '' ? 0 : Number(phishingMinAlertRisk);
      if (!Number.isInteger(minAlertRisk) || minAlertRisk < 0 || minAlertRisk > 100) {
        setError('Phishing minimum alert risk must be a whole number between 0 and 100.');
        return;
      }
      const emailConfidence = emailMinConfidence.trim() === '' ? 0 : Number(emailMinConfidence);
      if (!Number.isFinite(emailConfidence) || emailConfidence < 0 || emailConfidence > 1) {
        setError('Email minimum confidence must be a number between 0 and 1.');
        return;
      }
      const emailRisk = emailMinAlertRisk.trim() === '' ? 0 : Number(emailMinAlertRisk);
      if (!Number.isInteger(emailRisk) || emailRisk < 0 || emailRisk > 100) {
        setError('Email minimum alert risk must be a whole number between 0 and 100.');
        return;
      }
      phishingConfig = {
        ml_enabled: phishingMlEnabled,
        phishtank_enabled: phishTankEnabled,
        min_confidence: minConfidence,
        min_alert_risk: minAlertRisk,
        email_scanning_enabled: emailScanning,
        email_model_enabled: emailModelEnabled,
        email_url_checks_enabled: emailUrlChecks,
        email_min_confidence: emailConfidence,
        email_min_alert_risk: emailRisk,
      };
    }

    let clipboardConfig = null;
    if (isClipboardType) {
      const built = buildClipboardConfig(clipboardState);
      if (built.error) {
        setError(built.error);
        return;
      }
      clipboardConfig = built.config;
    }

    let printConfig = null;
    if (isPrintType) {
      const built = buildPrintConfig(printState, type === 'block_sensitive_printing');
      if (built.error) {
        setError(built.error);
        return;
      }
      printConfig = built.config;
      const warnings = type === 'block_sensitive_printing' && enabled ? broadBlockingWarnings(printState) : [];
      if (warnings.length > 0
        && !window.confirm(`This policy blocks broadly:\n\n- ${warnings.join('\n- ')}\n\nSave it anyway?`)) {
        return;
      }
    }

    let usbConfig = null;
    if (isUsbType) {
      const built = buildUsbConfig(usbState);
      if (built.error) {
        setError(built.error);
        return;
      }
      usbConfig = built.config;
      const warnings = type === 'block_usb_devices' && enabled ? usbBlockingWarnings(usbState) : [];
      if (warnings.length > 0
        && !window.confirm(`This policy disables USB devices:\n\n- ${warnings.join('\n- ')}\n\nSave it anyway?`)) {
        return;
      }
    }

    let bluetoothConfig = null;
    if (isBluetoothType) {
      const built = buildBluetoothConfig(btState, type);
      if (built.error) {
        setError(built.error);
        return;
      }
      bluetoothConfig = built.config;
      const warnings = enabled ? bluetoothImpactWarnings(btState, type) : [];
      if (warnings.length > 0
        && !window.confirm(`This policy remediates Bluetooth devices after they pair:\n\n- ${warnings.join('\n- ')}\n\nSave it anyway?`)) {
        return;
      }
    }

    let browserUploadConfig = null;
    if (isBrowserUploadType) {
      const built = buildBrowserUploadConfig(buState);
      if (built.error) {
        setError(built.error);
        return;
      }
      browserUploadConfig = built.config;
      const notices = browserUploadNotices(buState);
      if (enabled && buState.enforcement === 'extension') {
        const stops = buState.action === 'block' || buState.incompleteScanAction === 'block' || buState.unknownDestinationAction === 'block'
          || buState.fallbackMode === 'fail_closed';
        if (stops && !window.confirm(`This policy can stop uploads in Chrome and Edge:\n\n- ${notices.join('\n- ')}\n\nSave it?`)) {
          return;
        }
      } else if (enabled && notices.includes(BU_BLOCKING_NOTICE)
        && !window.confirm(`${BU_BLOCKING_NOTICE}\n\nSave this policy with block decisions recorded as warnings?`)) {
        return;
      }
    }

    let networkConfig = null;
    if (isNetworkType) {
      const built = buildNetworkConfig(netState);
      if (built.error) {
        setError(built.error);
        return;
      }
      networkConfig = built.config;
    }

    let screenshotConfig = null;
    if (isScreenshotType) {
      const built = buildScreenshotConfig(ssState, type);
      if (built.error) {
        setError(built.error);
        return;
      }
      screenshotConfig = built.config;
      const warnings = enabled ? screenshotImpactWarnings(ssState, type) : [];
      if (warnings.length > 0
        && !window.confirm(`This policy acts on screenshots:\n\n- ${warnings.join('\n- ')}\n\nSave it anyway?`)) {
        return;
      }
    }

    let userActivityConfig = null;
    if (isUserActivityType) {
      const built = buildUserActivityConfig(uaState);
      if (built.error) {
        setError(built.error);
        return;
      }
      userActivityConfig = built.config;
    }

    let webcamConfig = null;
    if (isWebcamType) {
      const built = buildWebcamConfig(wcState);
      if (built.error) {
        setError(built.error);
        return;
      }
      webcamConfig = built.config;
    }

    let emailDlpConfig = null;
    if (isEmailDlpType) {
      const built = buildEmailDlpConfig(edState);
      if (built.error) {
        setError(built.error);
        return;
      }
      emailDlpConfig = built.config;
    }

    setSubmitting(true);
    setError(null);

    const payload = {
      name: name.trim(),
      type,
      enabled: unavailable ? false : enabled,
      target_type: targetType,
      target_id: targetType === 'all' ? null : targetId,
      extensions: type === 'block_file_copy' ? extensions : null,
      excluded_group_id: excludedGroupId || null,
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
    };
    if (changeNote.trim()) payload.change_note = changeNote.trim();

    try {
      if (isEdit) {
        await updatePolicy(policy.id, payload);
      } else {
        await createPolicy(payload);
      }
      onSaved();
      onClose();
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  }

  return (
    <Modal title={isEdit ? 'Edit policy' : 'New policy'} onClose={onClose}>
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Name</label>
          <input
            autoFocus
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Block USB on Finance laptops"
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          />
        </div>

        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Type</label>
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          >
            {POLICY_TYPES.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
            {unavailable && (
              <option value={type} disabled>
                {UNAVAILABLE_TYPES[type]}
              </option>
            )}
          </select>
          {unavailable && (
            <p className="mt-1 text-xs text-slate-500">
              This policy type is not implemented by the agent yet, so it can only be kept disabled.
            </p>
          )}
        </div>

        {type === 'block_file_copy' && (
          <div>
            <label className="mb-1 block text-sm font-medium text-slate-700">Blocked extensions</label>
            <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-slate-300 px-2 py-1.5">
              {extensions.map((ext) => (
                <span
                  key={ext}
                  className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700"
                >
                  *.{ext}
                  <button
                    type="button"
                    onClick={() => removeExtension(ext)}
                    className="text-slate-400 hover:text-slate-700"
                    aria-label={`Remove ${ext}`}
                  >
                    ×
                  </button>
                </span>
              ))}
              <input
                value={extensionInput}
                onChange={(e) => setExtensionInput(e.target.value)}
                onKeyDown={handleExtensionInputKeyDown}
                onBlur={addExtensionChip}
                placeholder={extensions.length === 0 ? 'e.g. pdf, then Enter' : 'Add another...'}
                className="min-w-[8rem] flex-1 border-none px-1 py-0.5 text-sm outline-none"
              />
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Type an extension (with or without the dot) and press Enter or comma. Reactive detection on USB
              drives only -- see the Policies page note below.
            </p>
          </div>
        )}

        {isClipboardType && (
          <ClipboardSecuritySettings type={type} state={clipboardState} onChange={setClipboardState} />
        )}

        {isPrintType && <PrintSecuritySettings type={type} state={printState} onChange={setPrintState} />}

        {isUsbType && <UsbSecuritySettings type={type} state={usbState} onChange={setUsbState} />}

        {isBluetoothType && <BluetoothSecuritySettings type={type} state={btState} onChange={setBtState} />}

        {isNetworkType && <NetworkSecuritySettings state={netState} onChange={setNetState} />}

        {isScreenshotType && <ScreenshotSecuritySettings type={type} state={ssState} onChange={setSsState} />}
        {isUserActivityType && <UserActivitySettings state={uaState} onChange={setUaState} />}
        {isWebcamType && <WebcamSecuritySettings state={wcState} onChange={setWcState} />}
        {isEmailDlpType && <EmailDlpSettings state={edState} onChange={setEdState} />}

        {isBrowserUploadType && (
          <BrowserUploadSecuritySettings state={buState} onChange={setBuState} version={isEdit && policy?.type === type ? policy.updated_at : null} />
        )}

        {type === 'block_usb_storage' && (
          <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800">
            Legacy control: turns off the Windows USBSTOR driver, so no USBSTOR-backed drive works (before it mounts). Faster UASP drives use a
            different driver and are not blocked by it, and it has no exceptions. For per-device rules, UASP coverage and keyboard protection,
            use {'"'}USB device security: block devices{'"'}.
          </p>
        )}

        {type === 'detect_phishing_url' && (
          <div className="space-y-3 rounded-md border border-slate-200 p-3">
            <p className="text-xs text-slate-500">
              Detection and logging only -- navigation is never blocked. Every URL the browser shows is checked against
              the URLhaus and PhishTank feeds, the typosquat rules and a local URL classifier, and gets a confidence (0-1)
              and a risk score (0-100: low, medium, high, critical).
            </p>
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={phishingMlEnabled} onChange={(e) => setPhishingMlEnabled(e.target.checked)} />
              Use the local URL classifier (scores, and detections the classifier is very sure of)
            </label>
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={phishTankEnabled} onChange={(e) => setPhishTankEnabled(e.target.checked)} />
              Use the PhishTank feed (in addition to URLhaus)
            </label>
            <div className="flex flex-wrap gap-4">
              <div>
                <label className="mb-1 block text-sm font-medium text-slate-700" htmlFor="phishing-min-confidence">
                  Minimum confidence to report
                </label>
                <input
                  id="phishing-min-confidence"
                  type="number"
                  min="0"
                  max="1"
                  step="0.05"
                  value={phishingMinConfidence}
                  onChange={(e) => setPhishingMinConfidence(e.target.value)}
                  className="w-28 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                />
              </div>
              <div>
                <label className="mb-1 block text-sm font-medium text-slate-700" htmlFor="phishing-min-alert-risk">
                  Minimum risk to raise an alert
                </label>
                <input
                  id="phishing-min-alert-risk"
                  type="number"
                  min="0"
                  max="100"
                  step="1"
                  value={phishingMinAlertRisk}
                  onChange={(e) => setPhishingMinAlertRisk(e.target.value)}
                  className="w-28 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                />
              </div>
            </div>
            <p className="text-xs text-slate-400">
              0 and 0 report and alert on everything, as before. Detections below the risk minimum are still recorded,
              just without an incident or alert.
            </p>

            <div className="space-y-2 border-t border-slate-200 pt-3">
              <label className="flex items-center gap-2 text-sm font-medium text-slate-700">
                <input type="checkbox" checked={emailScanning} onChange={(e) => setEmailScanning(e.target.checked)} />
                Email phishing scanning
              </label>
              <p className="text-xs text-slate-400">
                Off by default. Scans email messages (.eml) placed in the agent&apos;s email inbox folder -- for example by a
                mail gateway export or a &quot;report phishing&quot; tool. Only the sender&apos;s domain, a masked subject and
                attachment names/types are kept; message bodies are never stored.
              </p>
              {emailScanning && (
                <div className="space-y-2 pl-6">
                  <label className="flex items-center gap-2 text-sm text-slate-700">
                    <input type="checkbox" checked={emailModelEnabled} onChange={(e) => setEmailModelEnabled(e.target.checked)} />
                    Use the email classifier (trained on the CEAS email corpus)
                  </label>
                  <label className="flex items-center gap-2 text-sm text-slate-700">
                    <input type="checkbox" checked={emailUrlChecks} onChange={(e) => setEmailUrlChecks(e.target.checked)} />
                    Check links in the email (feeds, look-alike domains, URL classifier)
                  </label>
                  <div className="flex flex-wrap gap-4">
                    <div>
                      <label className="mb-1 block text-sm text-slate-700" htmlFor="email-min-confidence">Minimum confidence to report</label>
                      <input
                        id="email-min-confidence"
                        type="number"
                        min="0"
                        max="1"
                        step="0.05"
                        value={emailMinConfidence}
                        onChange={(e) => setEmailMinConfidence(e.target.value)}
                        className="w-28 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-sm text-slate-700" htmlFor="email-min-alert-risk">Minimum risk to raise an alert</label>
                      <input
                        id="email-min-alert-risk"
                        type="number"
                        min="0"
                        max="100"
                        step="1"
                        value={emailMinAlertRisk}
                        onChange={(e) => setEmailMinAlertRisk(e.target.value)}
                        className="w-28 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                      />
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {type === 'pii_discovery' && (
          <div className="space-y-4 rounded-md border border-slate-200 p-3">
            <div>
              <span className="mb-1 block text-sm font-medium text-slate-700">Locations to scan</span>
              <div className="space-y-1">
                {LOCATION_TYPES.map((loc) => (
                  <label key={loc.value} className="flex items-center gap-2 text-sm text-slate-700">
                    <input
                      type="checkbox"
                      checked={locationTypes.includes(loc.value)}
                      onChange={() => toggleLocationType(loc.value)}
                    />
                    {loc.label}
                  </label>
                ))}
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Discovery reads files that are created or modified in one of these locations (and, on an
                admin&apos;s Force scan, files already there) -- text files (.txt, .csv, .log, .json) up to 5MB,
                and .docx/.xlsx/.pdf up to 25MB.
              </p>
            </div>

            <div>
              <label className="mb-1 block text-sm font-medium text-slate-700" htmlFor="unmatched-classification">
                Files with no findings are classified as
              </label>
              <select
                id="unmatched-classification"
                value={unmatchedClassification}
                onChange={(e) => setUnmatchedClassification(e.target.value)}
                className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
              >
                <option value="internal">Internal</option>
                <option value="public">Public</option>
              </select>
              <p className="mt-1 text-xs text-slate-400">
                Files with findings are Confidential, or Restricted for checksum-verified card/IBAN numbers and
                bulk data. Finding nothing doesn&apos;t prove a file is public, so Internal is the default.
              </p>
            </div>

            <div>
              <span className="mb-1 block text-sm font-medium text-slate-700">Built-in detectors</span>
              <div className="space-y-1">
                {DETECTORS.map((d) => (
                  <label key={d.value} className="flex items-center gap-2 text-sm text-slate-700">
                    <input
                      type="checkbox"
                      checked={detectors.includes(d.value)}
                      onChange={() => toggleDetector(d.value)}
                    />
                    {d.label}
                    {d.hint && <span className="text-xs text-slate-400">({d.hint})</span>}
                  </label>
                ))}
              </div>
            </div>

            <div>
              <label className="mb-1 block text-sm font-medium text-slate-700" htmlFor="min-confidence">
                Minimum confidence
              </label>
              <input
                id="min-confidence"
                type="number"
                min="0"
                max="1"
                step="0.05"
                value={minConfidence}
                onChange={(e) => setMinConfidence(e.target.value)}
                className="w-28 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
              />
              <p className="mt-1 text-xs text-slate-400">
                Detections scoring below this (0-1) are ignored: no incident, no alert, no effect on the file&apos;s
                classification. The score is a rule-based evidence score, not a probability: checksum-verified
                card/IBAN numbers score 0.95+, labeled values like a DOB 0.75-0.85, a bare numeric ID or a weak
                address match 0.6-0.7, custom keywords 0.5. 0 reports everything.
              </p>
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between">
                <span className="text-sm font-medium text-slate-700">Custom regex rules</span>
                <button
                  type="button"
                  onClick={addRegexRule}
                  className="text-xs font-medium text-slate-600 hover:text-slate-900"
                >
                  + Add rule
                </button>
              </div>
              {customRegexRules.length === 0 && (
                <p className="text-xs text-slate-400">No custom regex rules yet.</p>
              )}
              <div className="space-y-2">
                {customRegexRules.map((rule, i) => (
                  <div key={i} className="flex items-center gap-2">
                    <input
                      value={rule.name}
                      onChange={(e) => updateRegexRule(i, 'name', e.target.value)}
                      placeholder="Rule name (e.g. Employee ID)"
                      className="w-1/3 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                    />
                    <input
                      value={rule.pattern}
                      onChange={(e) => updateRegexRule(i, 'pattern', e.target.value)}
                      placeholder="Regex pattern (e.g. \bEMP-\d{6}\b)"
                      className="flex-1 rounded-md border border-slate-300 px-2 py-1.5 font-mono text-sm"
                    />
                    <button
                      type="button"
                      onClick={() => removeRegexRule(i)}
                      className="text-slate-400 hover:text-slate-700"
                      aria-label="Remove rule"
                    >
                      ×
                    </button>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between">
                <span className="text-sm font-medium text-slate-700">Custom keyword lists</span>
                <button
                  type="button"
                  onClick={addKeywordRule}
                  className="text-xs font-medium text-slate-600 hover:text-slate-900"
                >
                  + Add list
                </button>
              </div>
              {customKeywordRules.length === 0 && (
                <p className="text-xs text-slate-400">No custom keyword lists yet.</p>
              )}
              <div className="space-y-2">
                {customKeywordRules.map((rule, i) => (
                  <div key={i} className="flex items-center gap-2">
                    <input
                      value={rule.name}
                      onChange={(e) => updateKeywordRule(i, 'name', e.target.value)}
                      placeholder="List name (e.g. Project codenames)"
                      className="w-1/3 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                    />
                    <input
                      value={rule.keywordsInput}
                      onChange={(e) => updateKeywordRule(i, 'keywordsInput', e.target.value)}
                      placeholder="Keywords, comma-separated"
                      className="flex-1 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
                    />
                    <button
                      type="button"
                      onClick={() => removeKeywordRule(i)}
                      className="text-slate-400 hover:text-slate-700"
                      aria-label="Remove list"
                    >
                      ×
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        <label className="flex items-center gap-2 text-sm text-slate-700">
          <input
            type="checkbox"
            checked={enabled && !unavailable}
            disabled={unavailable}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          Enabled
        </label>

        <div>
          <span className="mb-1 block text-sm font-medium text-slate-700">Target</span>
          <div className="space-y-2">
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input
                type="radio"
                name="targetType"
                checked={targetType === 'all'}
                onChange={() => {
                  setTargetType('all');
                  setTargetId('');
                }}
              />
              All endpoints
            </label>
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input
                type="radio"
                name="targetType"
                checked={targetType === 'device'}
                onChange={() => {
                  setTargetType('device');
                  setTargetId('');
                }}
              />
              Specific endpoint
            </label>
            {targetType === 'device' && (
              <select
                required
                value={targetId}
                onChange={(e) => setTargetId(e.target.value)}
                className="ml-6 w-[calc(100%-1.5rem)] rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                <option value="" disabled>
                  Select an endpoint...
                </option>
                {endpoints.map((ep) => (
                  <option key={ep.id} value={ep.id}>
                    {ep.display_name || ep.hostname}
                  </option>
                ))}
              </select>
            )}
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input
                type="radio"
                name="targetType"
                checked={targetType === 'group'}
                onChange={() => {
                  setTargetType('group');
                  setTargetId('');
                }}
              />
              Group
            </label>
            {targetType === 'group' && (
              <select
                required
                value={targetId}
                onChange={(e) => setTargetId(e.target.value)}
                className="ml-6 w-[calc(100%-1.5rem)] rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                <option value="" disabled>
                  Select a group...
                </option>
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            )}
          </div>
        </div>

        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Exclude group (optional)</label>
          <select
            value={excludedGroupId}
            onChange={(e) => setExcludedGroupId(e.target.value)}
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          >
            <option value="">No exclusion</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
          <p className="mt-1 text-xs text-slate-400">
            Endpoints in this group are skipped by this policy no matter how the target above matches them --
            e.g. "All endpoints" target + "IT" excluded means everyone except IT.
          </p>
        </div>

        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Reason for change (optional)</label>
          <input
            value={changeNote}
            maxLength={500}
            onChange={(e) => setChangeNote(e.target.value)}
            placeholder="Recorded in the policy's version history"
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          />
        </div>

        {error && <p className="text-sm text-red-600">{error}</p>}
        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
        >
          {submitting ? 'Saving...' : isEdit ? 'Save changes' : 'Create policy'}
        </button>
      </form>
    </Modal>
  );
}