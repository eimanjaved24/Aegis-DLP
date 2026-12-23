// Policy types shown in the New/Edit policy modal, grouped by area.
// `value` is the exact type string the API and database already use;
// only labels, grouping and descriptions live here. mode: 'monitor' never
// blocks, 'enforce' can act on the endpoint, 'legacy' is the older blunt control.

export const MODE_LABELS = { monitor: 'Monitor', enforce: 'Enforce', legacy: 'Legacy' };

export const POLICY_TYPE_GROUPS = [
  {
    label: 'USB',
    items: [
      { value: 'monitor_usb_devices', label: 'Monitor devices', mode: 'monitor',
        desc: 'Inventory and events only. Never blocks.' },
      { value: 'block_usb_devices', label: 'Block devices', mode: 'enforce',
        desc: 'Per device or class. Essential devices are protected.' },
    ],
  },
  {
    label: 'Bluetooth',
    items: [
      { value: 'monitor_bluetooth_devices', label: 'Monitor paired devices', mode: 'monitor',
        desc: 'Inventory, events and risk. Never acts.' },
      { value: 'block_bluetooth_devices', label: 'Remediate after pairing', mode: 'enforce',
        desc: 'Acts after pairing, not before. Input devices are protected.' },
    ],
  },
  {
    label: 'Files and browser',
    items: [
      { value: 'block_file_copy', label: 'Block file copy to USB', mode: 'enforce',
        desc: 'Blocks by file extension. Reactive: runs after the file lands on the drive.' },
      { value: 'monitor_browser_uploads', label: 'Browser upload security', mode: 'monitor',
        desc: 'Analyzes uploads. Blocks only with browser-extension enforcement.' },
    ],
  },
  {
    label: 'Network',
    items: [
      { value: 'monitor_network', label: 'Network monitoring', mode: 'monitor',
        desc: 'Connections, DNS and alerts. Metadata only, never blocks traffic.' },
    ],
  },
  {
    label: 'Screenshot',
    items: [
      { value: 'monitor_screenshots', label: 'Detect only', mode: 'monitor',
        desc: 'Detects shortcuts, tools and clipboard images. Never blocks.' },
      { value: 'block_screenshots', label: 'Detect and suppress', mode: 'enforce',
        desc: 'Opt-in shortcut suppression and clipboard clearing. Best effort.' },
    ],
  },
  {
    label: 'Webcam',
    items: [
      { value: 'monitor_webcam', label: 'Detect phone at screen', mode: 'monitor',
        desc: 'Log only, or black out the screen. No images leave the endpoint.' },
    ],
  },
  {
    label: 'Email',
    items: [
      { value: 'email_dlp', label: 'Email DLP', mode: 'enforce',
        desc: 'Quarantines or blocks outgoing mail with sensitive data to untrusted domains.' },
    ],
  },
  {
    label: 'Clipboard',
    items: [
      { value: 'monitor_clipboard', label: 'Monitor clipboard', mode: 'monitor',
        desc: 'Independent of PII discovery.' },
      { value: 'block_sensitive_clipboard', label: 'Block pasting sensitive data', mode: 'enforce',
        desc: 'Best effort. Also monitors.' },
    ],
  },
  {
    label: 'Printing',
    items: [
      { value: 'monitor_printing', label: 'Monitor print jobs', mode: 'monitor',
        desc: 'Never blocks.' },
      { value: 'block_sensitive_printing', label: 'Block sensitive printing', mode: 'enforce',
        desc: 'Per-job decisions.' },
    ],
  },
  {
    label: 'Data discovery and threats',
    items: [
      { value: 'pii_discovery', label: 'PII / sensitive data discovery', mode: 'monitor',
        desc: 'Finds and classifies sensitive data in files on endpoints.' },
      { value: 'detect_phishing_url', label: 'Detect phishing', mode: 'monitor',
        desc: 'Browser URLs, optional email. Detection and logging only.' },
    ],
  },
  {
    label: 'User activity',
    items: [
      { value: 'monitor_user_activity', label: 'Sessions and app usage', mode: 'monitor',
        desc: 'Windows sessions, idle time and application usage for UEBA. Metadata only.' },
    ],
  },
  {
    label: 'Legacy',
    items: [
      { value: 'block_usb_storage', label: 'Block USB storage (USBSTOR)', mode: 'legacy',
        desc: 'Turns off the USBSTOR driver for every drive. Does not cover UASP drives.' },
      { value: 'block_printing', label: 'Block all printing', mode: 'legacy',
        desc: 'Deletes every job with no inspection.' },
    ],
  },
];

export const POLICY_TYPES = POLICY_TYPE_GROUPS.flatMap((g) => g.items);

// New policies start on a non-blocking type (the old default was the
// legacy USBSTOR block, which is now listed last).
export const DEFAULT_POLICY_TYPE = 'monitor_usb_devices';

// Lookup for the Policies table: type value -> { value, label, mode, desc, group }.
const BY_VALUE = new Map(
  POLICY_TYPE_GROUPS.flatMap((g) => g.items.map((i) => [i.value, { ...i, group: g.label }]))
);
export function policyTypeInfo(value) {
  return BY_VALUE.get(value) || null;
}

// Types the API accepts but the agent does not implement yet (not offered in the picker).
export const EXTRA_TYPE_LABELS = { detect_screen_text: 'Detect on-screen text (OCR)' };