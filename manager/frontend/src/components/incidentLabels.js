// Shared display labels for incidents columns (source/status/action), used
// by both IncidentsPage and IncidentDetailModal so the two always agree.
// The enum values come from migration 0013's check constraints; usb,
// file_copy, and clipboard are valid schema values but are dormant in v1
// (no conversion source produces them yet -- see the migration's notes).

export const SOURCE_LABELS = {
  usb: 'USB',
  file_copy: 'File copy',
  clipboard: 'Clipboard',
  printing: 'Printing',
  browser_upload: 'Browser upload',
  phishing_url: 'Phishing URL',
  phishing_email: 'Phishing email',
  pii_discovery: 'Sensitive data (PII)',
  screen_text: 'Screen text',
  bluetooth: 'Bluetooth',
  network: 'Network',
  screenshot: 'Screenshot',
  email_dlp: 'Email DLP',
  correlation: 'Correlated activity',
  webcam: 'Webcam',
};

export const STATUS_LABELS = {
  open: 'Open',
  investigating: 'Investigating',
  resolved: 'Resolved',
  false_positive: 'False positive',
};

export const ACTION_LABELS = {
  blocked: 'Blocked',
  logged: 'Logged',
  allowed: 'Allowed',
};
