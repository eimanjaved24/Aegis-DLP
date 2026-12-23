// Aegis-DLP upload protection: service worker. Owns the native-messaging
// port and the decisions; content scripts only intercept and display.
import { Broker, attemptFromContent } from './lib/broker.js';
import { GMAIL_ORIGIN, normalizeOrigin, validateContentMessage } from './lib/protocol.js';

const brands = (navigator.userAgentData && navigator.userAgentData.brands) || [];
const isEdge = brands.some((b) => /Edge/i.test(b.brand));
const chromium = brands.find((b) => /Chromium/i.test(b.brand));

const broker = new Broker({
  connectNative: (name) => chrome.runtime.connectNative(name),
  storage: chrome.storage,
  browser: isEdge ? 'edge' : 'chrome',
  browserVersion: chromium ? chromium.version : '0',
  extensionVersion: chrome.runtime.getManifest().version,
});
const ready = broker.init();

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Only this extension's own content scripts, in a tab. Pages can't send
  // here (no externally_connectable), and other extensions are refused.
  if (sender.id !== chrome.runtime.id || !sender.tab || validateContentMessage(message)) {
    return false;
  }
  if (message.kind === 'status') {
    sendResponse(broker.gate());
    return false;
  }
  if (message.kind === 'email_check') {
    // Only Gmail's own top frame, as the browser reports it.
    const origin = normalizeOrigin(sender.origin || (sender.url ? new URL(sender.url).origin : null));
    if (origin !== GMAIL_ORIGIN || sender.frameId !== 0) return false;
    ready.then(() => broker.checkEmail(message.mail, origin))
      .catch(() => ({ action: 'send', source: 'agent_unavailable', message: '', types: [] }))
      .then(sendResponse);
    return true;
  }
  if (message.kind === 'outcome') {
    ready.then(() => broker.reportOutcome(message.id, message.outcome, message.detail)).then(sendResponse);
    return true;
  }
  const attempt = attemptFromContent(message, sender);
  if (message.kind === 'fallback_report') {
    ready.then(() => broker.reportContentFallback(attempt, message.reason, message.fallback_mode, message.outcome)).then(sendResponse);
    return true;
  }
  // Never leave a content script waiting: an unexpected failure here is
  // handled like an unreachable agent (the configured fallback applies).
  ready.then(() => broker.decide(attempt))
    .catch(() => broker.remember(attempt, broker.fallback('agent_unavailable')))
    .then(sendResponse);
  return true;
});

// Re-read the administrator's managed default when it changes.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'managed' && changes.fallback_mode) {
    const v = changes.fallback_mode.newValue;
    broker.managedFallback = ['fail_open', 'fail_closed'].includes(v) ? v : null;
    broker.publishGate();
  }
});

