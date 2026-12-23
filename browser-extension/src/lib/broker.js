// Service-worker side of the Aegis-DLP extension: talks to the native host,
// asks the agent for decisions, applies the configured fallback when no
// decision can be had, and reports what the content script did.
//
// Browser APIs are injected so this runs under node --test with fakes.
//
// Decisions come only from the agent. The worker never invents an "allow":
// without a decision it applies the policy's fallback_mode (fail_open /
// fail_closed) as last received from the agent, or the administrator's
// managed default before the agent has ever answered, and says so.

import { HOST_NAME, VERSION, isUuid, normalizeOrigin, parseHostMessage } from './protocol.js';

// The host and agent read frames of at most 64 KiB; leave room for framing.
export const MAX_EMAIL_FRAME_BYTES = 60000;
export const EMAIL_TIMEOUT_MS = 10000;

const MAX_PENDING_REPORTS = 100;
const RESULT_TTL_MS = 10 * 60 * 1000;
const DEFAULT_TIMEOUT_MS = 15000;

export class Broker {
  constructor({
    connectNative, storage, browser, browserVersion, extensionVersion,
    // Wrapped: browsers throw "Illegal invocation" when setTimeout is called
    // with any `this` other than the global object.
    now = () => Date.now(), setTimer = (fn, ms) => setTimeout(fn, ms), clearTimer = (t) => clearTimeout(t), uuid = () => crypto.randomUUID(),
  }) {
    this.connectNative = connectNative;
    this.storage = storage;
    this.browser = browser;
    this.browserVersion = browserVersion;
    this.extensionVersion = extensionVersion;
    this.now = now;
    this.setTimer = setTimer;
    this.clearTimer = clearTimer;
    this.uuid = uuid;
    this.port = null;
    this.agent = 'unknown';     // connected | unavailable | host_unavailable | unknown
    this.config = null;         // last config from the agent
    this.managedFallback = null;
    this.pending = new Map();   // attempt id -> { resolve, timer }
    this.results = new Map();   // attempt id -> { result, attempt, at }
    this.reconnectDelay = 2000;
    this.reconnectTimer = null;
  }

  async init() {
    try {
      const { aegisConfig } = await this.storage.local.get('aegisConfig');
      if (aegisConfig && aegisConfig.config) this.config = aegisConfig.config;
    } catch { /* first run */ }
    try {
      const managed = await this.storage.managed.get('fallback_mode');
      if (managed && ['fail_open', 'fail_closed'].includes(managed.fallback_mode)) this.managedFallback = managed.fallback_mode;
    } catch { /* no managed storage */ }
    await this.publishGate();
    this.connect();
  }

  // --------------------------------------------------------- native host

  connect() {
    this.reconnectTimer = null;
    let port;
    try {
      port = this.connectNative(HOST_NAME);
    } catch {
      this.hostLost();
      return;
    }
    this.port = port;
    port.onMessage.addListener((m) => this.onHostMessage(m));
    port.onDisconnect.addListener(() => {
      if (this.port === port) {
        this.port = null;
        this.hostLost();
      }
    });
    this.post({ v: VERSION, type: 'hello', browser: this.browser, browser_version: this.browserVersion, extension_version: this.extensionVersion });
  }

  hostLost() {
    this.agent = 'host_unavailable';
    for (const [id, p] of this.pending) {
      this.clearTimer(p.timer);
      p.resolve({ type: 'error', id, code: 'host_unavailable' });
    }
    this.pending.clear();
    if (!this.reconnectTimer) {
      this.reconnectTimer = this.setTimer(() => this.connect(), this.reconnectDelay);
      this.reconnectDelay = Math.min(60000, this.reconnectDelay * 2);
    }
    this.publishGate();
  }

  post(message) {
    if (!this.port) return false;
    try {
      this.port.postMessage(message);
      return true;
    } catch {
      return false;
    }
  }

  async onHostMessage(raw) {
    const m = parseHostMessage(raw);
    if (!m) return; // never act on an invalid host message
    if (m.type === 'hello_ack') {
      this.agent = m.agent;
      if (m.agent === 'connected') {
        this.reconnectDelay = 2000;
        await this.setConfig(m.config);
        this.flushReports();
      } else {
        await this.publishGate();
      }
    } else if (m.type === 'config') {
      await this.setConfig(m.config);
    } else if (m.type === 'decision' || m.type === 'email_verdict' || (m.type === 'error' && m.id && this.pending.has(m.id))) {
      const p = this.pending.get(m.id);
      if (p) {
        this.pending.delete(m.id);
        this.clearTimer(p.timer);
        p.resolve(m);
      }
    }
    // ack / pong / unrelated errors need no action.
  }

  async setConfig(config) {
    this.config = config;
    try {
      await this.storage.local.set({ aegisConfig: { config, received_at: new Date(this.now()).toISOString() } });
    } catch { /* storage full or unavailable: keep in memory */ }
    await this.publishGate();
  }

  // What content scripts need synchronously: whether to withhold files at
  // all, the fallback, and how long to wait.
  gate() {
    const c = this.config;
    const fallback = c ? c.fallback_mode : (this.managedFallback || 'fail_open');
    return {
      enforce: c ? c.policy_active && c.enforcement === 'extension' : fallback === 'fail_closed',
      fallback_mode: fallback,
      timeout_ms: c ? c.decision_timeout_ms : DEFAULT_TIMEOUT_MS,
      warn_mode: c ? c.warn_mode : 'confirm',
      agent: this.agent,
      configured: !!c,
    };
  }

  async publishGate() {
    try {
      await this.storage.local.set({ aegisGate: this.gate() });
    } catch { /* content scripts fall back to enforcing */ }
  }

  // ------------------------------------------------------------- decide

  // attempt: { id, mechanism, frame, origin, top_origin, files, observed_at }
  // Returns { action: 'release' | 'withhold' | 'confirm', source, ... }.
  async decide(attempt) {
    const g = this.gate();
    if (!g.enforce) {
      return this.remember(attempt, { action: 'release', source: 'not_enforced' });
    }
    if (!this.port || this.agent !== 'connected') {
      return this.remember(attempt, this.fallback(this.port ? 'agent_unavailable' : 'host_unavailable'));
    }
    const response = await new Promise((resolve) => {
      const timer = this.setTimer(() => {
        this.pending.delete(attempt.id);
        resolve({ type: 'timeout' });
      }, g.timeout_ms);
      this.pending.set(attempt.id, { resolve, timer });
      const sent = this.post({
        v: VERSION, type: 'evaluate', id: attempt.id, mechanism: attempt.mechanism, frame: attempt.frame,
        ...(attempt.origin ? { origin: attempt.origin } : {}), ...(attempt.top_origin ? { top_origin: attempt.top_origin } : {}),
        files: attempt.files, observed_at: attempt.observed_at,
      });
      if (!sent) {
        this.clearTimer(timer);
        this.pending.delete(attempt.id);
        resolve({ type: 'error', code: 'host_unavailable' });
      }
    });

    if (response.type === 'timeout') return this.remember(attempt, this.fallback('decision_timeout'));
    if (response.type === 'error') {
      return this.remember(attempt, this.fallback(response.code === 'host_unavailable' ? 'host_unavailable' : 'agent_unavailable'));
    }
    if (Date.parse(response.expires_at) < this.now()) return this.remember(attempt, this.fallback('decision_timeout'));
    const action = response.effective_action === 'block' ? 'withhold'
      : response.effective_action === 'warn' ? (g.warn_mode === 'notify' ? 'release' : 'confirm')
        : 'release';
    return this.remember(attempt, {
      action, source: 'agent', decision: response.decision, effective_action: response.effective_action,
      message: response.message, notice: response.effective_action === 'warn' && action === 'release',
      token: response.token, policy_version: response.policy_version || null,
    });
  }

  // ---------------------------------------------------------- webmail

  // Gmail pre-send check. mail: { id, recipients, subject, body,
  // attachment_count, observed_at }; origin from the browser. The agent's
  // email_dlp policy decides; only a message with sensitive data for an
  // untrusted recipient is blocked. Without an answer (no agent, no host,
  // timeout, error) the message is sent: this check exists to stop
  // sensitive data, not to make mail depend on the agent being up.
  // Returns { action: 'send' | 'block', source, message, types }.
  async checkEmail(mail, origin) {
    if (!this.port || this.agent !== 'connected') {
      return { action: 'send', source: this.port ? 'agent_unavailable' : 'host_unavailable', message: '', types: [] };
    }
    const request = fitEmailFrame({
      v: VERSION, type: 'email_check', id: mail.id, origin, recipients: mail.recipients, subject: mail.subject,
      body: mail.body, attachment_count: mail.attachment_count, observed_at: new Date(Date.parse(mail.observed_at)).toISOString(),
    });
    const response = await new Promise((resolve) => {
      const timer = this.setTimer(() => {
        this.pending.delete(mail.id);
        resolve({ type: 'timeout' });
      }, EMAIL_TIMEOUT_MS);
      this.pending.set(mail.id, { resolve, timer });
      if (!this.post(request)) {
        this.clearTimer(timer);
        this.pending.delete(mail.id);
        resolve({ type: 'error', code: 'host_unavailable' });
      }
    });
    if (response.type !== 'email_verdict') {
      return { action: 'send', source: response.type === 'timeout' ? 'decision_timeout' : (response.code || 'agent_unavailable'), message: '', types: [] };
    }
    return {
      action: response.decision === 'block' ? 'block' : 'send',
      source: 'agent',
      message: response.message,
      types: response.types,
    };
  }

  fallback(reason) {
    const mode = this.gate().fallback_mode;
    const closed = mode === 'fail_closed';
    const why = reason === 'decision_timeout' ? 'did not answer in time' : 'is not available';
    return {
      action: closed ? 'withhold' : 'release',
      source: 'fallback',
      reason,
      fallback_mode: mode,
      message: closed
        ? `Aegis-DLP could not check this file because the security agent ${why}, so the upload was stopped. You can try again.`
        : '',
    };
  }

  remember(attempt, result) {
    const now = this.now();
    for (const [id, r] of this.results) if (now - r.at > RESULT_TTL_MS) this.results.delete(id);
    this.results.set(attempt.id, { attempt, result, at: now });
    // Hand the content script only what it needs; the token stays here.
    const { token, ...visible } = result;
    return visible;
  }

  // ------------------------------------------------------------ outcomes

  // What the content script did with the result for attempt `id`.
  async reportOutcome(id, outcome, detail) {
    if (!isUuid(id)) return 'invalid';
    const r = this.results.get(id);
    if (!r) return 'unknown_attempt';
    this.results.delete(id);
    const { attempt, result } = r;
    if (result.source === 'not_enforced') return 'not_enforced';
    if (result.source === 'fallback') {
      return this.queueReport({
        v: VERSION, type: 'fallback_report', id, mechanism: attempt.mechanism, frame: attempt.frame,
        ...(attempt.origin ? { origin: attempt.origin } : {}), ...(attempt.top_origin ? { top_origin: attempt.top_origin } : {}),
        files: attempt.files, observed_at: attempt.observed_at, reason: result.reason, fallback_mode: result.fallback_mode,
        outcome: result.fallback_mode === 'fail_closed' ? 'withheld' : 'released',
        at: new Date(this.now()).toISOString(),
      });
    }
    const sent = this.post({
      v: VERSION, type: 'outcome', id, token: result.token, outcome,
      ...(detail ? { detail: String(detail).slice(0, 200) } : {}), at: new Date(this.now()).toISOString(),
    });
    return sent ? 'sent' : 'not_delivered';
  }

  // A fallback the content script applied without asking this worker
  // (the worker was not reachable at the time).
  reportContentFallback(attempt, reason, mode, outcome) {
    return this.queueReport({
      v: VERSION, type: 'fallback_report', id: attempt.id, mechanism: attempt.mechanism, frame: attempt.frame,
      ...(attempt.origin ? { origin: attempt.origin } : {}), ...(attempt.top_origin ? { top_origin: attempt.top_origin } : {}),
      files: attempt.files, observed_at: attempt.observed_at, reason, fallback_mode: mode, outcome,
      at: new Date(this.now()).toISOString(),
    });
  }

  async queueReport(report) {
    if (this.agent === 'connected' && this.post(report)) return 'sent';
    try {
      const { aegisPendingReports = [] } = await this.storage.local.get('aegisPendingReports');
      aegisPendingReports.push(report);
      await this.storage.local.set({ aegisPendingReports: aegisPendingReports.slice(-MAX_PENDING_REPORTS) });
      return 'queued';
    } catch {
      return 'lost';
    }
  }

  async flushReports() {
    if (this.flushing) return; // one flush at a time, or a report could be sent twice
    this.flushing = true;
    try {
      await this.flushReportsOnce();
    } finally {
      this.flushing = false;
    }
  }

  async flushReportsOnce() {
    let queue;
    try {
      ({ aegisPendingReports: queue = [] } = await this.storage.local.get('aegisPendingReports'));
    } catch {
      return;
    }
    const remaining = [];
    for (const report of queue) {
      if (!(this.agent === 'connected' && this.post(report))) remaining.push(report);
    }
    await this.storage.local.set({ aegisPendingReports: remaining });
  }
}

// Shortens the body until the encoded message fits a host frame (non-ASCII
// text takes up to three bytes a character, and JSON escapes line breaks).
export function fitEmailFrame(message) {
  const size = (m) => new TextEncoder().encode(JSON.stringify(m)).length;
  let m = message;
  for (let i = 0; i < 20 && size(m) > MAX_EMAIL_FRAME_BYTES; i++) {
    const over = size(m) - MAX_EMAIL_FRAME_BYTES;
    m = { ...m, body: m.body.slice(0, Math.max(0, m.body.length - Math.ceil(over / 2) - 16)) };
  }
  return m;
}

// Builds the attempt the worker sends from a content-script message and the
// sender the browser vouches for: the frame origin comes from the browser
// (sender.origin), never from the page.
export function attemptFromContent(message, sender) {
  const a = message.attempt;
  return {
    id: a.id,
    mechanism: a.mechanism,
    frame: sender.frameId === 0 ? 'top' : 'subframe',
    origin: normalizeOrigin(sender.origin || (sender.url ? new URL(sender.url).origin : null)),
    top_origin: sender.frameId === 0 ? null : normalizeOrigin(a.top_origin),
    files: a.files.map((f) => ({
      name: f.name, size: f.size, last_modified: f.last_modified,
      ...(f.mime ? { mime: f.mime } : {}), ...(f.sha256 ? { sha256: f.sha256 } : {}),
    })),
    observed_at: new Date(Date.parse(a.observed_at)).toISOString(),
  };
}
