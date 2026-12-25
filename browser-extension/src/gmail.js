// Aegis-DLP: Gmail pre-send check (content script, https://mail.google.com,
// top frame, document_start).
//
// When the user presses Send (the button, or Ctrl/Cmd+Enter) in a compose
// or reply window, this script holds the press before Gmail sees it, reads
// the recipients, subject and body of that window, and asks the agent
// through the service worker. The agent applies the email_dlp policy:
//   * allow (clean mail, trusted recipients, or alert-only): the press is
//     replayed and Gmail sends as usual;
//   * block (sensitive data for an untrusted recipient): nothing is sent and
//     a notice in the compose window says why. Editing the message and
//     pressing Send again checks it again.
// Without an answer (agent or host down, timeout) the message is sent: the
// check exists to stop sensitive data, not to make mail depend on the agent.
//
// Limits: Gmail on the web in Chrome / Edge with this extension; the
// mobile apps and other mail clients are not covered here. Body text past
// 40,000 characters is not checked. Attachments are checked by the upload
// protection when they are attached, not here. Gmail's markup is not a
// stable API: the selectors below are the ones Gmail uses today.
(() => {
  'use strict';
  if (window.top !== window || window.__aegisDlpGmailGuard) return;
  Object.defineProperty(window, '__aegisDlpGmailGuard', { value: true });

  const WAIT_MS = 12000;            // the worker answers within 10 s
  const MAX_BODY = 40000;
  const MAX_SUBJECT = 998;
  const MAX_RECIPIENTS = 100;
  const EMAIL_RE = /[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
  // eslint-disable-next-line no-control-regex
  const CONTROLS = /[\u0000-\u001f\u007f-\u009f]/g;
  // eslint-disable-next-line no-control-regex
  const BODY_CONTROLS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g;

  // Diagnostics in the Gmail tab's console: counts and decisions only,
  // never addresses or message text.
  const log = (...a) => { try { console.info('[Aegis-DLP]', ...a); } catch { /* no console */ } };
  log('Gmail send check active');

  const ours = new WeakSet();       // events this script replays
  const checking = new WeakSet();   // compose roots with a check in flight

  // --- Gmail's compose markup ----------------------------------------------

  // The Send button itself: Gmail's .aoO, or a button labelled "Send ...".
  // "More send options" and "Schedule send" are not it.
  function sendButtonFrom(target) {
    const el = target instanceof Element ? target.closest('[role="button"], button') : null;
    if (!el) return null;
    if (el.classList.contains('aoO')) return el;
    const label = (el.getAttribute('data-tooltip') || el.getAttribute('aria-label') || '').trim();
    return /^send\b/i.test(label) ? el : null;
  }

  // Gmail's own message editor only. A generic contenteditable textbox is
  // NOT a body: Gemini's "Help me write" box sits next to Send and is one.
  const BODY_SELECTOR = 'div[g_editable="true"], div[aria-label="Message Body"]';

  // The message bodies under a node: outermost editors only, so one body
  // matched by several selectors (or with nested editors) counts once.
  function bodiesIn(n) {
    const all = [...n.querySelectorAll(BODY_SELECTOR)];
    return all.filter((b) => !all.some((o) => o !== b && o.contains(b)));
  }
  const bodyIn = (root) => bodiesIn(root)[0] || null;
  const hasHeader = (n) => !!n.querySelector('input[name="subjectbox"], input[name="to"], input[aria-label*="ecipient"]');

  // The compose or reply window around an element (the Send button, or
  // the focused body for Ctrl+Enter). Walking up from it: the first
  // ancestor with one message body and a Send button is the least that
  // belongs to this window; keep going up to the popup itself, or to the
  // first ancestor that also holds the subject / recipient fields. Never
  // past an ancestor holding a second body: that is another window's.
  function composeRootOf(el) {
    let minimal = null;
    for (let n = el; n && n !== document.body; n = n.parentElement) {
      const count = bodiesIn(n).length;
      if (count > 1) break;
      if (count === 0) continue;
      if (!minimal) {
        if (!sendButtonIn(n)) continue;
        minimal = n;
      }
      if (n.getAttribute('role') === 'dialog' || hasHeader(n)) return n;
    }
    return minimal;
  }

  function sendButtonIn(root) {
    return [...root.querySelectorAll('[role="button"], button')].find((b) => sendButtonFrom(b) === b) || null;
  }

  // The signed-in account and the From choice, so the sender is never
  // counted as a recipient.
  function ownAddresses(root) {
    const own = new Set();
    for (const s of [document.title, ...[...root.querySelectorAll('input[name="from"]')].map((i) => i.value)]) {
      for (const a of (s || '').match(EMAIL_RE) || []) own.add(a.toLowerCase());
    }
    return own;
  }

  function readMail(root) {
    const body = bodyIn(root);
    const own = ownAddresses(root);
    const found = new Set();
    const add = (s) => {
      for (const a of (s || '').match(EMAIL_RE) || []) {
        const lower = a.toLowerCase();
        if (!own.has(lower)) found.add(lower);
      }
    };
    // Recipient chips, the typed-but-not-yet-chipped text, and the hidden
    // to / cc / bcc fields; never addresses quoted inside the body.
    for (const el of root.querySelectorAll('[email], [data-hovercard-id], input, textarea')) {
      if (body && body.contains(el)) continue;
      if (el.matches('input[name="subjectbox"], input[name="subject"], input[name="from"], input[type="hidden"]:not([name="to"]):not([name="cc"]):not([name="bcc"])')) continue;
      add(el.getAttribute('email'));
      add(el.getAttribute('data-hovercard-id'));
      if ('value' in el && typeof el.value === 'string') add(el.value);
    }
    // Fallback: addresses shown as text in the compose header (chips for
    // addresses with no contact show the address itself).
    if (found.size === 0) {
      const header = root.cloneNode(true);
      const clonedBody = bodyIn(header);
      if (clonedBody) clonedBody.remove();
      add(header.textContent);
    }
    const subjectBox = root.querySelector('input[name="subjectbox"], input[name="subject"]');
    const text = body ? (body.innerText || body.textContent || '') : '';
    return {
      id: crypto.randomUUID(),
      recipients: [...found].filter((a) => a.length <= 320).slice(0, MAX_RECIPIENTS),
      subject: (subjectBox ? subjectBox.value : '').replace(CONTROLS, ' ').slice(0, MAX_SUBJECT),
      body: text.replace(BODY_CONTROLS, ' ').slice(0, MAX_BODY),
      attachment_count: Math.min(1000, root.querySelectorAll('input[name="attach"]').length),
      observed_at: new Date().toISOString(),
    };
  }

  // Counts and element kinds only (no text, no addresses), for when a
  // compose window is not read as expected.
  function structure(root) {
    const count = (sel) => root.querySelectorAll(sel).length;
    return JSON.stringify({
      root: `${root.tagName.toLowerCase()}${root.getAttribute('role') ? `[role=${root.getAttribute('role')}]` : ''}.${[...root.classList].slice(0, 4).join('.')}`,
      rootIsDialog: root.getAttribute('role') === 'dialog',
      g_editable: count('div[g_editable="true"]'),
      messageBodyLabel: count('div[aria-label="Message Body"]'),
      otherEditables: count('[contenteditable="true"]:not([g_editable])'),
      subjectbox: count('input[name="subjectbox"]'),
      hovercards: count('[data-hovercard-id]'),
      emailAttrs: count('[email]'),
      inputs: count('input'),
      dialogsInPage: document.querySelectorAll('[role="dialog"]').length,
      gEditablesInPage: document.querySelectorAll('div[g_editable="true"]').length,
    });
  }

  // --- talking to the worker -----------------------------------------------

  function ask(mail) {
    return new Promise((resolve) => {
      let done = false;
      const finish = (r) => { if (!done) { done = true; clearTimeout(timer); resolve(r); } };
      const timer = setTimeout(() => finish(null), WAIT_MS);
      try {
        chrome.runtime.sendMessage({ kind: 'email_check', mail }).then((r) => finish(r || null), () => finish(null));
      } catch {
        finish(null); // extension reloaded: behave as if the agent were away
      }
    });
  }

  // --- the notice ----------------------------------------------------------

  function clearNotice(root) {
    const old = root.querySelector(':scope > [data-aegis-dlp-notice]');
    if (old) old.remove();
  }

  function showNotice(root, message) {
    clearNotice(root);
    const host = document.createElement('div');
    host.setAttribute('data-aegis-dlp-notice', '');
    const shadow = host.attachShadow({ mode: 'closed' });
    const box = document.createElement('div');
    box.setAttribute('role', 'alert');
    box.style.cssText = 'margin:8px;padding:10px 12px;border:1px solid #f5c2c7;border-radius:6px;background:#fdecee;'
      + 'color:#842029;font:13px/1.4 Arial,sans-serif;display:flex;gap:8px;align-items:flex-start';
    const text = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = 'Not sent. ';
    text.append(title, document.createTextNode(message || 'Aegis-DLP blocked this email because it contains sensitive data for an untrusted recipient.'));
    const close = document.createElement('button');
    close.type = 'button';
    close.textContent = '×';
    close.setAttribute('aria-label', 'Dismiss');
    close.style.cssText = 'border:0;background:none;color:inherit;font-size:16px;cursor:pointer;margin-left:auto';
    close.addEventListener('click', () => host.remove());
    box.append(text, close);
    shadow.append(box);
    root.prepend(host);
  }

  // --- holding and replaying Send ------------------------------------------

  // Gmail sends on the button's mouse sequence; replay all of it.
  function replaySend(button) {
    if (!button.isConnected) return;
    const opts = { bubbles: true, cancelable: true, composed: true, view: window, button: 0 };
    for (const type of ['mousedown', 'mouseup', 'click']) {
      const ev = new MouseEvent(type, opts);
      ours.add(ev);
      button.dispatchEvent(ev);
    }
  }

  async function check(root, button) {
    if (checking.has(root)) return;
    checking.add(root);
    clearNotice(root);
    let verdict = null;
    try {
      const mail = readMail(root);
      // No recipient read: the agent judges it as an unknown, untrusted one.
      log(`checking: ${mail.recipients.length} recipient(s), subject ${mail.subject.length} chars, body ${mail.body.length} chars`);
      if (mail.recipients.length === 0 || mail.body.length === 0) log('compose structure:', structure(root));
      verdict = await ask(mail);
      log(verdict ? `verdict: ${verdict.action} (${verdict.source})` : 'no answer from the extension worker: sending');
    } catch (e) {
      log('check failed, sending:', e && e.name);
      verdict = null;
    } finally {
      checking.delete(root);
    }
    if (verdict && verdict.action === 'block') {
      showNotice(root, verdict.message);
      return;
    }
    replaySend(button);
  }

  function hold(ev) {
    ev.preventDefault();
    ev.stopImmediatePropagation();
  }

  // Capture on window, registered before Gmail's own scripts: Gmail never
  // sees a held press.
  for (const type of ['mousedown', 'mouseup', 'click', 'pointerdown', 'pointerup']) {
    window.addEventListener(type, (ev) => {
      if (ours.has(ev)) return;
      const button = sendButtonFrom(ev.target);
      if (!button) return;
      const root = composeRootOf(button);
      if (!root) {
        if (type === 'click') log('Send pressed, but its compose window was not recognised');
        return;
      }
      hold(ev);
      if (type === 'click') check(root, button);
    }, true);
  }

  window.addEventListener('keydown', (ev) => {
    if (ours.has(ev) || ev.key !== 'Enter' || !(ev.ctrlKey || ev.metaKey) || ev.altKey || ev.shiftKey) return;
    const root = composeRootOf(ev.target instanceof Element ? ev.target : document.activeElement);
    if (!root) return;
    const button = sendButtonIn(root);
    if (!button) return;
    hold(ev);
    check(root, button);
  }, true);
})();
