// Aegis-DLP upload protection: content script (isolated world, every frame,
// document_start).
//
// How a file is kept from a page until the agent decides:
//   * <input type=file>: the browser sets input.files and then fires
//     "input" and "change" in one task. A capture listener on window,
//     registered before any page script, copies the files, empties the
//     input (input.value = "") and stops both events -- so page code never
//     sees the selection, a form posted meanwhile carries no file, and no
//     request can include it. Allowed: the files are put back
//     (input.files = ...) and "input" / "change" are dispatched again.
//   * drag and drop: the trusted "drop" event is cancelled and stopped
//     before the page's handlers; its DataTransfer is only readable during
//     that event, so the page never gets the files. Allowed: a new "drop"
//     with the same files is dispatched to the same target.
//   * paste of files: the same, with "paste".
// What this cannot see (reported as unsupported in the docs): inputs inside
// CLOSED shadow roots (their events are retargeted), the File System Access
// API (showOpenFilePicker), files a page already holds, uploads from
// workers of such files, and anything outside http(s) pages.
//
// Only trusted (user-initiated) events start an attempt; events this script
// re-dispatches are marked and ignored. The page can't talk to the worker,
// so it can't request decisions or forge them.
(() => {
  'use strict';
  if (window.__aegisDlpUploadGuard) return;
  Object.defineProperty(window, '__aegisDlpUploadGuard', { value: true });

  const HASH_LIMIT = 32 * 1024 * 1024; // larger files: name / size / time only
  const MAX_RETRIES = 3;
  const ours = new WeakSet();           // events we dispatched ourselves
  const held = new WeakMap();           // input -> attempt id while pending
  let gate = { enforce: true, fallback_mode: 'fail_open', timeout_ms: 15000, warn_mode: 'confirm', configured: false };

  try {
    chrome.storage.local.get('aegisGate').then((r) => { if (r && r.aegisGate) gate = r.aegisGate; }).catch(() => {});
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === 'local' && changes.aegisGate && changes.aegisGate.newValue) gate = changes.aegisGate.newValue;
    });
  } catch { /* extension context gone */ }

  const topOrigin = () => {
    try {
      const a = location.ancestorOrigins;
      return a && a.length ? a[a.length - 1] : null;
    } catch {
      return null;
    }
  };

  async function describe(files) {
    return Promise.all(files.map(async (f) => {
      let sha256 = null;
      if (f.size <= HASH_LIMIT) {
        try {
          const digest = await crypto.subtle.digest('SHA-256', await f.arrayBuffer());
          sha256 = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
        } catch { /* unreadable in the browser: identity by metadata only */ }
      }
      return {
        name: (f.name || 'unnamed').replace(/[/\\:\u0000-\u001f]/g, '_').slice(0, 255),
        size: f.size,
        last_modified: Math.max(0, Math.floor(f.lastModified || 0)),
        mime: (f.type || '').slice(0, 100),
        sha256,
      };
    }));
  }

  function send(message, timeoutMs) {
    return new Promise((resolve) => {
      let done = false;
      const timer = setTimeout(() => { if (!done) { done = true; resolve(null); } }, timeoutMs);
      try {
        chrome.runtime.sendMessage(message).then((r) => {
          if (!done) { done = true; clearTimeout(timer); resolve(r || null); }
        }, () => { if (!done) { done = true; clearTimeout(timer); resolve(null); } });
      } catch {
        if (!done) { done = true; clearTimeout(timer); resolve(null); }
      }
    });
  }

  // Runs one attempt: describe, ask, then withhold / release / confirm.
  // ctl.release() hands the files to the page (true if it worked);
  // ctl.withhold() makes sure the page doesn't have them (true if verified);
  // ctl.isCurrent() is false once a newer selection replaced this one.
  async function runAttempt(mechanism, files, ctl, retriesLeft = MAX_RETRIES) {
    const { release, withhold: onWithheld, isCurrent } = ctl;
    const attempt = { id: crypto.randomUUID(), mechanism, top_origin: topOrigin(), files: await describe(files), observed_at: new Date().toISOString() };
    const g = gate;
    const busy = showBusy();
    // The worker enforces the decision timeout; this only covers a worker
    // that never answers at all.
    let result = await send({ kind: 'evaluate', attempt }, g.timeout_ms + 5000);
    busy.close();
    if (!result) {
      const closed = g.fallback_mode === 'fail_closed';
      result = { action: closed ? 'withhold' : 'release', source: 'fallback', reason: 'host_unavailable', fallback_mode: g.fallback_mode,
        message: closed ? 'Aegis-DLP could not check this file because the extension service is not available, so the upload was stopped.' : '' };
      const outcome = closed ? 'withheld' : 'released';
      if (!closed) release();
      else onWithheld();
      send({ kind: 'fallback_report', attempt, reason: 'host_unavailable', fallback_mode: g.fallback_mode, outcome }, 5000);
      if (closed) showMessage(result.message, 'block', retry(mechanism, files, ctl, retriesLeft));
      return;
    }

    let outcome;
    if (!isCurrent()) {
      // A newer selection replaced this one; these files were never handed over.
      send({ kind: 'outcome', id: attempt.id, outcome: 'superseded' }, 5000);
      return;
    }
    let detail = '';
    if (result.action === 'release') {
      outcome = release() ? 'released' : 'release_failed';
      if (result.notice && result.message) showMessage(result.message, 'warn');
    } else if (result.action === 'confirm') {
      const proceed = await confirmDialog(result.message);
      if (!isCurrent()) {
        send({ kind: 'outcome', id: attempt.id, outcome: 'superseded' }, 5000);
        return;
      }
      if (proceed) {
        outcome = release() ? 'user_proceeded' : 'release_failed';
      } else {
        onWithheld();
        outcome = 'user_cancelled';
      }
    } else {
      // withhold: verify the page has nothing before saying so.
      const verified = onWithheld();
      outcome = verified ? 'withheld' : 'withhold_failed';
      detail = verified ? 'files kept from the page' : 'the files could not be kept from the page';
      if (verified) {
        showMessage(result.message || 'Aegis-DLP blocked this upload.', 'block',
          result.source === 'fallback' ? retry(mechanism, files, ctl, retriesLeft) : null);
      } else {
        showMessage('Aegis-DLP could not stop this upload.', 'warn');
      }
    }
    send({ kind: 'outcome', id: attempt.id, outcome, ...(detail ? { detail } : {}) }, 5000);
  }

  function retry(mechanism, files, ctl, retriesLeft) {
    if (retriesLeft <= 0) return null;
    return () => {
      ctl.rearm();
      runAttempt(mechanism, files, ctl, retriesLeft - 1);
    };
  }

  // ------------------------------------------------------------ file inputs

  function fileInputFrom(event) {
    const t = event.composedPath ? event.composedPath()[0] : event.target;
    return t instanceof HTMLInputElement && t.type === 'file' ? t : null;
  }

  function onInputEvent(event) {
    if (ours.has(event) || !event.isTrusted) return;
    const input = fileInputFrom(event);
    if (!input) return;
    if (event.type === 'change') {
      if (held.has(input)) event.stopImmediatePropagation(); // second half of a held selection
      return;
    }
    if (!gate.enforce) return;
    const files = Array.from(input.files || []);
    if (files.length === 0) return;

    // Withhold now, synchronously, before any page code runs.
    event.stopImmediatePropagation();
    const dt = new DataTransfer();
    for (const f of files) dt.items.add(f);
    input.value = '';
    const id = Symbol('attempt');
    held.set(input, id);

    const release = () => {
      if (held.get(input) !== id) return false; // superseded meanwhile
      held.delete(input);
      try {
        input.files = dt.files;
      } catch {
        return false;
      }
      for (const type of ['input', 'change']) {
        const e = new Event(type, { bubbles: true, composed: type === 'input' });
        ours.add(e);
        input.dispatchEvent(e);
      }
      return input.files.length === files.length;
    };
    const withhold = () => {
      if (held.get(input) === id) held.delete(input);
      // Verified: none of these files is in the input now.
      return !Array.from(input.files || []).some((f) => files.includes(f));
    };
    const ctl = {
      release, withhold,
      isCurrent: () => held.get(input) === id,
      rearm: () => { held.set(input, id); },
    };
    runAttempt('file_input', files, ctl);
  }

  window.addEventListener('input', onInputEvent, true);
  window.addEventListener('change', onInputEvent, true);

  // A form posted while a file is still being checked would go without it:
  // hold the submission and say why.
  window.addEventListener('submit', (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    for (const el of form.querySelectorAll('input[type=file]')) {
      if (held.has(el)) {
        event.preventDefault();
        event.stopImmediatePropagation();
        showMessage('Aegis-DLP is still checking the selected file. Submit again when the check is finished.', 'info');
        return;
      }
    }
  }, true);

  // ------------------------------------------------------ drop and paste

  function interceptTransfer(event, mechanism, transferOf, rebuild) {
    if (ours.has(event) || !event.isTrusted || !gate.enforce) return;
    const transfer = transferOf(event);
    if (!transfer || !transfer.files || transfer.files.length === 0) return;
    const target = event.composedPath ? event.composedPath()[0] : event.target;
    if (mechanism === 'drag_drop' && target instanceof HTMLInputElement && target.type === 'file') return; // handled as a file input
    const files = Array.from(transfer.files);
    // The page's handlers never run, and the DataTransfer can't be read later.
    event.preventDefault();
    event.stopImmediatePropagation();
    const release = () => {
      const dt = new DataTransfer();
      for (const f of files) dt.items.add(f);
      const e = rebuild(event, dt);
      ours.add(e);
      (target && target.isConnected ? target : document.activeElement || document.body).dispatchEvent(e);
      return true;
    };
    // Verified by construction: the event was cancelled before the page saw it.
    runAttempt(mechanism, files, { release, withhold: () => true, isCurrent: () => true, rearm: () => {} });
  }

  window.addEventListener('drop', (e) => interceptTransfer(e, 'drag_drop', (ev) => ev.dataTransfer,
    (ev, dt) => new DragEvent('drop', { bubbles: true, cancelable: true, composed: true, dataTransfer: dt, clientX: ev.clientX, clientY: ev.clientY })), true);
  window.addEventListener('paste', (e) => interceptTransfer(e, 'paste', (ev) => ev.clipboardData,
    (ev, dt) => new ClipboardEvent('paste', { bubbles: true, cancelable: true, composed: true, clipboardData: dt })), true);

  // ------------------------------------------------------------------ UI
  // A closed shadow root: the page can't read or restyle these messages.

  let uiRoot = null;
  function root() {
    if (uiRoot && uiRoot.host.isConnected) return uiRoot;
    const host = document.createElement('aegis-dlp-notice');
    host.style.cssText = 'all: initial; position: fixed; z-index: 2147483647; top: 16px; right: 16px;';
    uiRoot = host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = `
      .box { font: 14px/1.4 system-ui, sans-serif; color: #0f172a; background: #fff; border: 1px solid #cbd5e1; border-left-width: 6px;
             border-radius: 8px; box-shadow: 0 8px 24px rgba(0,0,0,.18); padding: 12px 14px; margin-bottom: 8px; max-width: 380px; }
      .block { border-left-color: #b91c1c; } .warn { border-left-color: #b45309; } .info { border-left-color: #334155; }
      .title { font-weight: 600; margin-bottom: 4px; }
      button { font: inherit; margin: 8px 8px 0 0; padding: 4px 10px; border-radius: 6px; border: 1px solid #94a3b8; background: #f8fafc; cursor: pointer; }
      button.primary { background: #0f172a; color: #fff; border-color: #0f172a; }`;
    uiRoot.appendChild(style);
    (document.documentElement || document).appendChild(host);
    return uiRoot;
  }

  function box(kind, title, text) {
    const div = document.createElement('div');
    div.className = `box ${kind}`;
    div.setAttribute('role', kind === 'block' ? 'alert' : 'status');
    const t = document.createElement('div');
    t.className = 'title';
    t.textContent = title;
    const p = document.createElement('div');
    p.textContent = text;
    div.append(t, p);
    root().appendChild(div);
    return div;
  }

  function showMessage(text, kind, onRetry) {
    const div = box(kind, kind === 'block' ? 'Upload blocked' : kind === 'warn' ? 'Aegis-DLP warning' : 'Aegis-DLP', text);
    if (onRetry) {
      const b = document.createElement('button');
      b.textContent = 'Try again';
      b.onclick = () => { div.remove(); onRetry(); };
      div.appendChild(b);
    }
    const close = document.createElement('button');
    close.textContent = 'Dismiss';
    close.onclick = () => div.remove();
    div.appendChild(close);
    setTimeout(() => div.remove(), 30000);
  }

  function showBusy() {
    let div = null;
    const timer = setTimeout(() => { div = box('info', 'Aegis-DLP', 'Checking the selected file before it is uploaded...'); }, 400);
    return { close: () => { clearTimeout(timer); if (div) div.remove(); } };
  }

  function confirmDialog(text) {
    return new Promise((resolve) => {
      const div = box('warn', 'Aegis-DLP warning', `${text || 'This upload may contain sensitive data.'} Do you want to continue?`);
      const go = document.createElement('button');
      go.textContent = 'Upload anyway';
      const stop = document.createElement('button');
      stop.className = 'primary';
      stop.textContent = 'Cancel upload';
      go.onclick = () => { div.remove(); resolve(true); };
      stop.onclick = () => { div.remove(); resolve(false); };
      div.append(stop, go);
      stop.focus(); // the safe choice is the default for keyboard users
    });
  }
})();
