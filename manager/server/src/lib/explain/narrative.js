// Plain-language explanation of one incident, built from stored records only.
// Deterministic: no model is involved and nothing is guessed. What the records
// do not say is listed under "unknown" instead of being left out silently.
//
// Every statement is a fact: { id, text, ai }.
//   text  what the console shows.
//   ai    the same statement without names, paths, hosts, file names or other
//         free text from a device. Only this version may go to the AI layer;
//         null means the fact is never sent.

const list = (items) => (items.length <= 1 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`);
const words = (v) => String(v).replaceAll('_', ' ');
const quoted = (v, max = 160) => `"${String(v).length > max ? `${String(v).slice(0, max)}…` : v}"`;
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const percent = (v) => `${Math.round(Number(v) * 100)}%`;
const has = (v) => v !== null && v !== undefined && v !== '';
// Codes only: lower-case tokens our own vocabularies use. Anything else is not sent to the AI layer.
const code = (v) => (typeof v === 'string' && /^[a-z0-9_:.-]{1,64}$/i.test(v) ? words(v).replaceAll(':', ' ') : null);

const DETECTION = {
  card_number: 'payment card number', iban: 'IBAN', bank_account: 'bank account number', cnic: 'national ID number (CNIC)', national_id: 'national ID number',
  phone: 'phone number', email: 'e-mail address', passport_number: 'passport number', date_of_birth: 'date of birth',
  custom_regex: 'match for a custom rule', custom_keyword: 'keyword from a custom rule', customer_id: 'customer ID', order_id: 'order ID', address: 'postal address',
};
const detection = (row) => (has(row.detection_type) ? DETECTION[row.detection_type] || words(row.detection_type) : 'sensitive data');

const REASON = {
  blocked_device_rule: "the device is on the policy's block list", allowed_device_rule: "the device is on the policy's allow list",
  blocked_class: 'the policy blocks this class of device', allowed_class: 'the policy allows this class of device',
  blocked_category: 'the policy blocks this category of device', allowed_category: 'the policy allows this category of device',
  unknown_device: 'the device is not known to the policy', unapproved_device: 'the device has not been approved',
  legacy_usbstor_driver: 'USB storage is switched off for the whole computer', default_allow: 'no rule matched, so the default is to allow',
  default_block: 'no rule matched, so the default is to block', legacy_block_all: 'the policy blocks all printing',
  blocked_printer: 'the policy blocks this printer', blocked_user: 'the policy blocks this user', blocked_app: 'the policy blocks this application',
  blocked_destination: 'the policy blocks this destination', blocked_file_category: 'the policy blocks this type of file',
  sensitive_content: 'sensitive content was found', suspicious_content: 'the content looked suspicious',
  unclassified_content: 'the content could not be classified', allowed_printer: 'the policy allows this printer',
  allowed_user: 'the policy allows this user', allowed_app: 'the policy allows this application',
  allowed_destination: 'the policy allows this destination', allowed_file_category: 'the policy allows this type of file',
  file_too_large: 'the file is larger than the policy allows', incomplete_scan: 'the file could not be scanned completely',
  unknown_destination: 'the destination could not be identified', decision_unavailable: 'the agent could not get a decision in time',
  no_policy: 'no policy applied', not_monitored: 'this device is not monitored', screenshot_activity: 'the policy reports screenshots',
  blocking_off: 'the policy watches the clipboard but does not block', handling_log: 'the policy only records this kind of content',
  not_intercepted: 'the paste happened in a way the agent cannot stop', helper_policy: 'the policy blocks this content',
};
const NETWORK_RULE = {
  'NET-BLOCKED-IP': 'the address is on the blocked list', 'NET-BLOCKED-DOMAIN': 'the domain is on the blocked list',
  'NET-THREAT-INTEL': 'the destination is on a threat-intelligence list', 'NET-SUSPICIOUS-PORT': 'the port is one the policy treats as suspicious',
  'NET-SENSITIVE-PROCESS': 'the program is one the policy watches', 'NET-HIGH-RATE': 'connections were opened unusually fast',
  'NET-REPEATED-FAILURE': 'connections failed again and again', 'NET-LARGE-UPLOAD': 'a large amount of data was sent',
  'NET-SENSITIVE-UPLOAD': 'data was sent shortly after sensitive data was handled', 'NET-PROCESS-VOLUME': 'one program moved a large amount of data',
  'NET-REPEATED-HIGH-VOLUME': 'large transfers happened repeatedly', 'NET-LARGE-DOWNLOAD': 'a large amount of data was received',
};
const BROWSER = { edge: 'Microsoft Edge', chrome: 'Google Chrome', firefox: 'Firefox' };
const POLICY_TYPE = {
  block_usb_storage: 'block USB storage', block_file_copy: 'block file copying', block_printing: 'block printing', pii_discovery: 'find sensitive data',
  detect_phishing_url: 'detect phishing', monitor_clipboard: 'monitor the clipboard', block_sensitive_clipboard: 'block pasting sensitive data',
  detect_screen_text: 'detect sensitive text on screen', monitor_printing: 'monitor printing', block_sensitive_printing: 'block sensitive printing',
  monitor_usb_devices: 'monitor USB devices', block_usb_devices: 'block USB devices', monitor_bluetooth_devices: 'monitor Bluetooth devices',
  block_bluetooth_devices: 'remediate Bluetooth devices', monitor_browser_uploads: 'control browser uploads', monitor_network: 'monitor the network',
  monitor_screenshots: 'detect screenshots', block_screenshots: 'suppress screenshots', monitor_webcam: 'detect a phone or camera at the screen',
  email_dlp: 'check outgoing e-mail',
};

// Collects the facts of one explanation and numbers them.
function collector() {
  const x = { what: [], why: [], response: [], unknown: [] };
  let n = 0;
  const add = (section) => (text, ai = text) => { n += 1; x[section].push({ id: `F${n}`, text, ai }); };
  return { x, what: add('what'), why: add('why'), response: add('response'), unknown: add('unknown') };
}

function addScore(c, row, factors) {
  if (has(row.risk_score)) {
    const band = has(row.risk_band) ? ` (${row.risk_band})` : '';
    c.why(`The module scored this event ${row.risk_score} out of 100${band}.`);
  }
  const top = (Array.isArray(factors) ? factors : []).filter((f) => f && Number.isFinite(Number(f.points)) && Number(f.points) !== 0)
    .sort((a, b) => Number(b.points) - Number(a.points)).slice(0, 6);
  for (const f of top) {
    const sign = Number(f.points) > 0 ? '+' : '';
    const label = code(f.code);
    c.why(`${sign}${f.points} points: ${f.description || label || 'factor'}.`, label ? `${sign}${f.points} points: ${label}.` : null);
  }
}
function addReason(c, row) {
  if (!has(row.decision_reason) || row.decision_reason === 'copy') return; // 'copy': nothing was decided
  const known = REASON[row.decision_reason];
  c.why(`Reason for the decision: ${known || words(row.decision_reason)}.`, known || code(row.decision_reason) ? `Reason for the decision: ${known || code(row.decision_reason)}.` : null);
  if (has(row.matched_rule)) c.why(`The rule that matched: ${quoted(row.matched_rule)}.`, null);
}
function addChecksum(c, row) {
  if (row.checksum_valid === true) c.why('The number passes its built-in check digit test, so it is very likely real.');
  else if (row.has_checksum === true) c.why('The number fails its check digit test, so it may only look like a real one.');
  else if (has(row.detection_type) && !row.detection_type.startsWith('custom_')) c.why('No check digit was tested, so the match rests on its shape and the words around it.');
  if (has(row.confidence) && Number.isFinite(Number(row.confidence))) c.why(`The detector's confidence was ${percent(row.confidence)}.`);
}
const MATCH = {
  typosquat: 'The address is spelled almost like a well-known one.', ml: 'A machine-learning model found the address suspicious.',
  email_model: 'A machine-learning model found the text of the e-mail suspicious.',
};
function addPhishing(c, row) {
  if (row.match_type === 'blocklist') c.why(`The address is on a phishing blocklist${has(row.blocklist_source) ? ` (${row.blocklist_source})` : ''}.`, 'The address is on a phishing blocklist.');
  else if (Object.hasOwn(MATCH, row.match_type || '')) c.why(`${MATCH[row.match_type]} It is not on a list of known phishing sites.`);
  if (has(row.matched_brand)) c.why(`The address imitates ${quoted(row.matched_brand)}.`, 'The address imitates a known brand.');
}
function addFindings(c, findings) {
  const items = (Array.isArray(findings) ? findings : [])
    .map((f) => ({ name: f?.category || f?.type || f?.detector, count: Number(f?.count) || 1 })).filter((f) => has(f.name)).slice(0, 6);
  if (!items.length) return;
  const say = (label) => `Found in the content: ${list(items.map((f) => `${label(f.name)} (${f.count})`))}.`;
  c.why(say((n) => DETECTION[n] || words(n)), items.every((f) => code(f.name)) ? say((n) => DETECTION[n] || code(n)) : null);
}

// source -> { headline, user?: { name, sid, basis }, checks }, filling the collector.
const USER_BASIS = {
  process: "the account that ran the program",
  console: 'the person signed in at the computer at the time; that is not proof of who acted',
  reported: 'the account the agent reported for this event',
};
const user = (name, sid, basis) => (has(name) ? { name, sid: sid || null, basis } : null);

const DESCRIBE = {
  pii_discovery(c, row) {
    const d = detection(row);
    c.what(`A file scan found a ${d} in ${has(row.file_name) ? quoted(row.file_name) : 'a file'}${has(row.location_type) ? ` (location: ${words(row.location_type)})` : ''}.`,
      `A file scan found a ${d} in a file${code(row.location_type) ? ` (location: ${code(row.location_type)})` : ''}.`);
    if (has(row.rule_name)) c.what(`It matched the custom rule ${quoted(row.rule_name)}.`, 'It matched a custom rule written by an administrator.');
    addChecksum(c, row); addScore(c, row);
    c.unknown('The scan shows where the data is stored. It does not show that anyone copied or sent it.');
    return { headline: `Sensitive data (${d}) was found in a file on this device.`, user: null,
      checks: ['Confirm with the file owner whether this data belongs in that location.', 'Check who else can open the folder, and move or protect the file if needed.'] };
  },
  clipboard(c, row) {
    const pasted = row.event_type !== 'copy';
    const blocked = row.event_type === 'paste_blocked';
    const verb = blocked ? 'tried to paste' : pasted ? 'pasted' : 'copied';
    const target = row.destination_label || row.destination_process;
    c.what(`Someone ${verb} flagged content${pasted && has(target) ? ` into ${quoted(target)}` : ''}.`, `Someone ${verb} flagged content${pasted ? ' into another program' : ''}.`);
    if (row.finding_kind === 'phishing_url') addPhishing(c, row);
    else if (has(row.detection_type)) { c.why(`The content contains a ${detection(row)}.`); addChecksum(c, row); }
    addFindings(c, row.findings);
    if (has(row.sensitivity)) c.why(`The content was rated ${words(row.sensitivity)}.`);
    addScore(c, row, row.risk_reasons); addReason(c, row);
    if (!pasted) c.unknown('Copying alone does not show where the content went next.');
    return { headline: blocked ? 'A paste of sensitive content was stopped.' : `Sensitive content was ${pasted ? 'pasted' : 'copied to the clipboard'}.`,
      user: user(row.user_name, null, 'reported'),
      checks: ['Ask the user what the content was for.', pasted ? 'Check whether the receiving program is an approved place for this data.' : 'Look for a paste, upload or e-mail shortly after this copy.'] };
  },
  screen_text(c, row) {
    c.what(`Flagged text was visible on screen${has(row.foreground_process) ? ` while ${quoted(row.foreground_process)} was in front` : ''}.`, 'Flagged text was visible on screen.');
    if (row.finding_kind === 'phishing_url') addPhishing(c, row);
    else { c.why(`The text contains a ${detection(row)}.`); addChecksum(c, row); }
    addScore(c, row);
    c.unknown('Seeing data on screen can be normal work. The record does not show that it was copied or photographed.');
    return { headline: 'Sensitive text was seen on the screen.', user: user(row.user_name, null, 'reported'),
      checks: ['Check whether this user needs this data for their work.', 'Look for a screenshot, clipboard or webcam incident at about the same time.'] };
  },
  printing(c, row) {
    c.what(`A print job${has(row.document_name) ? ` (${quoted(row.document_name)})` : ''} was sent to ${has(row.printer_name) ? quoted(row.printer_name) : 'a printer'}${has(row.page_count) ? `, ${plural(row.page_count, 'page')}` : ''}.`,
      `A print job was sent to a printer${has(row.page_count) ? `, ${plural(row.page_count, 'page')}` : ''}.`);
    if (has(row.destination_type)) c.what(`Type of printer: ${words(row.destination_type)}.`, code(row.destination_type) ? `Type of printer: ${code(row.destination_type)}.` : null);
    addFindings(c, row.findings); addScore(c, row, row.risk_reasons); addReason(c, row);
    const leaked = row.possible_leakage === true || row.outcome === 'attempted';
    if (leaked) c.response('The agent tried to stop the job, but some or all pages may have been printed.');
    if (row.inspection_status === 'partially_inspected') c.unknown('Only part of the content was inspected.');
    else if (has(row.inspection_status) && row.inspection_status !== 'inspected') c.unknown(`The content was not inspected (${words(row.inspection_status)}).`);
    return { headline: { blocked: 'A print job was stopped by policy.', attempted: 'A print job should have been stopped, but may have been printed.' }[row.outcome] || 'A flagged document was printed.', user: user(row.user_name, null, 'reported'),
      checks: [leaked ? 'Collect any pages left at the printer.' : 'Ask the user why the document was being printed.', 'Check whether the document is allowed on paper.'] };
  },
  usb(c, row) {
    const kind = has(row.device_class) ? words(row.device_class) : 'USB device';
    c.what(`A USB device${has(row.friendly_name) ? ` ${quoted(row.friendly_name)}` : ''} of type ${kind} was ${row.event_type === 'connected' ? 'connected' : words(row.event_type)}.`,
      `A USB device of type ${code(row.device_class) || 'unknown'} was ${row.event_type === 'connected' ? 'connected' : code(row.event_type) || 'seen'}.`);
    addReason(c, row); addScore(c, row);
    if (row.essential === true) c.why('Windows needs this device (for example a keyboard or the system disk), so the agent will not disable it.');
    if (row.mount_prevention === 'disabled_after_arrival_volume_may_have_mounted_briefly') c.response('The drive may have been usable for a moment before it was disabled.');
    c.unknown('This record shows the device, not which files were copied to it.');
    return { headline: `A USB device (${kind}) ${USB_OUTCOME[row.enforcement_status] || 'triggered a policy'}.`, user: user(row.attributed_user_name, row.attributed_user_sid, 'console'),
      checks: ['Find out who owns the device and whether it is approved.', 'Check File activity for files copied to a USB location at about this time.'] };
  },
  bluetooth(c, row) {
    c.what(`A Bluetooth device${has(row.name) ? ` ${quoted(row.name)}` : ''} was ${words(row.event_type)}.`, `A Bluetooth device was ${code(row.event_type) || 'seen'}.`);
    const cats = (Array.isArray(row.categories) ? row.categories : []).slice(0, 6);
    if (cats.length) c.what(`It offers: ${list(cats.map(words))}.`, cats.every(code) ? `It offers: ${list(cats.map(code))}.` : null);
    addReason(c, row); addScore(c, row, row.risk_factors);
    if (row.seen_before === false) c.why('This device had not been seen on this computer before.');
    c.unknown('Bluetooth records do not show whether files were sent.');
    return { headline: 'A Bluetooth device triggered a policy.', user: null,
      checks: ['Ask who paired the device and whether it is approved.', 'If it can transfer files, check for sensitive file activity after it was paired.'] };
  },
  browser_upload(c, row) {
    const dest = row.destination_host || row.corroborating_domain;
    c.what(`${has(row.selected_file_name) ? quoted(row.selected_file_name) : 'A file'} was chosen for upload in ${BROWSER[row.browser_family] || row.browser_process_name || 'a browser'}${has(dest) ? ` to ${quoted(dest)}` : ''}.`,
      'A file was chosen for upload in a browser.');
    if (has(row.destination_category)) c.what(`Type of destination: ${words(row.destination_category)}.`, code(row.destination_category) ? `Type of destination: ${code(row.destination_category)}.` : null);
    if (has(row.classification)) c.why(`The file was rated ${words(row.classification)}.`);
    addFindings(c, row.pii_findings);
    if (row.extension_mismatch === true) c.why('The file extension does not match what the file really is.');
    addScore(c, row, row.risk_factors); addReason(c, row);
    if (!has(dest)) c.unknown('The destination is not known.');
    else if ((has(row.destination_confidence) && row.destination_confidence !== 'high') || !has(row.destination_host)) c.unknown('The destination is inferred from the page that was open, so it may be wrong.');
    if (row.outcome_verified !== true) c.unknown('The record does not confirm whether the upload finished.');
    return { headline: 'A file was chosen for upload to a website.', user: user(row.user_name, row.user_sid, 'process'),
      checks: ['Check whether this website is approved for company files.', 'Ask the user whether the upload was finished, and have the file removed if it should not be there.'] };
  },
  phishing_url(c, row) {
    c.what(`A browser${has(row.browser_process_name) ? ` (${row.browser_process_name})` : ''} opened a page on ${has(row.host) ? quoted(row.host) : 'a suspicious site'}.`, 'A browser opened a page on a suspicious site.');
    addPhishing(c, row);
    if (has(row.ml_score)) c.why(`The phishing model rated the address ${percent(row.ml_score)} likely to be phishing.`);
    addScore(c, row);
    c.unknown('The record does not show whether the user typed a password or downloaded anything.');
    return { headline: 'A page that looks like phishing was opened.', user: user(row.user_name, row.user_sid, 'process'),
      checks: ['Ask the user whether they entered a password or other details.', 'If they did, reset that password and sign out their sessions.'] };
  },
  email_dlp(c, row) {
    const gmail = row.channel === 'gmail_web';
    const to = Array.isArray(row.untrusted_domains) ? row.untrusted_domains : [];
    const what = gmail ? 'A Gmail message' : 'An outgoing e-mail';
    c.what(`${what} was addressed to ${to.length ? `${list(to.slice(0, 3).map((d) => quoted(d)))}${to.length > 3 ? ` and ${plural(to.length - 3, 'more domain')}` : ''}` : 'another organisation'}.`,
      `${what} was addressed to ${plural(to.length || 1, 'domain')} outside the organisation.`);
    if (Number(row.attachment_count) > 0) c.what(`It had ${plural(Number(row.attachment_count), 'attachment')}.`);
    const types = (Array.isArray(row.detection_types) ? row.detection_types : []).map(words);
    if (types.length) c.why(`The message contained sensitive data: ${list(types)} (${plural(Number(row.finding_count) || types.length, 'finding')}).`);
    c.why('The policy does not list the recipient as trusted.');
    c.unknown('The subject, the text and the full addresses are not stored, so they cannot be shown.');
    return { headline: 'Sensitive data was found in an e-mail to an untrusted recipient.', user: user(row.user_name, row.user_sid, 'process'),
      checks: ['Ask the user why this data was being sent.', 'If the recipient is a real partner, consider adding the domain to the trusted list.'] };
  },
  phishing_email(c, row) {
    c.what(`An e-mail${has(row.email_sender_domain) ? ` from ${quoted(row.email_sender_domain)}` : ''}${has(row.email_subject) ? ` with the subject ${quoted(row.email_subject)}` : ''} was checked.`, 'An e-mail was checked.');
    if (Number(row.email_url_count) > 0) c.what(`It contains ${plural(Number(row.email_url_count), 'link')}.`);
    addPhishing(c, row);
    if (has(row.email_model_score)) c.why(`The e-mail model rated it ${percent(row.email_model_score)} likely to be phishing.`);
    addScore(c, row);
    c.unknown('The record does not show whether the recipient opened a link or replied.');
    return { headline: 'An e-mail that looks like phishing was found.', user: null,
      checks: ['Ask the recipient whether they opened a link or replied.', 'Search for the same sender in other mailboxes and block it if needed.'] };
  },
  screenshot(c, row) {
    const app = row.app_name || row.process_name;
    c.what(`Screenshot activity was detected: ${words(row.event_type)}${has(app) ? ` by ${quoted(app)}` : ''}.`, `Screenshot activity was detected: ${code(row.event_type) || 'screenshot'}.`);
    const signals = (Array.isArray(row.signals) ? row.signals : []).slice(0, 6);
    if (signals.length) c.why(`Signals seen together: ${list(signals.map((s) => words(s).replaceAll(':', ' ')))}.`, signals.every(code) && !signals.some((s) => s.startsWith('rule:')) ? `Signals seen together: ${list(signals.map(code))}.` : null);
    if (has(row.confidence)) c.why(`Detection confidence: ${words(row.confidence)}.`);
    const cats = Array.isArray(row.sensitive_categories) ? row.sensitive_categories : [];
    if (cats.length) c.why(`The screen was classified as showing ${list(cats.map(words))} data.`);
    else if (row.sensitive_status !== 'none_found') c.unknown('What was on the screen is not known, because its content was not classified.');
    addReason(c, row);
    return { headline: 'A screenshot was taken or attempted.', user: user(row.user_name, null, 'reported'),
      checks: ['Ask the user what the screenshot was for.', 'Look for a paste, upload or e-mail shortly afterwards.'] };
  },
  webcam(c, row, found) {
    const thing = row.detection_class === 'camera' ? 'camera' : 'phone';
    c.what(`The webcam saw a ${thing} in front of the screen.`);
    if (found.related > 1) c.what(`It was reported ${found.related} times in this incident.`);
    if (has(row.confidence)) c.why(`The detection model was ${percent(row.confidence)} confident.`);
    c.why(`A ${thing} pointed at the screen can photograph data without leaving any trace on the computer.`);
    c.unknown('No picture is stored. The record does not show that a photo was taken, or who held the device.');
    return { headline: `A ${thing} was seen in front of the screen.`, user: user(row.user_name, row.user_sid, 'console'),
      checks: ['Check what was open on the screen at that time.', 'Speak to the user before drawing a conclusion; answering a call looks the same.'] };
  },
  network(c, row, found) {
    if (found.table === 'network_anomalies') {
      c.what(`This device behaved unusually on ${String(row.day instanceof Date ? row.day.toISOString() : row.day).slice(0, 10)}: ${words(row.metric)}.`, `This device's network behaviour was unusual: ${code(row.metric) || 'one measure'}.`);
      if (has(row.observed_value) && has(row.baseline_mean)) c.why(`It measured ${Math.round(row.observed_value)}, while its own normal is about ${Math.round(row.baseline_mean)}.`);
      if (has(row.sample_count)) c.why(`The normal value comes from ${plural(Number(row.sample_count), 'earlier day')}.`);
      c.unknown('Unusual is not the same as malicious. The record does not say what caused the change.');
      return { headline: 'This device used the network in an unusual way.', user: null,
        checks: ['Check which programs used the network on that day.', 'Ask whether a planned task, such as a backup or an update, explains it.'] };
    }
    const target = row.dns_query_name || row.remote_domain || (has(row.remote_ip) ? String(row.remote_ip).replace(/\/(32|128)$/, '') : null);
    c.what(`${has(row.process_name) ? quoted(row.process_name) : 'A program'} ${row.event_type === 'dns_query' ? 'looked up' : 'connected to'} ${has(target) ? quoted(target) : 'a remote address'}${has(row.remote_port) ? ` on port ${row.remote_port}` : ''}.`,
      `A program ${row.event_type === 'dns_query' ? 'looked up' : 'connected to'} a remote address${has(row.remote_port) ? ` on port ${row.remote_port}` : ''}.`);
    for (const d of (Array.isArray(row.detections) ? row.detections : []).slice(0, 6)) {
      const known = NETWORK_RULE[d?.rule_id];
      if (known || d?.rule_id) c.why(`Rule ${d.rule_id}: ${known || 'matched'}.`, known ? `Rule matched: ${known}.` : null);
    }
    addScore(c, row, row.risk_factors);
    c.unknown('This is a rule match, not proof that the device is compromised. The content of the traffic is not recorded.');
    return { headline: 'A network connection matched a detection rule.', user: row.process_user_status === 'resolved' ? user(row.process_user, null, 'process') : null,
      checks: ['Check whether the program and the destination are expected on this device.', 'If they are not, isolate the device from the network and scan it.'] };
  },
};

const ACTION = {
  blocked: 'The action was blocked.',
  logged: 'The event was recorded. The incident does not show that anything was stopped.',
  allowed: 'The action was allowed and recorded.',
};
const ENFORCEMENT = {
  disabled_confirmed: 'The agent disabled the device and confirmed it.', already_disabled: 'The device was already disabled.',
  disable_unconfirmed: 'The agent tried to disable the device but could not confirm that it worked.',
  disable_failed: 'The agent tried to disable the device and failed, so it may still be usable.',
  protected_essential: 'The agent left the device on because Windows needs it.', unsupported: 'This kind of enforcement is not supported here.',
  legacy_not_covered: 'The USB storage block does not cover this type of drive.', remediated_confirmed: 'The agent disconnected the device and confirmed it.',
  already_remediated: 'The device had already been disconnected.', remediation_unverified: 'The agent tried to disconnect the device but could not confirm it.',
  remediation_failed: 'The agent tried to disconnect the device and failed.', remediation_unsupported: 'Windows does not let the agent disconnect this device.',
  protected_input: 'The agent left the device on because it is a keyboard or mouse.', confirmed: 'The agent removed the image from the clipboard and confirmed it.',
  unverified: 'The agent tried to stop it but could not confirm the result.', failed: 'The agent tried to stop it and failed.',
  blocked: 'The browser extension blocked the upload.', block_not_supported: 'The policy asks to block this, but it could only be recorded.',
  warned_cancelled: 'The user was warned and cancelled.', warned_proceeded: 'The user was warned and continued.', enforcement_failed: 'The agent tried to stop it and failed.',
  monitor_only: 'The policy only monitors, so nothing was stopped.', not_enforced: 'Nothing was enforced.', warned_notified: 'The user was warned.',
  fallback_blocked: 'The upload was blocked because no decision was available in time.', legacy_driver_disabled: 'USB storage is switched off on this computer, so the drive cannot be used.',
  restored: 'The device was switched on again.', restore_failed: 'The agent tried to switch the device on again and failed.',
  backoff: 'The device kept coming back, so the agent paused before trying again.',
};

const USB_OUTCOME = {
  disabled_confirmed: 'was blocked', already_disabled: 'was blocked', legacy_driver_disabled: 'was blocked',
  disable_failed: 'could not be blocked and may still work', disable_unconfirmed: 'may not have been blocked',
};

function whoFacts(who, context) {
  // Statements about the person and the device, for the console and (without names) for the AI layer.
  const facts = [];
  const add = (text, ai = text, about = 'user') => facts.push({ text, ai, about });
  for (const p of who) {
    add(`User: ${p.name} (${p.basis}).`, `A user is named; basis: ${p.basis}.`);
    const d = p.directory;
    if (d.status === 'found') {
      const role = [d.profile.title, d.profile.department && `department ${d.profile.department}`].filter(Boolean).join(', ');
      if (role) add(`Role in the directory: ${role}.`);
      if (d.profile.privileged) add('The account is in an administrator group, so a misuse of it would have more impact.');
      if (d.profile.disabled) add('The account is disabled in the directory, so activity under it is unexpected.');
    }
    if (p.risk_level) add(`Behaviour risk of this user (UEBA): ${p.risk_level}.`);
  }
  if (context.criticality) add(`An administrator marked this device as ${context.criticality} importance.`, undefined, 'device');
  if (context.recent > 0) add(`${plural(context.recent, 'other incident')} of the same kind on this device in the 7 days before.`, undefined, 'device');
  return facts;
}

// incident: the incidents row. found: evidence.findEvidence() result or null.
// Returns { headline, what, why, response, unknown, checks, subject }.
function describeIncident(incident, found, policy) {
  const c = collector();
  let d;
  if (found && Object.hasOwn(DESCRIBE, incident.source)) {
    d = DESCRIBE[incident.source](c, found.row, found);
    if (found.sameMoment > 1) c.unknown(`${found.sameMoment} records share this exact moment, so the details may come from a very similar record.`);
  } else {
    c.what(incident.summary, null);
    c.unknown('The detailed record behind this incident was not found, so only its summary can be explained. It may have been removed by data retention.',
      'The detailed record behind this incident was not found.');
    d = { headline: 'This incident was raised by a monitoring module.', user: null, checks: ['Open the activity page of this module and look at the time of the incident.'] };
  }
  if (policy) c.why(`Policy ${quoted(policy.name)} was active (${POLICY_TYPE[policy.type] || words(policy.type)}).`, `The active policy: ${POLICY_TYPE[policy.type] || code(policy.type) || 'other'}.`);
  if (!c.x.why.length && found) c.unknown('The record does not store the reason for this decision.');
  const details = c.x.response.splice(0); // the action itself is stated first
  if (ACTION[incident.action_taken]) c.response(ACTION[incident.action_taken]);
  const row = found?.row;
  const enforcement = row && (row.enforcement_status || (row.enforcement_result === 'failed' ? 'enforcement_failed' : null));
  if (enforcement && Object.hasOwn(ENFORCEMENT, enforcement)) c.response(ENFORCEMENT[enforcement]);
  if (row?.would_block === true) c.response('The policy only monitors. In blocking mode it would have blocked this.');
  c.x.response.push(...details);
  if (d.user) d.user = { ...d.user, basis: USER_BASIS[d.user.basis] };
  else c.unknown('No user is recorded for this event.');
  return { ...c.x, headline: d.headline, checks: d.checks, users: d.user ? [d.user] : [] };
}

const ATTRIBUTION = {
  confirmed: 'Windows confirmed this account', inferred: 'the most likely person, not confirmed',
};

// d: canonical_soc_incident() result. Our own rules wrote its titles, summaries
// and score details; they contain no names, hosts or paths.
function describeCorrelated(incident, d) {
  const c = collector();
  c.what(`${plural(d.groups.length, 'pattern')} linked events from different sources on this device.`);
  for (const g of d.groups.slice(0, 5)) {
    c.what(`${g.title}: ${g.summary}`);
    const reasons = (g.score?.breakdown || []).filter((b) => b.points).slice(0, 5).map((b) => `${b.detail} (${b.points > 0 ? '+' : ''}${b.points})`);
    if (reasons.length) c.why(`${g.title}: the link scored ${g.confidence_score} out of 100 (${g.strength}): ${list(reasons)}.`);
    for (const l of (g.score?.limits || []).slice(0, 3)) c.unknown(`${g.title}: confidence ${l}.`);
  }
  const level = d.severity?.level;
  const reasons = (d.severity?.reasons || []).filter((x) => x.detail && x.factor !== 'result').slice(0, 5);
  for (const x of reasons) c.why(`Severity: ${x.detail}.`);
  // Reasons are those of the latest pattern; the severity can come from an earlier one.
  if (level && reasons.length && reasons.at(-1).severity !== level) c.why(`Severity: another pattern raised it to ${level}, and it never goes down once raised.`);
  c.response('A correlated incident only links records. Each source shows what it blocked or allowed in its own incident.');
  const users = (d.context?.users || []).filter((u) => ATTRIBUTION[u.attribution]).slice(0, 3)
    .map((u) => ({ name: u.user_id, sid: null, basis: ATTRIBUTION[u.attribution] }));
  if (!users.length) c.unknown('No event in this incident names a user.');
  return {
    ...c.x, users,
    headline: `Several events on this device fit together${level ? ` and were rated ${level} severity` : ''}.`,
    checks: ['Read the evidence timeline from top to bottom and check that the steps belong together.', 'Speak to the user before drawing a conclusion.'],
  };
}

module.exports = { describeIncident, describeCorrelated, whoFacts, DESCRIBE };
