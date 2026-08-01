// Extracted out of routes/detections.js so routes/phishingUrls.js can
// validate context.source against the same list instead of drifting out
// of sync with a second copy.
const CONTEXT_SOURCES = ['screen', 'clipboard_text', 'clipboard_file', 'clipboard_paste', 'clipboard_blocked_paste'];

module.exports = { CONTEXT_SOURCES };
