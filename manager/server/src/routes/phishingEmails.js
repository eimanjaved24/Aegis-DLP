const express = require('express');
const { authenticateAgent } = require('./agents');
const { upsertDetection } = require('../lib/detectionIngest');
const { CONTEXT_SOURCES } = require('../lib/detectionConstants');

const router = express.Router();

const PHISHING_SERVICE_URL = process.env.PHISHING_SERVICE_URL || 'http://localhost:8001';
const PHISHING_SERVICE_TOKEN = process.env.PHISHING_SERVICE_TOKEN;

// POST /api/agents/phishing/email-scan
// Same shape as POST /agents/phishing/url-scan (see phishingUrls.js) --
// same auth pattern, same "server does the classifying, agent just
// forwards a candidate" division of labor, same reason for calling out
// to phishing-service instead of scoring in-process (the model is a
// Python/scikit-learn artifact, see phishing-service/app.py).
//
// The agent has no real mail-client integration today -- subject/body/
// sender here are a best-effort extraction from OCR'd screen text (see
// EmailContentExtractor.cs), not a clean read from an actual email
// object. This is an interim source until the team's separate EmailDLP
// module (reading real email content directly) is ready to feed this
// same endpoint instead.
//
// Deliberately does NOT create a detection row when classified as
// not-phishing, same reasoning as url-scan: most legitimate email a user
// has open on screen would otherwise generate a "detection" and recreate
// the alert-noise problem 0016_detection_deduplication.sql fixed.
router.post('/agents/phishing/email-scan', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { subject, body, sender, urls, context } = req.body || {};

  const hasSubject = typeof subject === 'string' && subject.trim();
  const hasBody = typeof body === 'string' && body.trim();
  if (!hasSubject && !hasBody) {
    return res.status(400).json({ error: 'subject or body is required' });
  }
  if (sender !== undefined && sender !== null && typeof sender !== 'string') {
    return res.status(400).json({ error: 'sender must be a string' });
  }
  if (urls !== undefined && urls !== null && (typeof urls !== 'number' || urls < 0)) {
    return res.status(400).json({ error: 'urls must be a non-negative number' });
  }
  if (context !== undefined && context !== null) {
    if (typeof context !== 'object' || Array.isArray(context)) {
      return res.status(400).json({ error: 'context must be an object' });
    }
    if (!CONTEXT_SOURCES.includes(context.source)) {
      return res.status(400).json({ error: `context.source must be one of: ${CONTEXT_SOURCES.join(', ')}` });
    }
  }

  if (!PHISHING_SERVICE_TOKEN) {
    // Fails closed, same reasoning as url-scan -- see that route's comment.
    console.error('[phishingEmails] PHISHING_SERVICE_TOKEN is not set');
    return res.status(500).json({ error: 'internal error' });
  }

  let verdict;
  try {
    const upstream = await fetch(`${PHISHING_SERVICE_URL}/predict/email`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Internal-Token': PHISHING_SERVICE_TOKEN,
      },
      body: JSON.stringify({
        subject: subject || '',
        body: body || '',
        sender: sender || '',
        urls: urls || 0,
      }),
    });

    if (!upstream.ok) {
      console.error('[phishingEmails] phishing-service returned', upstream.status);
      return res.status(502).json({ error: 'phishing classification service unavailable' });
    }
    verdict = await upstream.json();
  } catch (fetchError) {
    console.error('[phishingEmails] phishing-service call failed:', fetchError.message);
    return res.status(502).json({ error: 'phishing classification service unavailable' });
  }

  const { is_phishing: isPhishing, confidence } = verdict || {};
  if (typeof isPhishing !== 'boolean' || typeof confidence !== 'number') {
    console.error('[phishingEmails] unexpected phishing-service response shape:', verdict);
    return res.status(502).json({ error: 'phishing classification service returned an unexpected response' });
  }

  if (!isPhishing) {
    return res.status(200).json({ ok: true, is_phishing: false, confidence });
  }

  // Unmasked sender/subject, same reasoning as url-scan's unmasked URL --
  // an analyst needs to see which email this actually was to investigate
  // it. Body is deliberately left out of maskedValue: it can be long and
  // isn't needed to identify the alert, unlike a URL or a card number
  // where the value itself IS the thing being flagged.
  const maskedValue = `${sender || 'unknown sender'} | Subject: ${subject || '(no subject)'}`;

  const { detectionId, deduplicated, error } = await upsertDetection({
    endpointId: endpoint.id,
    detectionType: 'phishing_email',
    maskedValue,
    confidence,
    riskScore: Math.round(confidence * 100),
    context,
    scoreSource: 'ml',
    mlProbability: confidence,
  });

  if (error) {
    console.error('[phishingEmails] upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json({ ok: true, is_phishing: true, confidence, detection_id: detectionId, deduplicated });
});

module.exports = router;