const express = require('express');
const { authenticateAgent } = require('./agents');
const { upsertDetection } = require('../lib/detectionIngest');
const { CONTEXT_SOURCES } = require('../lib/detectionConstants');

const router = express.Router();

const PHISHING_SERVICE_URL = process.env.PHISHING_SERVICE_URL || 'http://localhost:8001';
const PHISHING_SERVICE_TOKEN = process.env.PHISHING_SERVICE_TOKEN;

// POST /api/agents/phishing/url-scan
// Requires "Authorization: Bearer <token>", same agent-token pattern as
// POST /agents/detections. Unlike that route, the agent here is NOT
// scoring anything itself -- it's just forwarding a candidate URL it saw
// on-screen or on the clipboard (see PiiDetector.cs's OCR/clipboard
// scan). Classification happens here, server-side, by calling out to
// phishing-service (ml-models/phishing wrapped in a small FastAPI app --
// see phishing-service/app.py) since the model is a Python/scikit-learn
// artifact the Node backend can't load in-process.
//
// Deliberately does NOT create a detection row when the URL is
// classified as not-phishing. Every URL a user visits would otherwise
// hit this endpoint and -- unlike the PII detector, where a regex match
// existing at all already means "found something sensitive" -- most
// legitimate browsing is going to score as benign here. Persisting every
// benign verdict as a "detection" would recreate the exact alert-noise
// problem 0016_detection_deduplication.sql was built to fix, just one
// layer up.
router.post('/agents/phishing/url-scan', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { url, context } = req.body || {};

  if (!url || typeof url !== 'string' || !url.trim()) {
    return res.status(400).json({ error: 'url is required' });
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
    // Fails closed rather than silently calling the service with no
    // token (which would just get a 401 back anyway) or, worse, some
    // future refactor accidentally skipping the auth header entirely.
    console.error('[phishingUrls] PHISHING_SERVICE_TOKEN is not set');
    return res.status(500).json({ error: 'internal error' });
  }

  let verdict;
  try {
    const upstream = await fetch(`${PHISHING_SERVICE_URL}/predict/url`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Internal-Token': PHISHING_SERVICE_TOKEN,
      },
      body: JSON.stringify({ url }),
    });

    if (!upstream.ok) {
      console.error('[phishingUrls] phishing-service returned', upstream.status);
      return res.status(502).json({ error: 'phishing classification service unavailable' });
    }
    verdict = await upstream.json();
  } catch (fetchError) {
    console.error('[phishingUrls] phishing-service call failed:', fetchError.message);
    return res.status(502).json({ error: 'phishing classification service unavailable' });
  }

  const { is_phishing: isPhishing, confidence } = verdict || {};
  if (typeof isPhishing !== 'boolean' || typeof confidence !== 'number') {
    console.error('[phishingUrls] unexpected phishing-service response shape:', verdict);
    return res.status(502).json({ error: 'phishing classification service returned an unexpected response' });
  }

  if (!isPhishing) {
    return res.status(200).json({ ok: true, is_phishing: false, confidence });
  }

  const { detectionId, deduplicated, error } = await upsertDetection({
    endpointId: endpoint.id,
    detectionType: 'phishing_url',
    // Unmasked, deliberately -- see the DETECTION_TYPES comment in
    // detections.js. An analyst needs to see the actual URL to
    // investigate or block it; masking it the way a card number gets
    // masked would make the alert useless.
    maskedValue: url,
    confidence,
    riskScore: Math.round(confidence * 100),
    context,
    scoreSource: 'ml',
    mlProbability: confidence,
  });

  if (error) {
    console.error('[phishingUrls] upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json({ ok: true, is_phishing: true, confidence, detection_id: detectionId, deduplicated });
});

module.exports = router;
