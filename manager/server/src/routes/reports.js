const express = require('express');
const { requireAuth, requireRole } = require('../middleware/auth');
const { REPORT_TYPES, runReport } = require('../lib/reportQueries');
const { exportReport } = require('../lib/reportExport');

const router = express.Router();

const REPORT_ROLES = ['admin', 'auditor', 'super_admin']; // "admin+/auditor+" per spec
const VALID_FORMATS = new Set(['csv', 'pdf', 'xlsx']);

router.use(requireAuth);

// GET /api/reports/:type?from=<ISO date>&to=<ISO date>
// Defaults to the trailing 7 days when from/to are omitted -- see
// resolveRange() in reportQueries.js. Callers pick the "daily/weekly/
// monthly" cadence by choosing the range, rather than there being three
// separate summary report types.
router.get('/reports/:type', requireRole(REPORT_ROLES), async (req, res) => {
  const { type } = req.params;
  if (!REPORT_TYPES.includes(type)) {
    return res.status(400).json({ error: `type must be one of: ${REPORT_TYPES.join(', ')}` });
  }

  try {
    const report = await runReport(type, { from: req.query.from, to: req.query.to });
    return res.json(report);
  } catch (err) {
    if (err.status) {
      return res.status(err.status).json({ error: err.message });
    }
    console.error(`[reports] ${type} failed:`, err.message);
    return res.status(500).json({ error: 'internal error' });
  }
});

// GET /api/reports/:type/export?format=csv|pdf|xlsx&from=...&to=...
// Runs the exact same aggregation as the JSON route above (same
// runReport call) so the numbers in an export can never drift from what
// the Reports page showed on screen -- only the serialization differs.
router.get('/reports/:type/export', requireRole(REPORT_ROLES), async (req, res) => {
  const { type } = req.params;
  const { format } = req.query;

  if (!REPORT_TYPES.includes(type)) {
    return res.status(400).json({ error: `type must be one of: ${REPORT_TYPES.join(', ')}` });
  }
  if (!VALID_FORMATS.has(format)) {
    return res.status(400).json({ error: `format must be one of: ${[...VALID_FORMATS].join(', ')}` });
  }

  try {
    const report = await runReport(type, { from: req.query.from, to: req.query.to });
    report.exportedBy = req.user.email;
    const { buffer, contentType } = await exportReport(report, format);

    const datePart = report.range.from.slice(0, 10);
    const filename = `${type}-report-${datePart}.${format}`;

    res.setHeader('Content-Type', contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    return res.send(buffer);
  } catch (err) {
    if (err.status) {
      return res.status(err.status).json({ error: err.message });
    }
    console.error(`[reports] export ${type}.${format} failed:`, err.message);
    return res.status(500).json({ error: 'internal error' });
  }
});

module.exports = router;
