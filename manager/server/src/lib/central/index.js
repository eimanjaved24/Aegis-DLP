// Central Security Event Processing Engine (lib/central). Phase 1 surface:
// the canonical event model, the per-source normalizers, validation and
// idempotent persistence. Later phases add enrichment, classification,
// correlation and incident decisions behind this same entry point.
module.exports = {
  ...require('./constants'),
  ...require('./util'),
  ...require('./normalizers'),
  ...require('./validation'),
  ...require('./canonicalEventService'),
  ...require('./sync'),
  ...require('./enrichment'),
  ...require('./classification'),
  ...require('./correlation'),
  ...require('./incidentDecision'),
  ...require('./uebaLink'),
};
