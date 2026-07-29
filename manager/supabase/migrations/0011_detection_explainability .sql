-- Endpoint DLP - Explainability columns for the ML PII classifier milestone
--
-- Adds the "why was this flagged" signals PiiDetector.BuildMatch already
-- computes (see PiiDetector.cs / PiiClassifierService.cs) but previously
-- discarded after producing a single confidence/risk_score number. None of
-- these are raw matched text -- same masking-only guarantee as
-- masked_value -- just the structural signals the classifier and the
-- fallback heuristic both use to reach their number.
--
-- All columns are nullable: rows reported before this migration (and the
-- clipboard paste-correlation events, which re-report a known match at
-- paste time rather than re-running detection) simply have nulls here,
-- which the console treats as "no explainability data available" rather
-- than an error.
alter table public.detections
  add column if not exists score_source text
    check (score_source is null or score_source in ('ml', 'heuristic_fallback')),
  add column if not exists ml_probability numeric(4, 3)
    check (ml_probability is null or ml_probability between 0 and 1),
  add column if not exists has_checksum boolean,
  add column if not exists checksum_valid boolean,
  add column if not exists positive_keyword_hits int
    check (positive_keyword_hits is null or positive_keyword_hits >= 0),
  add column if not exists negative_keyword_hits int
    check (negative_keyword_hits is null or negative_keyword_hits >= 0);