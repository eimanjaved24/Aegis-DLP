-- ============================================================================
-- 0030: pii_scan_events.content_source -- where the scanned text came from
-- ============================================================================
--
-- Sensitive-data discovery now also scans DOCX, XLSX and PDF files: the
-- agent extracts their text (agent/Services/FileTextExtraction.cs and the
-- DOCX/XLSX/PDF extractors) and runs the SAME detectors over it as for
-- plain-text files. This column records which path a detection came
-- through, so an analyst can tell a card number found in a .txt from one
-- extracted out of a PDF:
--
--   'text' -- the file read as text (txt/csv/log/json), unchanged behavior
--   'docx' / 'xlsx' / 'pdf' -- extracted by that document extractor
--
-- Nothing else about a detection changes: still one row per (collapsed)
-- match, still only the masked value -- extracted document text is never
-- stored or sent.
--
-- Nullable, no default: rows from before this migration and detections
-- from older agents have none. Additive and idempotent.

alter table public.pii_scan_events
  add column if not exists content_source text;

alter table public.pii_scan_events drop constraint if exists pii_scan_events_content_source_check;
alter table public.pii_scan_events add constraint pii_scan_events_content_source_check
  check (content_source is null or content_source in ('text', 'docx', 'xlsx', 'pdf'));
