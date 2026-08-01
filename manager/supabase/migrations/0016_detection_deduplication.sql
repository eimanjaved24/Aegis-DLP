-- Adds the columns the dedup logic in POST /agents/detections needs.
-- Without this, the same on-screen value re-detected on every OCR pass
-- (the reported "alerts for almost every detection" problem) inserts a
-- brand-new row each time -- one real leak becomes dozens of identical
-- open alerts. From here on, a repeat of the same endpoint + type +
-- masked value while the original alert is still 'open' bumps
-- occurrence_count and last_seen_at on the existing row instead of
-- creating a new one. Once an analyst acknowledges/resolves/dismisses
-- it, the next occurrence starts a fresh alert rather than silently
-- reopening a closed one -- see detections.js for the actual merge logic.
alter table public.detections add column if not exists occurrence_count integer not null default 1;

alter table public.detections add column if not exists last_seen_at timestamptz;
update public.detections set last_seen_at = detected_at where last_seen_at is null;
alter table public.detections alter column last_seen_at set not null;
alter table public.detections alter column last_seen_at set default now();

-- Speeds up the dedup lookup (endpoint + type + masked value, open only)
-- that now runs on every incoming detection.
create index if not exists idx_detections_open_dedup
  on public.detections (endpoint_id, detection_type, masked_value, last_seen_at)
  where status = 'open';
