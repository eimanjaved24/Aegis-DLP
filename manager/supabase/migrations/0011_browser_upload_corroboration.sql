-- Endpoint DLP - Milestone 9 follow-up: destination-domain corroboration
-- for browser upload detection (see agent/Services/BrowserAddressBarReader.cs
-- and the root README's "8. Browser upload detection" section, "High"
-- confidence tier).
--
-- NOTE: this corroboration signal originally came from
-- agent/Services/DnsQueryMonitor.cs (ETW-based DNS query correlation) and
-- was later replaced with BrowserAddressBarReader.cs (reads the browser's
-- address bar via UI Automation instead) -- see that class's header for
-- why. The column itself, its meaning ("a destination host that
-- corroborated this detection into confidence=high"), and this migration
-- did not need to change for that swap.
--
-- Design notes:
--   * corroborating_domain is nullable and, in practice, only ever set
--     together with confidence = 'high' (see
--     BrowserUploadDetector.OnDetection) -- but this is NOT enforced with a
--     check constraint tying the two together, same reasoning as
--     selected_file_path/selected_file_name/selected_file_extension being
--     nullable-together in migration 0010 rather than constrained: the
--     agent is the only writer (service-role client, API-token
--     authenticated), and a future signal could plausibly want to attach a
--     domain at a lower confidence tier without a schema change.
--   * This is the host as actually read at corroboration time (see
--     BrowserAddressBarReader.TryExtractHost), not the
--     UploadDomainMatchlist entry it matched, so a reviewer can see exactly
--     what was observed (e.g. "content.drive.google.com", not just
--     "drive.google.com").
--   * No new index: browser_upload_events is already indexed on
--     (endpoint_id, occurred_at) and confidence (migration 0010), and the
--     admin console's only current filter surface is those two plus a date
--     range (see routes/browserUploadEvents.js) -- add one here if/when a
--     "filter by destination domain" filter is actually built.

alter table public.browser_upload_events
  add column if not exists corroborating_domain text;

comment on column public.browser_upload_events.corroborating_domain is
  'Destination host (as read from the browser''s address bar at the moment of detection) that corroborated this detection into confidence=high -- see agent/Services/BrowserAddressBarReader.cs. Null for uncorroborated (medium-confidence) events.';