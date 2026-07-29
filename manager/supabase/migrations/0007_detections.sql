-- Endpoint DLP - Milestone 7: screen intelligence / PII detections
--
-- First detection-side milestone (as opposed to the policy/enforcement
-- side milestones before it): the agent periodically captures the screen,
-- runs OCR (Tesseract) over it, and scans the extracted text for PII
-- (card numbers, IBANs, national IDs, emails, phone numbers) using the
-- regex + Luhn rule set described in the project doc. A match is reported
-- to POST /api/agents/detections and stored here. This is intentionally
-- separate from `policies`/`policy_acknowledgments`: a policy is something
-- an admin configures and the agent enforces (block/allow), a detection is
-- something the agent *observed* and is reporting -- there's no
-- enable/disable toggle or precedence resolution involved, so it doesn't
-- fit the policies shape.
--
-- Design notes, same spirit as 0006_policies.sql:
--
--   * The agent NEVER sends raw PII to the manager, only a masked preview
--     (e.g. "4111 **** **** 1111") -- masking happens client-side in
--     PiiDetector before the HTTP call is even made. This table is not a
--     place raw sensitive data should ever land, in dev or production.
--   * detection_type is a plain text check constraint, not an enum, same
--     reasoning as policies.type: a future milestone adding e.g.
--     'phishing' or 'camera_lens' is a one-line ALTER.
--   * risk_score is a simple deterministic heuristic per detection_type
--     for now (see PiiDetector.cs), not a trained model output -- the
--     column is intentionally untyped beyond "0-100 int" so a later
--     milestone can swap the scoring source without a schema change.
--   * Like endpoints/policies, detections gets an authenticated +
--     role/MFA-aware read RLS policy so the frontend can read + subscribe
--     to it directly with the anon key. All writes only ever happen
--     through the Express service-role client, from the agent's
--     token-authenticated POST /api/agents/detections call -- mirrors how
--     policy_acknowledgments writes work.

create table if not exists public.detections (
  id              uuid primary key default gen_random_uuid(),
  endpoint_id     uuid not null references public.endpoints (id) on delete cascade,
  detection_type  text not null check (detection_type in ('card_number', 'iban', 'national_id', 'email', 'phone')),
  masked_value    text not null,
  confidence      numeric(3, 2) not null check (confidence between 0 and 1),
  risk_score      int not null check (risk_score between 0 and 100),
  status          text not null default 'open' check (status in ('open', 'acknowledged', 'resolved', 'false_positive')),
  detected_at     timestamptz not null default now()
);

create index if not exists detections_endpoint_idx on public.detections (endpoint_id);
create index if not exists detections_detected_at_idx on public.detections (detected_at desc);

alter table public.detections enable row level security;

drop policy if exists "authenticated users can read detections" on public.detections;

create policy "authenticated users can read detections"
  on public.detections
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: writes go
-- through POST /api/agents/detections (agent token, service role) for
-- inserts, and PATCH /api/detections/:id (admin+, service role) for status
-- changes (acknowledging/resolving an alert from the console).

alter publication supabase_realtime add table public.detections;
