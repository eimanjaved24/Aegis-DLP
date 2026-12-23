-- Explicit table access for the manager (service_role) on the tables created by
-- 0075, 0076, 0077, 0078, 0079, 0080 and 0081. New public tables in Supabase no longer get
-- this automatically. Gives nothing to anon or authenticated. Safe to run twice.
grant select, insert, update, delete on table
  public.canonical_security_events,
  public.canonical_event_rejections,
  public.canonical_sync_state,
  public.endpoint_asset_context,
  public.canonical_event_enrichments,
  public.canonical_event_classifications,
  public.canonical_correlation_groups,
  public.canonical_correlation_evidence,
  public.canonical_correlation_state,
  public.canonical_incident_links,
  public.canonical_incident_groups,
  public.canonical_incident_history,
  public.canonical_ueba_links
to service_role;