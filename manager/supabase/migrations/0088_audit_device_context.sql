-- 0088: audit action for a device's recorded criticality, owner and department.
-- Restates audit_logs_action_check (last: 0053) with one more action,
-- 'endpoint.context_update'. Nothing else changes.
--
-- Rollback: restate the constraint from 0053. Rows with the new action must be
-- kept (the audit log is append-only, 0073), so add it back as NOT VALID.
alter table public.audit_logs drop constraint if exists audit_logs_action_check;
alter table public.audit_logs add constraint audit_logs_action_check check (action in (
  'endpoint.rename', 'endpoint.remove', 'group.create', 'group.rename', 'group.remove',
  'policy.create', 'policy.update', 'policy.delete', 'user.role_change',
  'enrollment_code.generate', 'incident.update', 'alert.acknowledge',
  'ueba.working_hours_set', 'ueba.working_hours_delete',
  'ueba.alert_acknowledge', 'ueba.alert_resolve', 'ueba.alert_dismiss', 'ueba.alert_reopen',
  'endpoint.context_update'
));
