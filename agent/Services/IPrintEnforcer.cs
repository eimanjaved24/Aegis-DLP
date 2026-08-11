namespace EndpointDlp.Agent.Services;

// Printing enforcement channel, following the same Block()/Unblock()/
// IsCurrentlyBlocked() shape as IUsbEnforcer. Block() starts the print-job
// watcher (enumerates installed printers, subscribes to spooler change
// notifications on each, and pauses+deletes any job that lands while
// blocked -- picking up newly-installed printers on a periodic rescan,
// see WindowsPrintEnforcer); Unblock() stops watching and lets jobs
// through normally. Block()/Unblock() must be idempotent -- calling
// either when already in that state is a safe no-op.
//
// Limitation (documented in README): detection is notification-driven, so
// there is an inherent race between a job being spooled and this enforcer
// pausing/deleting it -- a small/fast job may partially print before it can
// be stopped. This mirrors the USB replug gap; full pre-spool interception
// would require a port monitor/print processor filter, out of scope for v1.
public interface IPrintEnforcer
{
    PrintEnforcementResult Block();
    PrintEnforcementResult Unblock();
    bool IsCurrentlyBlocked();
}

// Success/Changed separated exactly as in UsbEnforcementResult: Changed=false
// with Success=true means "watcher already in that state, no-op"; Success=false
// always means the action failed and must not be treated as applied. Detail
// is specific and log-facing, not just "ok"/"error".
public record PrintEnforcementResult(bool Success, bool Changed, string Detail);