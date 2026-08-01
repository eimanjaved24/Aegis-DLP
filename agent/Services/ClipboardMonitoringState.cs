namespace EndpointDlp.Agent.Services;

// Mirrors ClipboardEnforcementState's role but for whether
// ClipboardMonitorWorker is allowed to read clipboard content at all.
// PolicyWorker sets MonitoringEnabled on every poll cycle based on
// monitor_clipboard OR block_sensitive_clipboard being enabled for this
// endpoint (see PolicyWorker.ApplyEffectivePolicies) -- OR, not just
// monitor_clipboard alone, because block_sensitive_clipboard's blocking
// has a hard runtime dependency on the monitoring loop: PasteWatcher only
// ever suppresses a paste for an item ClipboardSensitivityTracker already
// knows is pending, and the monitoring loop below is the only thing that
// ever calls SetPending. Gating monitoring strictly independently of
// blocking would let an admin enable block_sensitive_clipboard, see it
// show as synced, and have it silently never block anything.
//
// ClipboardMonitorWorker reads this at the top of every scan cycle,
// before touching NativeClipboard at all -- not just before reporting a
// match, so "monitoring off" means no clipboard content is read, not
// merely that nothing gets sent to the manager.
public class ClipboardMonitoringState
{
    private volatile bool _monitoringEnabled;

    public bool MonitoringEnabled
    {
        get => _monitoringEnabled;
        set => _monitoringEnabled = value;
    }
}
