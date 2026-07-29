namespace EndpointDlp.Agent.Services;

public record PendingSensitiveClip(string DetectionType, string MaskedValue, DateTimeOffset ExpiresAt);

// Bridges the two halves of clipboard monitoring: ClipboardMonitorWorker's
// polling loop sees copies (clipboard sequence number changes), PasteWatcher's
// keyboard hook sees paste keystrokes on its own dedicated thread -- they
// don't share a call stack, so this is the hand-off point between them.
//
// Deliberately singular (one pending clip, not a history/queue): only the
// most recent sensitive copy matters for "where did this get pasted",
// same as how a real clipboard only ever holds one item at a time. A new
// sensitive copy simply replaces whatever was pending.
//
// Registered as a DI singleton (see Program.cs) so both the worker and the
// paste watcher hold the same instance without needing to be wired to each
// other directly.
public class ClipboardSensitivityTracker
{
    private readonly object _lock = new();
    private PendingSensitiveClip? _pending;

    public void SetPending(string detectionType, string maskedValue, TimeSpan validFor)
    {
        lock (_lock)
        {
            _pending = new PendingSensitiveClip(detectionType, maskedValue, DateTimeOffset.UtcNow.Add(validFor));
        }
    }

    // Returns the active pending clip, or null if there isn't one or it
    // has expired. Expiry exists so a sensitive item copied once, hours
    // ago, doesn't keep attaching itself to unrelated paste activity for
    // the rest of the session.
    public PendingSensitiveClip? TryGetActive()
    {
        lock (_lock)
        {
            if (_pending is null || _pending.ExpiresAt < DateTimeOffset.UtcNow)
            {
                return null;
            }

            return _pending;
        }
    }
}
