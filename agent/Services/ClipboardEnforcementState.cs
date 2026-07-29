namespace EndpointDlp.Agent.Services;

// Mirrors IUsbEnforcer's role but for clipboard: PolicyWorker sets
// BlockEnabled on every poll cycle based on whether block_sensitive_clipboard
// is currently enabled for this endpoint (see PolicyWorker.ApplyEffectivePolicies).
// PasteWatcher's hook callback reads it synchronously, on the hook thread,
// on every Ctrl+V -- so this has to be a plain volatile flag, not
// something that does I/O or takes a lock that could ever be held for
// long. There's no OS-level action to fail here (unlike USB Block()/
// Unblock()), it's just an in-memory switch, so there's no
// success/failure result type to report -- setting it always "succeeds".
public class ClipboardEnforcementState
{
    private volatile bool _blockEnabled;

    public bool BlockEnabled
    {
        get => _blockEnabled;
        set => _blockEnabled = value;
    }
}