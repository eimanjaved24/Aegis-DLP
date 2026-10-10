using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// The two clipboard policy switches, resolved together into one immutable
// value so a reader can never observe monitor_clipboard from one policy
// set and block_sensitive_clipboard from the next.
//
// block_sensitive_clipboard depends on monitoring: a paste can only be
// suppressed for clipboard content that monitoring has already scanned
// and found sensitive (see ClipboardSensitivityTracker). Same rule as
// fix/clipboard-monitoring-gate: blocking enabled on its own turns
// monitoring on too (MonitoringActive), rather than letting an admin
// enable blocking, see it synced, and have it never block anything.
// MonitoringImpliedByBlocking lets PolicyWorker say so in the log instead
// of doing it silently.
//
// Settings: clipboard security's own settings from the two clipboard
// policies' clipboard_config (detectors, thresholds, category handling,
// destination rules). Nothing here reads pii_discovery or any other policy:
// clipboard detection works with every other policy off.
public sealed record ClipboardPolicySnapshot(
    bool MonitorClipboardPolicy,
    bool BlockSensitiveClipboardPolicy,
    ClipboardSecuritySettings? Settings = null,
    string? MonitorPolicyId = null,
    string? BlockPolicyId = null,
    string? PolicyHash = null)
{
    public const string MonitorClipboardType = "monitor_clipboard";
    public const string BlockSensitiveClipboardType = "block_sensitive_clipboard";

    // Off by default: nothing clipboard-related runs until a policy asks.
    public static readonly ClipboardPolicySnapshot Off = new(false, false);

    // Whether clipboard content may be read and scanned at all.
    public bool MonitoringActive => MonitorClipboardPolicy || BlockSensitiveClipboardPolicy;

    // Whether paste interception (and so the keyboard hook) is needed.
    public bool BlockingActive => BlockSensitiveClipboardPolicy;

    public bool MonitoringImpliedByBlocking => BlockSensitiveClipboardPolicy && !MonitorClipboardPolicy;

    public ClipboardSecuritySettings EffectiveSettings => Settings ?? ClipboardSecuritySettings.Default;

    // The policy an event is attributed to: block_sensitive_clipboard for
    // pastes it blocked, else monitor_clipboard, else whichever is on.
    public string? PolicyIdFor(bool blocked) =>
        blocked ? BlockPolicyId ?? MonitorPolicyId : MonitorPolicyId ?? BlockPolicyId;

    // A type that is absent, or present but disabled, is off -- same
    // "missing means off" rule PolicyWorker applies to every other type.
    public static ClipboardPolicySnapshot FromPolicies(IEnumerable<PolicyItem> policies, string? resolvedHash = null)
    {
        PolicyItem? monitor = null;
        PolicyItem? block = null;
        foreach (var p in policies)
        {
            if (!p.Enabled) continue;
            if (p.Type == MonitorClipboardType) monitor ??= p;
            else if (p.Type == BlockSensitiveClipboardType) block ??= p;
        }
        if (monitor is null && block is null)
        {
            return Off;
        }
        return new ClipboardPolicySnapshot(monitor is not null, block is not null,
            ClipboardSecuritySettings.From(monitor?.ClipboardConfig, block?.ClipboardConfig),
            monitor?.Id, block?.Id, resolvedHash);
    }
}

// The in-memory clipboard switch PolicyWorker sets and the clipboard
// pipeline reads -- a DI singleton per host, never static, so two agent
// hosts (or two tests) never share it. Same shape as
// PhishingDetectionState: no OS action happens here, so nothing can fail.
public class ClipboardPolicyState
{
    private readonly object _lock = new();
    private ClipboardPolicySnapshot _current = ClipboardPolicySnapshot.Off;
    private long _blockingGeneration;

    public ClipboardPolicySnapshot Current => Volatile.Read(ref _current);

    // Returns true when the effective value actually changed.
    public bool Apply(ClipboardPolicySnapshot next)
    {
        ArgumentNullException.ThrowIfNull(next);
        lock (_lock)
        {
            var previous = _current;
            if (previous.BlockingActive != next.BlockingActive)
            {
                _blockingGeneration++;
            }
            Volatile.Write(ref _current, next);
            return previous != next;
        }
    }

    // Whether paste blocking is on, and which "blocking period" this is: the
    // generation changes every time blocking turns on or off, so anything
    // recorded in one period can be told apart from the next.
    public bool BlockingActive(out long generation)
    {
        lock (_lock)
        {
            generation = _blockingGeneration;
            return _current.BlockingActive;
        }
    }
}

// detect_screen_text: the only thing that allows screen capture and OCR.
// Off by default; when off, no capture, OCR, PII scan or URL check runs.
public class ScreenTextPolicyState
{
    public const string DetectScreenTextType = "detect_screen_text";

    public volatile bool Enabled;

    public static bool IsEnabledIn(IEnumerable<PolicyItem> policies) =>
        policies.Any(p => p.Type == DetectScreenTextType && p.Enabled);
}
