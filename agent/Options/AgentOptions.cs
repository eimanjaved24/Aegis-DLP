namespace EndpointDlp.Agent.Options;

public class AgentOptions
{
    public string ManagerBaseUrl { get; set; } = "http://localhost:4000";

    public int HeartbeatIntervalSeconds { get; set; } = 30;

    // Separate from the heartbeat interval on purpose -- a slow/failing
    // policy fetch should never delay heartbeats, and vice versa.
    public int PolicyPollIntervalSeconds { get; set; } = 60;

    // Single-use code from the admin console, required by the manager on
    // first registration. Only read once (during EnsureRegisteredAsync);
    // once a local identity is persisted, it's never sent again.
    public string EnrollmentCode { get; set; } = "";

    // How often FileActivityWatcher ticks to re-check the logged-in console
    // user and currently-attached USB drives, and to consider flushing.
    // Separate from the heartbeat/policy intervals for the same reason
    // those are separate from each other.
    public int FileActivityPollIntervalSeconds { get; set; } = 10;

    // Max time between batch uploads to POST /api/agents/file-events while
    // anything is queued (also the queue-size threshold that triggers an
    // early flush, and the max events sent per call) -- see
    // FileActivityWatcher.MaybeFlushAsync.
    public int FileActivityFlushIntervalSeconds { get; set; } = 20;
    public int FileActivityBatchSize { get; set; } = 200;

    // split/clipboard-monitoring: how often ClipboardMonitorWorker checks
    // GetClipboardSequenceNumber() for a change. Cheap check (one interop
    // call), so this can run much tighter than other poll loops.
    public int ClipboardScanIntervalSeconds { get; set; } = 2;

    // split/clipboard-monitoring: how long a sensitive clipboard copy
    // stays "live" for paste-destination correlation (see
    // ClipboardSensitivityTracker).
    public int ClipboardSensitivityWindowMinutes { get; set; } = 10;
}
