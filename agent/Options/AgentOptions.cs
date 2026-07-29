namespace EndpointDlp.Agent.Options;

public class AgentOptions
{
    public string ManagerBaseUrl { get; set; } = "http://localhost:4000";

    public int HeartbeatIntervalSeconds { get; set; } = 30;

    // Separate from the heartbeat interval on purpose -- a slow/failing
    // policy fetch should never delay heartbeats, and vice versa.
    public int PolicyPollIntervalSeconds { get; set; } = 60;

    // How often the agent captures the screen, runs OCR, and scans for
    // PII. Deliberately its own interval/loop (ScreenIntelligenceWorker),
    // same reasoning as PolicyPollIntervalSeconds being separate from
    // HeartbeatIntervalSeconds -- a slow OCR pass should never delay
    // heartbeats or policy polling.
    public int ScreenScanIntervalSeconds { get; set; } = 5;

    // How often ClipboardMonitorWorker checks GetClipboardSequenceNumber()
    // for a change. Cheap check (one interop call), so this can run much
    // tighter than the screen scan without meaningfully increasing load --
    // a short interval matters more here since a copy can be followed by
    // a paste within a second or two.
    public int ClipboardScanIntervalSeconds { get; set; } = 2;

    // How long a sensitive clipboard copy stays "live" for paste-destination
    // correlation (see ClipboardSensitivityTracker). Long enough to cover a
    // realistic copy-then-paste gap, short enough that a paste an hour
    // later doesn't get blamed on something copied long before it.
    public int ClipboardSensitivityWindowMinutes { get; set; } = 10;

    // Single-use code from the admin console, required by the manager on
    // first registration. Only read once (during EnsureRegisteredAsync);
    // once a local identity is persisted, it's never sent again.
    public string EnrollmentCode { get; set; } = "";
}
