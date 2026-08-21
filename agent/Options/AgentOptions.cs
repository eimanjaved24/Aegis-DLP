namespace EndpointDlp.Agent.Options;

public class AgentOptions
{
    public string ManagerBaseUrl { get; set; } = "http://localhost:4000";

    public int CommandPollIntervalSeconds { get; set; } = 30;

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

    // Same shape as the FileActivity flush/batch pair above, applied to
    // BrowserUploadDetector's queue (POST /api/agents/browser-upload-events)
    // instead. Kept as its own pair rather than reused: browser-upload
    // events are lower-volume and their loss tolerance/urgency may end up
    // different once the Incident Management milestone consumes them, so
    // tying the two together now would make that harder to tune later.
    public int BrowserUploadFlushIntervalSeconds { get; set; } = 20;
    public int BrowserUploadBatchSize { get; set; } = 200;

    // Self-protection / secure comms (spec P): explicit, deliberate opt-out
    // for the HTTPS requirement below. Defaults to false -- an operator has
    // to consciously set this, it's never silently assumed.
    public bool AllowInsecureHttp { get; set; } = false;

    // NO LONGER READ by BrowserUploadDetector -- was DnsQueryMonitor's
    // correlation window before that class was retired in favor of
    // BrowserAddressBarReader (see DnsQueryMonitor.cs's header). Left here
    // rather than removed in case DNS correlation is ever revisited
    // alongside the retired class; harmless as unused config otherwise.
    //
    // How far, in either direction, from a file-dialog detection's
    // timestamp DnsQueryMonitor would look for a DNS query to a known
    // upload domain from the same browser process before treating it as
    // corroboration. Kept generous enough to catch a query that fires just
    // before the dialog opens (e.g. the page already opening a connection
    // to the destination) or just after it closes (e.g. the actual upload
    // POST), without growing so wide it starts matching unrelated
    // background browser chatter to the same domain.
   
}