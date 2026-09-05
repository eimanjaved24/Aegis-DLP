namespace EndpointDlp.Agent.Options;

public class AgentOptions
{
    public string ManagerBaseUrl { get; set; } = "http://localhost:4000";

    public int CommandPollIntervalSeconds { get; set; } = 30;

    // Separate from every other poll loop -- default daily, per the round3
    // spec's "periodic update-check (e.g. daily, separate from
    // policy/heartbeat polling)". Clamped to a 300s floor in
    // UpdateWorker.ExecuteAsync so a misconfigured low value can't turn
    // this into a de-facto continuous poll.
    public int UpdateCheckIntervalSeconds { get; set; } = 86400;

    // The Ed25519 public key (SPKI PEM, "-----BEGIN PUBLIC KEY-----...")
    // this agent trusts for verifying update signatures -- see
    // UpdateWorker.VerifyBuild. Baked in via config rather than fetched
    // from the manager at runtime: an agent that asked the server which
    // key to trust would have no real trust boundary, since a compromised
    // server could just hand back its own key. Empty by default; until
    // this is set, UpdateWorker refuses every update rather than skipping
    // verification.
    public string UpdatePublicKeyPem { get; set; } = "";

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

    // How often PhishingUrlDetector samples the foreground browser's
    // address bar -- only actually runs when detect_phishing_url is
    // enabled (see PhishingDetectionState); this interval is how quickly
    // a newly-navigated-to page gets checked, not a network call by
    // itself (the blocklist feed has its own separate refresh interval
    // below).
    public int PhishingUrlPollIntervalSeconds { get; set; } = 10;
    public int PhishingUrlFlushIntervalSeconds { get; set; } = 20;
    public int PhishingUrlBatchSize { get; set; } = 200;

    // How often PhishingBlocklistFeed re-fetches the live URLhaus feed.
    // Floored at 300s in PhishingUrlDetector regardless of this value --
    // same "misconfiguration can't turn this into a de-facto continuous
    // poll against a third party" reasoning as UpdateCheckIntervalSeconds.
    public int PhishingBlocklistRefreshIntervalSeconds { get; set; } = 21600; // 6h

    // Overridable purely for testing against a local fixture instead of
    // the real internet -- see PhishingBlocklistFeed.DefaultFeedUrl for
    // the real default this falls back to when left blank.
    public string PhishingBlocklistFeedUrl { get; set; } = "";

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