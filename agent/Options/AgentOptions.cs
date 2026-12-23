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

    // Browser upload security (Phase 1) resource limits -- see
    // BrowserUploadScanLimits and docs/browser-upload-security.md. Sized for
    // low-memory endpoints: hashing streams in 80 KB chunks whatever the
    // size; text and document scans are capped; one file is analyzed at a
    // time on one background worker.
    public long BrowserUploadHashMaxBytes { get; set; } = 512L * 1024 * 1024;
    public long BrowserUploadTextScanMaxChars { get; set; } = 4 * 1024 * 1024;
    public long BrowserUploadDocumentScanMaxBytes { get; set; } = 25L * 1024 * 1024;
    public int BrowserUploadScanTimeoutSeconds { get; set; } = 30;
    // Observations waiting for analysis; past this they are recorded unanalyzed.
    public int BrowserUploadAnalysisQueueCapacity { get; set; } = 32;
    // Send the selected file's full path to the manager. Off by default:
    // the manager gets the file name, a path hash and a coarse location.
    public bool BrowserUploadReportFullPath { get; set; }

    // Browser upload security, Phase 2: the pipe the native-messaging host
    // connects to (BrowserExtensionBroker), and who may use it.
    public bool BrowserBrokerEnabled { get; set; } = true;
    public string BrowserBrokerPipeName { get; set; } = "AegisDlp.BrowserBroker";
    public int BrowserBrokerMaxConnections { get; set; } = 16;
    // Extension ids whose native host may connect (also listed in the host
    // manifest's allowed_origins). Default: the id of the repository's
    // browser-extension (fixed by its manifest "key"); an organization that
    // publishes its own build lists that id instead.
    public string[] BrowserExtensionAllowedIds { get; set; } = { "bhkdnhmbcfdkgnibeekknmpkfhkdjgbn" };
    // Images allowed to connect to the pipe (default: this executable, which
    // is also the native host).
    public string[] BrowserHostAllowedPaths { get; set; } = Array.Empty<string>();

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

    // PhishTank (second threat feed; see PhishTankFeed). Used only while the
    // detect_phishing_url policy's phishtank_enabled is on (the default).
    // Without an application key the public, per-IP rate-limited download
    // is used; set PhishTankAppKey (e.g. environment variable
    // Agent__PhishTankAppKey) for a fleet. The key is never logged.
    // PhishTankFeedUrl overrides the URL entirely (tests, mirrors).
    public string PhishTankAppKey { get; set; } = "";
    public string PhishTankFeedUrl { get; set; } = "";
    public int PhishTankRefreshIntervalSeconds { get; set; } = 21600; // 6h, floored at 1h

    // Email phishing ingestion (EmailPhishingWorker): the folder .eml
    // messages are dropped into (empty = %ProgramData%\EndpointDLP\email-inbox),
    // how often it is checked, and whether a scanned message is removed
    // (default yes: the agent never keeps raw mail). Only active while the
    // detect_phishing_url policy has email_scanning_enabled.
    public string EmailDropFolder { get; set; } = "";
    public int EmailDropPollIntervalSeconds { get; set; } = 30;
    public bool EmailDropDeleteAfterScan { get; set; } = true;

    // Outbound email DLP (EmailDlpWorker, email_dlp policy): the pickup
    // folder a relay writes outgoing .eml messages to, the folder it delivers
    // from, and where held messages go (empty = %ProgramData%\EndpointDLP\
    // email-outbox / email-release / email-quarantine). EmailDlpNoticeFrom is
    // the sender of the notice a held message's author receives (empty =
    // postmaster@ the author's domain).
    public string EmailDlpOutboundFolder { get; set; } = "";
    public string EmailDlpReleaseFolder { get; set; } = "";
    public string EmailDlpQuarantineFolder { get; set; } = "";
    public string EmailDlpNoticeFrom { get; set; } = "";
    public int EmailDlpPollIntervalSeconds { get; set; } = 5;

    // --- Clipboard / screen text (session helper) ------------------------
    //
    // How often SessionHelperSupervisor re-checks the active interactive
    // sessions and the clipboard/screen-text policies -- i.e. how quickly a
    // logon, logoff or policy change reaches the helpers.
    public int SessionHelperPollIntervalSeconds { get; set; } = 5;

    // Run the per-session helper (all sensors off) even when no clipboard,
    // screen-text, screenshot or user-activity policy needs it, so user
    // warnings from the enforcement engine can be shown. Off by default:
    // without a helper a warning is reported "unavailable", never "shown".
    public bool KeepSessionHelperForNotifications { get; set; }

    // How often the helper OCRs the foreground window while
    // detect_screen_text is on. Clamped to 5s..24h. The replacement for
    // split/screen-ocr's ScreenScanIntervalSeconds; it only applies while the
    // policy is enabled, never merely because the agent is running.
    public int ScreenTextIntervalSeconds { get; set; } = 30;

    // Upload cadence for ClipboardEventQueue (POST /api/agents/clipboard-events):
    // a flush happens once this has elapsed since the last attempt.
    public int ClipboardEventFlushIntervalSeconds { get; set; } = 15;

    // How often queued screenshot security events are uploaded
    // (POST /api/agents/screenshot-events). Floor 5 s.
    public int ScreenshotEventFlushIntervalSeconds { get; set; } = 15;

    // How often queued webcam security events are uploaded
    // (POST /api/agents/webcam-events). Floor 5 s.
    public int WebcamEventFlushIntervalSeconds { get; set; } = 15;

    // Self-protection / secure comms (spec P): explicit, deliberate opt-out
    // for the HTTPS requirement below. Defaults to false -- an operator has
    // to consciously set this, it's never silently assumed.
    public bool AllowInsecureHttp { get; set; } = false;

    // --- PII / sensitive-data discovery -------------------------------
    //
    // These are agent-local implementation limits, NOT part of a policy's
    // discovery_config -- an admin controls WHICH locations/detectors are
    // active (via policy), not what file types/sizes this round's scanner
    // is capable of reading at all. Same reasoning as e.g.
    // FileActivityBatchSize: an operational tuning knob, not a
    // security-relevant policy decision that needs manager-side
    // configurability.
    //
    // Text-based file types only this round -- binary formats and
    // Office/PDF text extraction are an explicit, stated gap, not a
    // partial implementation (see PiiScanExtensions and
    // FileActivityWatcher's discovery-scan hook). Stored without leading
    // dots, same convention as file_events.extension.
    // docx/xlsx/pdf go through text extraction (DocumentTextExtractors) --
    // same detector, same policy gating. Legacy .doc/.xls and PPTX are not
    // extracted.
    public string[] PiiScanAllowedExtensions { get; set; } = { "txt", "csv", "log", "json", "docx", "xlsx", "pdf" };

    // Files over this size are skipped (and logged as skipped -- see
    // FileActivityWatcher) rather than read. 5MB default: large enough
    // for realistic log/CSV exports, small enough that a full read stays
    // fast on the poll loop's timescale. Adjustable per-deployment without
    // a code change if 5MB turns out wrong for a given environment.
    public long PiiScanMaxFileSizeBytes { get; set; } = 5 * 1024 * 1024;

    // The same cap for DOCX/XLSX/PDF, which are mostly structure, images and
    // compression rather than text. Their extraction is bounded separately
    // (TextExtractionLimits: extracted characters, parts, cells, pages).
    public long PiiDocumentMaxFileSizeBytes { get; set; } = 25 * 1024 * 1024;

    // On-demand discovery (force_scan, see OnDemandFileScanner): at most this
    // many candidate files per run (already filtered to the scanned
    // extensions; the per-file size caps above still apply to each), and a
    // pause between files so a sweep stays a background trickle rather than
    // a disk/CPU burst. Hitting the cap is reported in the command result,
    // never silent.
    public int OnDemandScanMaxFiles { get; set; } = 2000;
    public int OnDemandScanFileDelayMilliseconds { get; set; } = 25;

    // Files over this size get file_hash = null (logged as skipped) instead
    // of a SHA-256 -- never a hash of just the first N bytes. Create/rename
    // are hashed on the FileSystemWatcher's own callback thread, and while
    // that callback runs Windows is filling the watcher's 64KB notification
    // buffer; hashing a multi-GB file there (tens of seconds on a USB 2
    // drive) would risk overflowing it and losing events. 100MB covers
    // ordinary documents/archives while bounding that stall to roughly a
    // second on local disks. 0 or less disables file hashing entirely.
    public long FileHashMaxFileSizeBytes { get; set; } = 100 * 1024 * 1024;

    // Same flush/batch pair shape as FileActivity/BrowserUpload above,
    // applied to PiiScanEventQueue (POST /api/agents/pii-scan-events).
    public int PiiScanFlushIntervalSeconds { get; set; } = 20;
    public int PiiScanBatchSize { get; set; } = 200;
}