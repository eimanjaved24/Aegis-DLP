using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// One effective (already resolved server-side -- most-specific-target
// wins) policy for a single type. See GET /api/agents/policy on the
// manager: this is never a raw, unresolved list.
public record PolicyItem(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("enabled")] bool Enabled,
    [property: JsonPropertyName("updated_at")] string UpdatedAt,
    // Only populated for type="block_file_copy" (null for every other
    // type) -- the extensions to delete on sight when found on a USB
    // drive. See IFileCopyEnforcer for the enforcement mechanism.
    [property: JsonPropertyName("extensions")] List<string>? Extensions = null,
    // Only populated for type="pii_discovery" (null for every other
    // type), same additive/nullable convention as Extensions above. See
    // PiiDiscoveryDetector and FileActivityWatcher's discovery-scan hook
    // for how this is consumed -- it is the ONLY thing that turns file
    // content reads on at all; a null/missing DiscoveryConfig (or no
    // pii_discovery PolicyItem present, or Enabled=false) must mean no
    // file is ever opened for scanning, not just "no results reported".
    [property: JsonPropertyName("discovery_config")] DiscoveryConfig? DiscoveryConfig = null,
    // Only populated for type="detect_phishing_url" (manager migration
    // 0035); null = every setting at its default (see PhishingConfig).
    [property: JsonPropertyName("phishing_config")] PhishingConfig? PhishingConfig = null,
    // Only for type="monitor_clipboard" / "block_sensitive_clipboard"
    // (migration 0037): clipboard security's own settings. Independent of
    // pii_discovery -- see ClipboardSecuritySettings.
    [property: JsonPropertyName("clipboard_config")] ClipboardConfig? ClipboardConfig = null,
    // Only for type="monitor_printing" / "block_sensitive_printing"
    // (migration 0038): print security's settings. See PrintSecuritySettings.
    [property: JsonPropertyName("print_config")] PrintConfig? PrintConfig = null,
    // Only for type="monitor_usb_devices" / "block_usb_devices" (migration
    // 0039): USB device security settings. See UsbSecuritySettings.
    [property: JsonPropertyName("usb_config")] UsbConfig? UsbConfig = null,
    // Only for type="monitor_bluetooth_devices" / "block_bluetooth_devices"
    // (migration 0040). See BluetoothSecuritySettings.
    [property: JsonPropertyName("bluetooth_config")] BluetoothConfig? BluetoothConfig = null,
    // Only for type="monitor_browser_uploads" (migration 0041). See
    // BrowserUploadSettings.From for every default.
    [property: JsonPropertyName("browser_upload_config")] BrowserUploadConfig? BrowserUploadConfig = null,
    // Only for type="monitor_network" (migration 0043). See NetworkSettings.From.
    [property: JsonPropertyName("network_config")] NetworkConfig? NetworkConfig = null,
    // Only populated for monitor_screenshots / block_screenshots (migration
    // 0056); null = every screenshot setting at its default.
    [property: JsonPropertyName("screenshot_config")] ScreenshotConfig? ScreenshotConfig = null,
    // Only for type="monitor_user_activity" (migration 0058); null = every
    // setting at its default. See UserActivitySettings.From.
    [property: JsonPropertyName("user_activity_config")] UserActivityConfig? UserActivityConfig = null,
    // Only for type="monitor_webcam" (migration 0067); null = every setting
    // at its default. See WebcamSecuritySettings.From.
    [property: JsonPropertyName("webcam_config")] WebcamConfig? WebcamConfig = null,
    // Manager migration 0059: the policy's version number and its content
    // hash (sha256 of its behaviour fields). Null from an older manager.
    // Carried into decisions as provenance (Services/Policy/PolicyEvaluation.cs).
    [property: JsonPropertyName("version")] int? Version = null,
    [property: JsonPropertyName("content_hash")] string? ContentHash = null,
    // Only for type="email_dlp" (migration 0074); null = every setting at
    // its default. See EmailDlpSettings.From.
    [property: JsonPropertyName("email_dlp_config")] EmailDlpConfig? EmailDlpConfig = null);

// Network monitoring settings (all optional; see NetworkSettings.From).
// Monitoring and alerting only -- nothing here blocks traffic.
public record NetworkConfig(
    [property: JsonPropertyName("poll_interval_seconds")] int? PollIntervalSeconds = null,
    // tcp, udp (default both)
    [property: JsonPropertyName("protocols")] List<string>? Protocols = null,
    [property: JsonPropertyName("include_loopback")] bool? IncludeLoopback = null,
    [property: JsonPropertyName("include_listeners")] bool? IncludeListeners = null,
    // ETW: TCP connect / close events and DNS-client queries (need LocalSystem / admin)
    [property: JsonPropertyName("etw_connections")] bool? EtwConnections = null,
    [property: JsonPropertyName("dns_monitoring")] bool? DnsMonitoring = null,
    [property: JsonPropertyName("process_paths")] bool? ProcessPaths = null,
    // IPs or CIDRs; host names (suffix match on a dot boundary)
    [property: JsonPropertyName("blocked_ips")] List<string>? BlockedIps = null,
    [property: JsonPropertyName("allowed_ips")] List<string>? AllowedIps = null,
    [property: JsonPropertyName("blocked_domains")] List<string>? BlockedDomains = null,
    [property: JsonPropertyName("allowed_domains")] List<string>? AllowedDomains = null,
    [property: JsonPropertyName("suspicious_ports")] List<int>? SuspiciousPorts = null,
    // Process names (e.g. "powershell.exe") whose outbound public connections alert.
    [property: JsonPropertyName("sensitive_processes")] List<string>? SensitiveProcesses = null,
    // Process names never collected (privacy exclusion).
    [property: JsonPropertyName("excluded_processes")] List<string>? ExcludedProcesses = null,
    [property: JsonPropertyName("threat_intel")] bool? ThreatIntel = null,
    [property: JsonPropertyName("max_new_connections_per_minute")] int? MaxNewConnectionsPerMinute = null,
    [property: JsonPropertyName("failed_attempts_threshold")] int? FailedAttemptsThreshold = null,
    [property: JsonPropertyName("event_rate_limit_per_minute")] int? EventRateLimitPerMinute = null,
    [property: JsonPropertyName("alert_min_risk")] int? AlertMinRisk = null,
    [property: JsonPropertyName("retention_days")] int? RetentionDays = null,
    // Flow statistics (TCP extended statistics; need LocalSystem / admin).
    [property: JsonPropertyName("flow_statistics")] bool? FlowStatistics = null,
    [property: JsonPropertyName("flow_report_interval_seconds")] int? FlowReportIntervalSeconds = null,
    [property: JsonPropertyName("flow_max_connections")] int? FlowMaxConnections = null,
    // Traffic-volume rules, in megabytes (MiB).
    [property: JsonPropertyName("large_upload_mb")] int? LargeUploadMb = null,
    [property: JsonPropertyName("sensitive_upload_mb")] int? SensitiveUploadMb = null,
    [property: JsonPropertyName("large_download_mb")] int? LargeDownloadMb = null,
    [property: JsonPropertyName("process_upload_mb_per_hour")] int? ProcessUploadMbPerHour = null,
    [property: JsonPropertyName("repeated_high_volume_count")] int? RepeatedHighVolumeCount = null);

// Browser upload security settings (all optional; see BrowserUploadSettings.From).
// Phase 1 never blocks an upload: "block" is recorded as the policy's
// decision with enforcement_status = block_not_supported.
public record BrowserUploadConfig(
    // monitor | warn (default) | block -- the decision for a violation.
    [property: JsonPropertyName("action")] string? Action = null,
    // monitored_extensions (default) | all_files -- which selected files are analyzed.
    [property: JsonPropertyName("scope")] string? Scope = null,
    // With scope=monitored_extensions; absent = the baseline document/archive list.
    [property: JsonPropertyName("monitored_extensions")] List<string>? MonitoredExtensions = null,
    // confidential (default) | restricted -- the classification that counts as sensitive.
    [property: JsonPropertyName("min_classification")] string? MinClassification = null,
    // Built-in PII detectors to run (absent = all of them).
    [property: JsonPropertyName("pii_detectors")] List<string>? PiiDetectors = null,
    [property: JsonPropertyName("pii_min_confidence")] double? PiiMinConfidence = null,
    // Findings needed before content counts as sensitive (default 1).
    [property: JsonPropertyName("pii_min_findings")] int? PiiMinFindings = null,
    [property: JsonPropertyName("blocked_file_categories")] List<string>? BlockedFileCategories = null,
    [property: JsonPropertyName("allowed_file_categories")] List<string>? AllowedFileCategories = null,
    // Host names; a rule matches the host and its subdomains (dot boundary).
    [property: JsonPropertyName("blocked_destinations")] List<string>? BlockedDestinations = null,
    [property: JsonPropertyName("allowed_destinations")] List<string>? AllowedDestinations = null,
    // allow (default) | warn | block -- no page host could be read.
    [property: JsonPropertyName("unknown_destination_action")] string? UnknownDestinationAction = null,
    // allow | warn (default) | block -- content not (fully) scanned.
    [property: JsonPropertyName("incomplete_scan_action")] string? IncompleteScanAction = null,
    // 0-100: risk at/above which an event alerts (default 50).
    [property: JsonPropertyName("alert_min_risk")] int? AlertMinRisk = null,
    // Phase 2 (migration 0042). off (default: Phase 1 behavior, nothing is
    // blocked) | extension (the managed browser extension withholds files
    // from the page until the agent decides).
    [property: JsonPropertyName("enforcement")] string? Enforcement = null,
    // fail_open (default) | fail_closed -- what the extension does when no
    // decision can be obtained (agent / native host unavailable, timeout).
    [property: JsonPropertyName("fallback_mode")] string? FallbackMode = null,
    // 1000-60000 ms the extension waits for a decision (default 15000).
    [property: JsonPropertyName("decision_timeout_ms")] int? DecisionTimeoutMs = null,
    // confirm (default: the user must choose to continue) | notify.
    [property: JsonPropertyName("warn_mode")] string? WarnMode = null,
    // Files larger than this (MB) violate the policy (absent = no size rule).
    [property: JsonPropertyName("max_file_size_mb")] int? MaxFileSizeMb = null);

// Bluetooth device security settings (all optional; see BluetoothSecuritySettings.From).
public record BluetoothConfig(
    // Device rules: "bt-<24 hex>" (one device; the manager turns an entered
    // address into this key), "vendor:sig:004c" / "vendor:usb:045e" /
    // "vendor:usb:045e:0b13" (Device ID vendor[:product]). Block rules win.
    [property: JsonPropertyName("allowed_devices")] List<string>? AllowedDevices = null,
    [property: JsonPropertyName("blocked_devices")] List<string>? BlockedDevices = null,
    // BluetoothCategories values; keyboard / mouse / input can't be blocked by category.
    [property: JsonPropertyName("allowed_categories")] List<string>? AllowedCategories = null,
    [property: JsonPropertyName("blocked_categories")] List<string>? BlockedCategories = null,
    // allow | alert | block for a device with no address or no category (default alert).
    [property: JsonPropertyName("unknown_device_action")] string? UnknownDeviceAction = null,
    // Devices must match an allow rule; others get unapproved_device_action (default false).
    [property: JsonPropertyName("require_approval")] bool? RequireApproval = null,
    [property: JsonPropertyName("unapproved_device_action")] string? UnapprovedDeviceAction = null,
    // disable_device (reversible, default) | remove_pairing (unpairs).
    [property: JsonPropertyName("remediation")] string? Remediation = null,
    // 0-100: risk at/above which an event raises an alert (default 50).
    [property: JsonPropertyName("alert_min_risk")] int? AlertMinRisk = null,
    // Apply a policy change to devices already paired (default true).
    [property: JsonPropertyName("apply_to_paired_devices")] bool? ApplyToPairedDevices = null,
    // alert | block (default block) for a device whose declared class is an
    // input device but whose services include file transfer, serial or
    // networking (a spoofed keyboard / mouse). Such a device is not protected.
    [property: JsonPropertyName("spoofed_device_action")] string? SpoofedDeviceAction = null);

// USB device security settings (all optional; see UsbSecuritySettings.From).
public record UsbConfig(
    // Device rules: "0781" (vendor), "0781:5581" (vendor:product),
    // "0781:5581:sn-<32 hex>" (vendor:product + serial hash), "dev-<24 hex>"
    // (one device by its device key). Block rules always win over allow rules.
    [property: JsonPropertyName("allowed_devices")] List<string>? AllowedDevices = null,
    [property: JsonPropertyName("blocked_devices")] List<string>? BlockedDevices = null,
    // UsbClasses values; hid / hub / wireless_controller can't be blocked.
    [property: JsonPropertyName("allowed_classes")] List<string>? AllowedClasses = null,
    [property: JsonPropertyName("blocked_classes")] List<string>? BlockedClasses = null,
    // allow | alert | block for devices without vendor/product or class (default alert).
    [property: JsonPropertyName("unknown_device_action")] string? UnknownDeviceAction = null,
    // Apply a policy change to devices already connected (default true).
    [property: JsonPropertyName("apply_to_connected_devices")] bool? ApplyToConnectedDevices = null);

// Also what's persisted at %ProgramData%\EndpointDLP\policy.json -- the
// local cache PolicyStore reads/writes, and what's kept as "the last known
// policy" for offline enforcement.
public record PolicyResponse(
    [property: JsonPropertyName("policies")] List<PolicyItem> Policies,
    [property: JsonPropertyName("resolved_hash")] string ResolvedHash,
    [property: JsonPropertyName("poll_interval_seconds")] int PollIntervalSeconds,
    // Format of resolved_hash (2 since migration 0059). Informational: the
    // hash is compared as an opaque string, so a format change re-applies once.
    [property: JsonPropertyName("hash_version")] int? HashVersion = null);

public record PolicyAckRequest(
    [property: JsonPropertyName("policy_ids")] List<string> PolicyIds,
    [property: JsonPropertyName("resolved_hash")] string ResolvedHash)
{
    // Effective, enabled policies this platform cannot carry out. They are
    // never in PolicyIds. Omitted by agents that support every type.
    [JsonPropertyName("unsupported_policies"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<UnsupportedPolicyItem>? UnsupportedPolicies { get; init; }
}

public record UnsupportedPolicyItem(
    [property: JsonPropertyName("policy_id")] string PolicyId,
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("reason")] string Reason);

public record PolicyAckResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("acknowledged")] int Acknowledged);

// Mirrors manager/server's discovery_config jsonb shape exactly (see
// migration 0022 and routes/policies.js's validateDiscoveryConfig) --
// snake_case over the wire via JsonPropertyName, same convention as every
// other model in this file.
public record DiscoveryConfig(
    // Which of FileActivityWatcher's existing locationType tags
    // (desktop/downloads/documents/network_drive/usb) discovery is scoped
    // to. A file event whose locationType isn't in this list is never
    // scanned, same as an event that fails the extension/size gate below.
    [property: JsonPropertyName("location_types")] List<string> LocationTypes,
    // Built-in detector names to run -- see PiiDetectionTypes.BuiltInDetectors
    // (card_number, iban, bank_account, national_id, phone, email,
    // passport_number, customer_id, order_id, address, date_of_birth).
    // Empty is valid if custom rules alone are configured (the manager
    // requires at least one detector OR custom rule in total). A name this
    // agent doesn't know is ignored, never treated as "all on".
    [property: JsonPropertyName("detectors")] List<string> Detectors,
    [property: JsonPropertyName("custom_regex_rules")] List<CustomRegexRuleConfig> CustomRegexRules,
    [property: JsonPropertyName("custom_keyword_rules")] List<CustomKeywordRuleConfig> CustomKeywordRules,
    // Only "on_change" is meaningful this round -- see
    // FileActivityWatcher's discovery-scan hook, which only ever fires
    // off real create/modify events regardless of what this says. Present
    // now so a future on-demand trigger doesn't need another wire-format
    // change, but not acted on differently yet -- documented as a stated
    // gap, not a silent no-op.
    [property: JsonPropertyName("trigger")] string Trigger,
    // Level for a scanned file with no findings: "public" or "internal"
    // (manager migration 0033; absent = "internal", see FileClassifier).
    [property: JsonPropertyName("unmatched_classification")] string? UnmatchedClassification = null,
    // Minimum confidence (0-1) a detection needs to be reported at all
    // (manager migration 0034). Absent = 0: every detection is reported,
    // exactly as before the setting existed. See
    // PiiDiscoveryDetector.DetectorConfig.MinConfidence.
    [property: JsonPropertyName("min_confidence")] double? MinConfidence = null);

// detect_phishing_url settings. Every field is optional; absent keeps the
// behavior from before these settings existed (see
// PhishingAnalysisSettings.From): ML scoring on, PhishTank on, every
// detection reported, every reported detection alerted.
public record PhishingConfig(
    // Run the local classifier (scores + ML-only detections).
    [property: JsonPropertyName("ml_enabled")] bool? MlEnabled = null,
    // Use the PhishTank feed alongside URLhaus.
    [property: JsonPropertyName("phishtank_enabled")] bool? PhishTankEnabled = null,
    // 0-1: detections scoring below this are not reported at all.
    [property: JsonPropertyName("min_confidence")] double? MinConfidence = null,
    // 0-100: reported detections below this are stored but raise no
    // incident/alert (applied by the manager's trigger).
    [property: JsonPropertyName("min_alert_risk")] int? MinAlertRisk = null,
    // --- Email phishing (migration 0036); see EmailPhishingSettings. ---
    // Scan .eml messages from the agent's email drop folder. Default OFF.
    [property: JsonPropertyName("email_scanning_enabled")] bool? EmailScanningEnabled = null,
    // Use the CEAS-trained email classifier (default on).
    [property: JsonPropertyName("email_model_enabled")] bool? EmailModelEnabled = null,
    // Run each URL in the message through the URL checks (default on).
    [property: JsonPropertyName("email_url_checks_enabled")] bool? EmailUrlChecksEnabled = null,
    [property: JsonPropertyName("email_min_confidence")] double? EmailMinConfidence = null,
    [property: JsonPropertyName("email_min_alert_risk")] int? EmailMinAlertRisk = null);

// Clipboard security settings (all optional; see ClipboardSecuritySettings
// for defaults and how the two clipboard policies' configs combine).
public record ClipboardConfig(
    // Clipboard detectors to run (ClipboardDetectors.All); absent = all.
    [property: JsonPropertyName("detectors")] List<string>? Detectors = null,
    // 0-1: findings below are discarded (default 0.5).
    [property: JsonPropertyName("min_confidence")] double? MinConfidence = null,
    // 0-100: copy events below this risk are not reported (default 0).
    [property: JsonPropertyName("min_risk")] int? MinRisk = null,
    // category -> ignore | log | block (credentials, secrets, financial,
    // identity, authentication, urls, files, images).
    [property: JsonPropertyName("handling")] Dictionary<string, string>? Handling = null,
    // everywhere | listed_apps_only
    [property: JsonPropertyName("paste_block_mode")] string? PasteBlockMode = null,
    [property: JsonPropertyName("allowed_apps")] List<string>? AllowedApps = null,
    [property: JsonPropertyName("blocked_apps")] List<string>? BlockedApps = null,
    // Report copied files' base names (default: count and extensions only).
    [property: JsonPropertyName("include_file_names")] bool? IncludeFileNames = null,
    // keyboard | keyboard_and_clipboard
    [property: JsonPropertyName("paste_enforcement")] string? PasteEnforcement = null);

// Print security settings (all optional; see PrintSecuritySettings.From for
// defaults and how the two print policies' configs combine).
public record PrintConfig(
    // Read spool content and run the print detectors. Default: on when
    // block_sensitive_printing is enabled, off for monitoring alone.
    [property: JsonPropertyName("inspect_content")] bool? InspectContent = null,
    // PrintDetectors.All subset; absent = all.
    [property: JsonPropertyName("detectors")] List<string>? Detectors = null,
    // 0-1: findings below are discarded (default 0.6).
    [property: JsonPropertyName("min_confidence")] double? MinConfidence = null,
    // 0-100: risk at/above which a job with findings is "sensitive" (default 50).
    [property: JsonPropertyName("block_min_risk")] int? BlockMinRisk = null,
    // 0-100: risk at/above which it is at least "suspicious" (default 25).
    [property: JsonPropertyName("alert_min_risk")] int? AlertMinRisk = null,
    // allow | block, per verdict, and for clean jobs (default_action).
    [property: JsonPropertyName("sensitive_action")] string? SensitiveAction = null,
    [property: JsonPropertyName("suspicious_action")] string? SuspiciousAction = null,
    [property: JsonPropertyName("unclassified_action")] string? UnclassifiedAction = null,
    [property: JsonPropertyName("default_action")] string? DefaultAction = null,
    // Let an allow rule exempt a job from sensitive-content blocking (default false).
    [property: JsonPropertyName("allow_rules_override_sensitive")] bool? AllowRulesOverrideSensitive = null,
    [property: JsonPropertyName("allowed_printers")] List<string>? AllowedPrinters = null,
    [property: JsonPropertyName("blocked_printers")] List<string>? BlockedPrinters = null,
    [property: JsonPropertyName("allowed_users")] List<string>? AllowedUsers = null,
    [property: JsonPropertyName("blocked_users")] List<string>? BlockedUsers = null,
    [property: JsonPropertyName("allowed_apps")] List<string>? AllowedApps = null,
    [property: JsonPropertyName("blocked_apps")] List<string>? BlockedApps = null,
    // PrintDestinations values.
    [property: JsonPropertyName("allowed_destinations")] List<string>? AllowedDestinations = null,
    [property: JsonPropertyName("blocked_destinations")] List<string>? BlockedDestinations = null,
    // Pause a job while it is inspected when blocking is on (default true).
    [property: JsonPropertyName("hold_jobs_for_inspection")] bool? HoldJobsForInspection = null,
    // Spool files larger than this are not inspected (1-200, default 50).
    [property: JsonPropertyName("max_inspect_mb")] int? MaxInspectMb = null,
    // How long to wait for spooling and inspection (5-120 s, default 30).
    [property: JsonPropertyName("inspect_timeout_seconds")] int? InspectTimeoutSeconds = null);

public record CustomRegexRuleConfig(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("pattern")] string Pattern);

public record CustomKeywordRuleConfig(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("keywords")] List<string> Keywords);