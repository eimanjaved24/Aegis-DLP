using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Services.Enforcement;

// Shared contracts of the Central Enforcement Engine (EnforcementEngine.cs).
//
// Boundaries (docs/CENTRAL_ENFORCEMENT_ENGINE.md):
//   Policy Evaluation Engine  decides (decision id, policy, version, reason).
//   Enforcement Engine        validates, dispatches, records the real outcome.
//   Adapters                  perform the platform operation and report it.
//   Event / Risk engines      consume results as evidence; never act.
//
// A request never carries file, clipboard or screen content: targets are
// identifiers (device instance id, path, pid + image path), never data.

public static class EnforcementActions
{
    public const string Block = "block";
    public const string Allow = "allow";
    public const string WarnUser = "warn_user";
    public const string NotifyUser = "notify_user";
    public const string QuarantineFile = "quarantine_file";
    public const string RestoreQuarantinedFile = "restore_quarantined_file";
    public const string KillProcess = "kill_process";
    public const string DisableDevice = "disable_device";
    public const string EnableDevice = "enable_device";
    public const string RemovePairing = "remove_pairing";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        Block, Allow, WarnUser, NotifyUser, QuarantineFile, RestoreQuarantinedFile, KillProcess, DisableDevice, EnableDevice, RemovePairing,
    };
}

public static class EnforcementTargetTypes
{
    public const string UsbDeviceNode = "usb_device_node";
    public const string BluetoothDeviceNode = "bluetooth_device_node";
    public const string BluetoothDevice = "bluetooth_device";
    public const string PrintJob = "print_job";
    public const string BrowserUpload = "browser_upload";
    public const string ClipboardPaste = "clipboard_paste";
    public const string ScreenshotShortcut = "screenshot_shortcut";
    public const string ScreenshotClipboard = "screenshot_clipboard";
    public const string File = "file";
    public const string QuarantineItem = "quarantine_item";
    public const string Process = "process";
    public const string UserSession = "user_session";
    public const string Endpoint = "endpoint";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        UsbDeviceNode, BluetoothDeviceNode, BluetoothDevice, PrintJob, BrowserUpload, ClipboardPaste, ScreenshotShortcut,
        ScreenshotClipboard, File, QuarantineItem, Process, UserSession, Endpoint,
    };
}

public static class EnforcementOrigins
{
    // A local policy decision (decision id from the Policy Evaluation Engine).
    public const string LocalPolicy = "local_policy";
    // An authorized remote command (remote_commands row).
    public const string RemoteCommand = "remote_command";
    // Carried out outside the agent service (browser extension, session
    // helper) and reported back; the engine records it, it did not run it.
    public const string ModuleReported = "module_reported";
    // The agent undoing its own earlier action because no policy asks for it
    // any more (policy removed, agent stopping): no decision id exists.
    public const string AgentLifecycle = "agent_lifecycle";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { LocalPolicy, RemoteCommand, ModuleReported, AgentLifecycle };
}

public static class EnforcementStatuses
{
    public const string Pending = "pending";
    public const string Accepted = "accepted";
    public const string Executing = "executing";
    public const string Succeeded = "succeeded";
    public const string Failed = "failed";
    public const string Unsupported = "unsupported";
    public const string Rejected = "rejected";
    public const string Expired = "expired";
    public const string Cancelled = "cancelled";
    public const string PartiallySucceeded = "partially_succeeded";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        Pending, Accepted, Executing, Succeeded, Failed, Unsupported, Rejected, Expired, Cancelled, PartiallySucceeded,
    };

    // Terminal statuses: a result in one of these is final.
    public static readonly IReadOnlySet<string> Terminal = new HashSet<string>(StringComparer.Ordinal)
    {
        Succeeded, Failed, Unsupported, Rejected, Expired, Cancelled, PartiallySucceeded,
    };
}

// The policy decision behind a request (null fields = not policy-driven or
// the policy is unversioned). Mirrors PolicyProvenance / PolicyDecision.
public sealed record EnforcementPolicyRef(
    string? DecisionId = null,
    string? PolicyId = null,
    int? PolicyVersion = null,
    string? PolicyContentHash = null,
    string? ReasonCode = null);

// Who authorized a remote request (never a credential).
public sealed record EnforcementAuthorization(string? RemoteCommandId = null, string? RequestedBy = null, string? Basis = null);

public sealed record EnforcementRequest
{
    public required string RequestId { get; init; }
    public required string Origin { get; init; }
    public required string SourceModule { get; init; }
    public required string Action { get; init; }
    public required string TargetType { get; init; }
    public required string TargetId { get; init; }
    public EnforcementPolicyRef Policy { get; init; } = new();
    public EnforcementAuthorization? Authorization { get; init; }
    public string? EndpointId { get; init; }
    public string? UserSid { get; init; }
    public string? ResourcePath { get; init; }
    public int? ProcessId { get; init; }
    public string? ProcessImagePath { get; init; }
    public DateTimeOffset? ProcessStartTime { get; init; }
    public string? ReasonCode { get; init; }
    public DateTimeOffset RequestedAt { get; init; }
    public DateTimeOffset? ExpiresAt { get; init; }
    // Same key = same logical action: the engine executes it once and
    // returns the recorded result for repeats (bounded memory).
    public string? IdempotencyKey { get; init; }
    public IReadOnlyDictionary<string, string> Parameters { get; init; } = new Dictionary<string, string>();
    // In-process only (never serialized, never logged): module state an
    // adapter needs to act on, e.g. the held print job.
    [JsonIgnore] public object? LocalOperand { get; init; }
}

// What an adapter reports. Attempted: a platform call was made. Verified:
// the resulting state was read back from the OS and matches.
public sealed record AdapterOutcome(
    string Status,
    bool Attempted,
    bool Verified,
    string ResultCode,
    string Explanation,
    string? FailureReason = null,
    IReadOnlyDictionary<string, string>? Data = null)
{
    public static AdapterOutcome Success(string code, string explanation, bool verified, IReadOnlyDictionary<string, string>? data = null) =>
        new(EnforcementStatuses.Succeeded, true, verified, code, explanation, null, data);

    public static AdapterOutcome Fail(string code, string explanation, bool attempted, string? reason = null, IReadOnlyDictionary<string, string>? data = null) =>
        new(EnforcementStatuses.Failed, attempted, false, code, explanation, reason ?? code, data);

    public static AdapterOutcome Reject(string code, string explanation) =>
        new(EnforcementStatuses.Rejected, false, false, code, explanation, code);

    public static AdapterOutcome NotSupported(string code, string explanation) =>
        new(EnforcementStatuses.Unsupported, false, false, code, explanation, code);
}

public sealed record EnforcementResult
{
    public required string ResultId { get; init; }
    public required string RequestId { get; init; }
    public required string Origin { get; init; }
    public required string SourceModule { get; init; }
    public required string Action { get; init; }
    public required string TargetType { get; init; }
    public required string TargetId { get; init; }
    public required string Status { get; init; }
    public bool Attempted { get; init; }
    public bool Verified { get; init; }
    public required string ResultCode { get; init; }
    public required string Explanation { get; init; }
    public string? FailureReason { get; init; }
    public EnforcementPolicyRef Policy { get; init; } = new();
    public string? RemoteCommandId { get; init; }
    public string? EndpointId { get; init; }
    public string? UserSid { get; init; }
    public string? AdapterName { get; init; }
    public string? AdapterVersion { get; init; }
    public DateTimeOffset RequestedAt { get; init; }
    public DateTimeOffset? StartedAt { get; init; }
    public DateTimeOffset CompletedAt { get; init; }
    public long DurationMs { get; init; }
    // True when this result is the recorded result of an earlier request
    // with the same idempotency key (nothing was executed this time).
    public bool Duplicate { get; init; }
    public IReadOnlyDictionary<string, string> Data { get; init; } = new Dictionary<string, string>();
}

public sealed record EnforcementAdapterDescriptor(
    string Name,
    string Version,
    IReadOnlySet<string> Actions,
    IReadOnlySet<string> TargetTypes,
    string RequiredPermissions,
    string PlatformLimitations,
    bool Reversible,
    bool VerificationAvailable,
    string ExecutionBehavior,
    string FailureBehavior);

public interface IEnforcementAdapter
{
    EnforcementAdapterDescriptor Descriptor { get; }
    // Must not throw for expected failures (report them); an exception is
    // recorded as failed/adapter_exception by the engine.
    Task<AdapterOutcome> ExecuteAsync(EnforcementRequest request, CancellationToken ct);
}

public interface IEnforcementResultSink
{
    void Record(EnforcementResult result);
}

public interface IEnforcementEngine
{
    Task<EnforcementResult> ExecuteAsync(EnforcementRequest request, CancellationToken ct = default);
    // Synchronous form for module loops that already run on their own thread
    // (USB / Bluetooth scans, print processing). Same validation and recording.
    EnforcementResult Execute(EnforcementRequest request);
    // An action carried out outside this service (browser extension, session
    // helper): validated and recorded, never executed here.
    EnforcementResult RecordModuleOutcome(EnforcementRequest request, AdapterOutcome outcome, DateTimeOffset? startedAt = null, string? adapterName = null);
    IReadOnlyList<EnforcementAdapterDescriptor> Capabilities { get; }
    void Register(IEnforcementAdapter adapter);
}
