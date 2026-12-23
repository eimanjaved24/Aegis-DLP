using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services.Enforcement;

// Remote enforcement commands (docs/REMOTE_ENFORCEMENT_COMMANDS.md): the
// existing remote_commands delivery (poll, acknowledge, complete) carries
// enforcement actions; this class turns one into an engine request after the
// checks the agent can make on its own:
//
//   * Integrity: integrity_mac = HMAC-SHA256(key = SHA-256(agent API token)
//     as lowercase hex, message = Canonical(command)). The manager computes
//     it when an authorized admin creates the command; the key is the
//     endpoint's token hash, which only the manager's service-role code can
//     read. A row inserted or altered any other way fails here.
//   * Addressed to this endpoint; not expired; never executed before
//     (RemoteCommandLedger); parameters valid for the action.
// The command is then executed through the Central Enforcement Engine with
// origin remote_command and the command id as authorization and
// idempotency key -- never around it.
public static class RemoteEnforcementCommands
{
    public const string QuarantineFile = "quarantine_file";
    public const string RestoreQuarantinedFile = "restore_quarantined_file";
    public const string KillProcess = "kill_process";
    public const string DisableDevice = "disable_device";
    public const string EnableDevice = "enable_device";
    public const string NotifyUser = "notify_user";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        QuarantineFile, RestoreQuarantinedFile, KillProcess, DisableDevice, EnableDevice, NotifyUser,
    };

    // Must match manager/server/src/lib/enforcement.js commandCanonical().
    public static string Canonical(RemoteCommandItem c)
    {
        var sb = new StringBuilder("aegis.command.v1\n");
        sb.Append(c.Id).Append('\n');
        sb.Append(c.EndpointId ?? "").Append('\n');
        sb.Append(c.CommandType).Append('\n');
        sb.Append(ExpiresEpoch(c.ExpiresAt)?.ToString(CultureInfo.InvariantCulture) ?? "").Append('\n');
        sb.Append(c.IdempotencyKey ?? "").Append('\n');
        foreach (var (k, v) in (c.Parameters ?? new Dictionary<string, string>()).OrderBy(kv => kv.Key, StringComparer.Ordinal))
            sb.Append(k).Append('=').Append(v).Append('\n');
        return sb.ToString();
    }

    public static long? ExpiresEpoch(string? expiresAt) =>
        expiresAt is not null && DateTimeOffset.TryParse(expiresAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t)
            ? t.ToUnixTimeSeconds() : null;

    public static string Mac(RemoteCommandItem c, string apiToken)
    {
        var key = Encoding.UTF8.GetBytes(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(apiToken))).ToLowerInvariant());
        return Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(Canonical(c)))).ToLowerInvariant();
    }

    // Null when the command may run; else (code, explanation, status).
    public static (string Code, string Explanation, string Status)? Verify(RemoteCommandItem c, string apiToken, string? endpointId,
        DateTimeOffset now, RemoteCommandLedger ledger)
    {
        if (string.IsNullOrEmpty(c.IntegrityMac) || c.IntegrityMac.Length != 64)
            return ("integrity_missing", "The command carries no integrity code; it was not executed.", EnforcementStatuses.Rejected);
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Mac(c, apiToken)), Encoding.ASCII.GetBytes(c.IntegrityMac.ToLowerInvariant())))
            return ("integrity_failed", "The command's integrity code does not match; it was not executed.", EnforcementStatuses.Rejected);
        if (endpointId is not null && !string.Equals(c.EndpointId, endpointId, StringComparison.OrdinalIgnoreCase))
            return ("endpoint_mismatch", "The command is addressed to a different endpoint.", EnforcementStatuses.Rejected);
        if (ExpiresEpoch(c.ExpiresAt) is not { } exp)
            return ("expiry_missing", "Enforcement commands must carry an expiry.", EnforcementStatuses.Rejected);
        if (exp <= now.ToUnixTimeSeconds())
            return ("expired", "The command expired before the agent received it.", EnforcementStatuses.Expired);
        if (ledger.WasExecuted(c.Id))
            return ("replayed", "This command was already executed on this endpoint; it was not run again.", EnforcementStatuses.Rejected);
        return null;
    }

    private static string? P(RemoteCommandItem c, string key) =>
        c.Parameters is not null && c.Parameters.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v : null;

    // The engine request for a verified command, or (code, explanation) when
    // its parameters do not describe one exact target.
    public static (EnforcementRequest? Request, string? Code, string? Explanation) ToRequest(RemoteCommandItem c, string? endpointId, DateTimeOffset now)
    {
        string action, targetType, targetId;
        string? image = null;
        DateTimeOffset? start = null;
        var parameters = new Dictionary<string, string>();
        switch (c.CommandType)
        {
            case QuarantineFile:
                action = EnforcementActions.QuarantineFile; targetType = EnforcementTargetTypes.File;
                targetId = P(c, "path") ?? "";
                break;
            case RestoreQuarantinedFile:
                action = EnforcementActions.RestoreQuarantinedFile; targetType = EnforcementTargetTypes.QuarantineItem;
                targetId = P(c, "quarantine_id") ?? "";
                break;
            case KillProcess:
                action = EnforcementActions.KillProcess; targetType = EnforcementTargetTypes.Process;
                targetId = P(c, "pid") ?? "";
                image = P(c, "image_path");
                if (image is null) return (null, "ambiguous_target", "kill_process needs the process's executable path as well as its id.");
                if (P(c, "start_time") is { } st)
                {
                    if (!DateTimeOffset.TryParse(st, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed))
                        return (null, "invalid_parameters", "start_time is not a valid time.");
                    start = parsed;
                }
                break;
            case DisableDevice:
            case EnableDevice:
                if (P(c, "device_family") != "usb") return (null, "unsupported_device_family", "Only USB device nodes can be changed remotely.");
                action = c.CommandType == DisableDevice ? EnforcementActions.DisableDevice : EnforcementActions.EnableDevice;
                targetType = EnforcementTargetTypes.UsbDeviceNode;
                targetId = P(c, "instance_id") ?? "";
                break;
            case NotifyUser:
                action = EnforcementActions.NotifyUser; targetType = EnforcementTargetTypes.UserSession;
                targetId = P(c, "session_id") ?? "all";
                foreach (var k in new[] { "title", "message", "severity" })
                    if (P(c, k) is { } v) parameters[k] = v;
                parameters["dedupe_key"] = "remote:" + c.Id;
                break;
            default:
                return (null, "unknown_command", $"{c.CommandType} is not an enforcement command.");
        }
        if (P(c, "dry_run") == "true") parameters["dry_run"] = "true";
        if (string.IsNullOrWhiteSpace(targetId)) return (null, "missing_target", "The command names no target.");
        return (new EnforcementRequest
        {
            RequestId = Guid.NewGuid().ToString(),
            Origin = EnforcementOrigins.RemoteCommand,
            SourceModule = "remote_command",
            Action = action,
            TargetType = targetType,
            TargetId = targetId,
            Authorization = new EnforcementAuthorization(c.Id, c.RequestedBy, "admin_command"),
            Policy = new EnforcementPolicyRef(ReasonCode: P(c, "reason")),
            ReasonCode = P(c, "reason") ?? "admin_command",
            EndpointId = endpointId,
            ProcessImagePath = image,
            ProcessStartTime = start,
            RequestedAt = DateTimeOffset.TryParse(c.RequestedAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at) ? at : now,
            ExpiresAt = ExpiresEpoch(c.ExpiresAt) is { } e ? DateTimeOffset.FromUnixTimeSeconds(e) : null,
            IdempotencyKey = "remote_command:" + c.Id,
            Parameters = parameters,
        }, null, null);
    }

    // remote_commands status for an engine result. Acknowledged is never a
    // success; a failed, rejected or unsupported action is "failed" with the
    // structured result saying which.
    public static string CommandStatusOf(EnforcementResult r) => r.Status switch
    {
        EnforcementStatuses.Succeeded => "completed",
        EnforcementStatuses.PartiallySucceeded => "partially_succeeded",
        EnforcementStatuses.Expired => "expired",
        EnforcementStatuses.Cancelled => "cancelled",
        _ => "failed",
    };
}

// Command ids already executed on this endpoint (bounded, persisted), so a
// re-delivered or replayed enforcement command is never run twice even
// across agent restarts.
public sealed class RemoteCommandLedger
{
    public const int MaxEntries = 2000;
    private readonly string _path;
    private readonly object _lock = new();
    private readonly LinkedList<string> _order = new();
    private readonly HashSet<string> _ids = new(StringComparer.OrdinalIgnoreCase);

    public RemoteCommandLedger(string? path = null)
    {
        _path = path ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP", "remote-command-ledger.json");
        try
        {
            if (File.Exists(_path))
                foreach (var id in JsonSerializer.Deserialize<List<string>>(File.ReadAllText(_path)) ?? new()) Add(id);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // An unreadable ledger is treated as empty; the manager's own
            // status checks still refuse re-delivery of a finished command.
        }
    }

    public bool WasExecuted(string id)
    {
        lock (_lock) return _ids.Contains(id);
    }

    // Recorded BEFORE execution: a crash mid-action must not lead to a rerun.
    public void MarkExecuting(string id)
    {
        lock (_lock)
        {
            Add(id);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
                var tmp = _path + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(_order.ToList()));
                File.Move(tmp, _path, overwrite: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private void Add(string id)
    {
        if (!_ids.Add(id)) return;
        _order.AddLast(id);
        while (_order.Count > MaxEntries)
        {
            _ids.Remove(_order.First!.Value);
            _order.RemoveFirst();
        }
    }
}

// Remote USB disable/enable safety (the policy path uses UsbEnforcementPlanner):
// only a present node of a classified USB device; never hubs, the system
// disk, a device whose system-disk status is unknown, or essential (input)
// functions; enable only for nodes a remote command disabled, never one the
// policy disabled.
public static class RemoteUsbDeviceRules
{
    public static string? CheckDisable(IUsbDeviceSource source, string instanceId)
    {
        var devices = UsbDeviceClassifier.Build(source.Snapshot());
        var d = devices.FirstOrDefault(x => string.Equals(x.InstanceId, instanceId, StringComparison.OrdinalIgnoreCase));
        var iface = devices.SelectMany(x => x.Interfaces.Select(i => (Device: x, Interface: i)))
            .FirstOrDefault(x => string.Equals(x.Interface.InstanceId, instanceId, StringComparison.OrdinalIgnoreCase));
        var owner = d ?? iface.Device;
        if (owner is null) return "device_not_found";
        if (owner.IsHub) return "protected_essential";
        if (owner.IsSystemDisk) return "protected_essential";
        if (owner.SystemDiskUnknown) return "system_disk_unknown";
        if (d is not null && d.Essential) return "protected_essential";
        if (iface.Interface is { Essential: true }) return "protected_essential";
        return null;
    }

    public static string? CheckEnable(UsbDisabledDeviceStore policyStore, RemoteDisabledDevices remote, string instanceId)
    {
        if (policyStore.Load().Contains(instanceId)) return "policy_owned";
        if (!remote.Contains(instanceId)) return "not_remotely_disabled";
        return null;
    }
}

public sealed class RemoteDisabledDevices
{
    private readonly string _path;
    private readonly object _lock = new();

    public RemoteDisabledDevices(string? path = null) =>
        _path = path ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP", "remote-disabled-devices.json");

    private HashSet<string> Load()
    {
        try
        {
            return File.Exists(_path)
                ? new HashSet<string>(JsonSerializer.Deserialize<List<string>>(File.ReadAllText(_path)) ?? new(), StringComparer.OrdinalIgnoreCase)
                : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }
    }

    public bool Contains(string id)
    {
        lock (_lock) return Load().Contains(id);
    }

    public void Set(string id, bool disabled)
    {
        lock (_lock)
        {
            var set = Load();
            if (disabled ? !set.Add(id) : !set.Remove(id)) return;
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(set.ToList()));
            File.Move(tmp, _path, overwrite: true);
        }
    }
}
