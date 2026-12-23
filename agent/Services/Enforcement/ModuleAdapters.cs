namespace EndpointDlp.Agent.Services.Enforcement;

// Adapters over enforcement mechanisms that already existed in the modules.
// They wrap the same platform calls the modules made before (no new
// mechanism), add the read-back the module already did as "verification",
// and report the outcome in the shared shape. Module-specific state
// (which nodes the agent disabled, back-off, held print jobs) stays in the
// module; the adapter performs exactly one platform operation per request.

// Disable / enable one PnP device node (CfgMgr32 CM_Disable_DevNode /
// CM_Enable_DevNode via the module's device source), then read the node's
// status back. One instance per device family (USB, Bluetooth).
public sealed class DeviceNodeAdapter : IEnforcementAdapter
{
    private readonly Func<string, (bool Success, string Detail)> _disable;
    private readonly Func<string, (bool Success, string Detail)> _enable;
    private readonly Func<string, (bool Present, bool Disabled)> _status;

    public DeviceNodeAdapter(string name, string targetType,
        Func<string, (bool Success, string Detail)> disable,
        Func<string, (bool Success, string Detail)> enable,
        Func<string, (bool Present, bool Disabled)> status)
    {
        _disable = disable;
        _enable = enable;
        _status = status;
        Descriptor = new EnforcementAdapterDescriptor(
            name, "1",
            new HashSet<string> { EnforcementActions.DisableDevice, EnforcementActions.EnableDevice },
            new HashSet<string> { targetType },
            "LocalSystem (SeLoadDriverPrivilege for CfgMgr32 device-node changes)",
            "Acts on a device node that is present; a node that is gone cannot be changed. Some devices need a restart before the change shows.",
            Reversible: true,
            VerificationAvailable: true,
            "Synchronous CfgMgr32 call followed by a status read-back.",
            "Reports failed with the Windows result; nothing is retried here (the module decides retries).");
    }

    public EnforcementAdapterDescriptor Descriptor { get; }

    public Task<AdapterOutcome> ExecuteAsync(EnforcementRequest request, CancellationToken ct)
    {
        var id = request.TargetId;
        var disabling = request.Action == EnforcementActions.DisableDevice;
        var (ok, detail) = disabling ? _disable(id) : _enable(id);
        if (!ok)
            return Task.FromResult(AdapterOutcome.Fail(disabling ? "disable_failed" : "enable_failed", detail, attempted: true));
        var after = _status(id);
        var matches = after.Present && after.Disabled == disabling;
        return Task.FromResult(matches
            ? AdapterOutcome.Success(disabling ? "disabled_confirmed" : "enabled_confirmed", detail, verified: true)
            : AdapterOutcome.Success(disabling ? "disable_unconfirmed" : "enable_unconfirmed",
                disabling ? "disable reported, but Windows does not show the node disabled yet" : "enable reported, but Windows still shows the node disabled",
                verified: false));
    }
}

// Removes a Bluetooth pairing (BluetoothRemoveDevice), verified by the
// module's own re-enumeration. Post-pairing only: Windows offers no hook to
// refuse a pairing before it is made.
public sealed class BluetoothPairingAdapter : IEnforcementAdapter
{
    private readonly Func<string, (bool Success, string Detail)> _remove;
    private readonly Func<EnforcementRequest, bool> _verifyUnpaired;

    public BluetoothPairingAdapter(Func<string, (bool Success, string Detail)> remove, Func<EnforcementRequest, bool> verifyUnpaired)
    {
        _remove = remove;
        _verifyUnpaired = verifyUnpaired;
    }

    public EnforcementAdapterDescriptor Descriptor { get; } = new(
        "bluetooth-pairing", "1",
        new HashSet<string> { EnforcementActions.RemovePairing },
        new HashSet<string> { EnforcementTargetTypes.BluetoothDevice },
        "LocalSystem",
        "Post-pairing remediation only: the pairing already happened. Not reversible by the agent (the user must pair again).",
        Reversible: false,
        VerificationAvailable: true,
        "BluetoothRemoveDevice by address, then re-enumeration (up to 3 reads).",
        "Reports failed with the Windows result.");

    public Task<AdapterOutcome> ExecuteAsync(EnforcementRequest request, CancellationToken ct)
    {
        var (ok, detail) = _remove(request.TargetId);
        if (!ok) return Task.FromResult(AdapterOutcome.Fail("remove_pairing_failed", detail, attempted: true));
        return Task.FromResult(_verifyUnpaired(request)
            ? AdapterOutcome.Success("pairing_removed", detail, verified: true)
            : AdapterOutcome.Success("pairing_removal_unconfirmed", "removal reported, but the device still shows as paired", verified: false));
    }
}

// Deletes a held print job: the print module's own Enforce routine (pause,
// SetJob DELETE, poll until gone) runs inside the engine. The job is passed
// in-process as the request's LocalOperand.
public sealed class PrintJobAdapter : IEnforcementAdapter
{
    public const string ResultKey = "print_result";
    public const string DetailKey = "print_detail";
    public const string LeakageKey = "possible_leakage";

    private readonly Func<object, (string Result, string? Detail, bool PossibleLeakage)> _enforce;

    public PrintJobAdapter(Func<object, (string Result, string? Detail, bool PossibleLeakage)> enforce) => _enforce = enforce;

    public EnforcementAdapterDescriptor Descriptor { get; } = new(
        "print-spooler", "1",
        new HashSet<string> { EnforcementActions.Block },
        new HashSet<string> { EnforcementTargetTypes.PrintJob },
        "LocalSystem (spooler job control)",
        "A job that already started printing may have produced output; a job that left the queue cannot be deleted.",
        Reversible: false,
        VerificationAvailable: true,
        "Pause (if not held), SetJob(DELETE), then poll the queue.",
        "A failed delete resumes the job (never a silent block) and reports failed.");

    public Task<AdapterOutcome> ExecuteAsync(EnforcementRequest request, CancellationToken ct)
    {
        if (request.LocalOperand is null)
            return Task.FromResult(AdapterOutcome.Reject("missing_operand", "No held print job was supplied."));
        var (result, detail, leak) = _enforce(request.LocalOperand);
        var data = new Dictionary<string, string> { [ResultKey] = result, [LeakageKey] = leak ? "true" : "false" };
        if (detail is not null) data[DetailKey] = detail;
        var text = detail ?? result;
        return Task.FromResult(result switch
        {
            PrintEnforcementResults.Succeeded => AdapterOutcome.Success("job_deleted", text, verified: true, data),
            PrintEnforcementResults.Unconfirmed => AdapterOutcome.Success("delete_unconfirmed", text, verified: false, data),
            // Deleted after printing started: some output may have escaped.
            PrintEnforcementResults.TooLate when text.StartsWith("deleted", StringComparison.Ordinal) =>
                new AdapterOutcome(EnforcementStatuses.PartiallySucceeded, true, true, "deleted_after_printing_started", text, "too_late", data),
            PrintEnforcementResults.TooLate => AdapterOutcome.Fail("job_left_queue", text, attempted: false, "too_late", data),
            _ => AdapterOutcome.Fail("delete_failed", text, attempted: true, data: data),
        });
    }
}

// Explicit allow: recorded as a decision that required no platform action
// (attempted=false), never confused with a block that silently did nothing.
public sealed class AllowAdapter : IEnforcementAdapter
{
    public EnforcementAdapterDescriptor Descriptor { get; } = new(
        "allow", "1",
        new HashSet<string> { EnforcementActions.Allow },
        EnforcementTargetTypes.All,
        "none",
        "No platform action: allow means the operation proceeds untouched.",
        Reversible: false,
        VerificationAvailable: false,
        "Records the allow decision.",
        "Never fails.");

    public Task<AdapterOutcome> ExecuteAsync(EnforcementRequest request, CancellationToken ct) =>
        Task.FromResult(new AdapterOutcome(EnforcementStatuses.Succeeded, false, false, "allowed", "Allowed: no enforcement action was required."));
}
