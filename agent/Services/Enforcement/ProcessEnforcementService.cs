using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;

namespace EndpointDlp.Agent.Services.Enforcement;

// Terminates ONE process, identified by PID plus its executable path (and
// optionally its start time), with an explicit protected-process policy.
//
//   * The PID alone is never enough: the caller must name the executable
//     path, and the process the PID currently refers to must match it (and
//     the start time, when given) -- PID reuse cannot redirect the kill.
//   * Identity is read from the SAME handle that is then used to terminate,
//     so the process cannot be swapped between the check and the kill.
//   * Never killed: PIDs 0/4, this agent and its helpers, anything whose
//     executable is under the Windows directory, the agent's directory, or a
//     known security product's directory, processes Windows marks critical,
//     and Session 0 (service) processes.
//   * Termination is verified by waiting on the handle; "terminated" is only
//     reported when Windows signals the process has exited.
//   * No name-based matching, no process trees, no bulk termination.
public sealed record ProcessTarget(int ProcessId, string ExecutablePath, DateTimeOffset? StartTime = null);

public sealed record ProcessKillOutcome(string Status, string Code, string Explanation, bool Attempted, bool Verified,
    string? ImagePath = null, string? ProcessName = null);

public static class ProcessProtection
{
    // Security products whose processes are never terminated (directory prefixes, case-insensitive).
    public static IEnumerable<string> SecuritySoftwareRoots()
    {
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        yield return Path.Combine(pf, "Windows Defender");
        yield return Path.Combine(pf, "Windows Defender Advanced Threat Protection");
        yield return Path.Combine(pd, "Microsoft", "Windows Defender");
        yield return Path.Combine(pd, "Microsoft", "Windows Defender Advanced Threat Protection");
        if (!string.IsNullOrEmpty(pf86)) yield return Path.Combine(pf86, "Windows Defender");
    }

    public static IEnumerable<string> DefaultProtectedRoots(string? agentDirectory = null)
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        yield return agentDirectory ?? AppContext.BaseDirectory;
        foreach (var r in SecuritySoftwareRoots()) yield return r;
    }

    // Null = may be terminated; otherwise the reason code.
    public static string? Check(int pid, string imagePath, int sessionId, bool critical, int selfPid, IReadOnlyList<string> protectedRoots)
    {
        if (pid is 0 or 4) return "protected_system_process";
        if (pid == selfPid) return "protected_agent_process";
        if (critical) return "protected_critical_process";
        if (sessionId == 0) return "protected_service_process";
        var full = FileQuarantineService.Normalize(imagePath);
        foreach (var root in protectedRoots)
        {
            var r = FileQuarantineService.Normalize(root);
            if (string.Equals(full, r, StringComparison.OrdinalIgnoreCase) || full.StartsWith(r + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                return "protected_location";
        }
        return null;
    }
}

[SupportedOSPlatform("windows")]
public sealed class ProcessEnforcementService
{
    public static readonly TimeSpan StartTimeTolerance = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan ExitWait = TimeSpan.FromSeconds(5);

    private readonly IReadOnlyList<string> _protectedRoots;
    private readonly ILogger _logger;
    private readonly int _selfPid = Environment.ProcessId;
    // Tests only: allows Session 0 targets (a test runner may itself run in
    // Session 0 on build agents). Never set in production.
    internal bool AllowSessionZeroForTests { get; init; }

    public ProcessEnforcementService(IEnumerable<string>? protectedRoots = null, ILogger<ProcessEnforcementService>? logger = null)
    {
        _protectedRoots = (protectedRoots ?? ProcessProtection.DefaultProtectedRoots()).ToList();
        _logger = logger ?? (ILogger)NullLogger.Instance;
    }

    public ProcessKillOutcome Terminate(ProcessTarget target, bool dryRun = false)
    {
        if (target.ProcessId <= 0) return Reject("invalid_pid", "A process id is required.");
        if (string.IsNullOrWhiteSpace(target.ExecutablePath) || !Path.IsPathFullyQualified(target.ExecutablePath))
            return Reject("ambiguous_target", "The process must be identified by its full executable path as well as its id.");

        using var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, false, (uint)target.ProcessId);
        if (h.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            if (err == ERROR_INVALID_PARAMETER) return new(EnforcementStatuses.Failed, "process_not_found", "No process with that id is running (it may have exited).", false, false);
            if (err == ERROR_ACCESS_DENIED)
            {
                // Distinguish "exists but protected" from other failures.
                using var q = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)target.ProcessId);
                return new(EnforcementStatuses.Failed, q.IsInvalid ? "access_denied" : "protected_by_windows",
                    q.IsInvalid ? "Access to the process was denied." : "Windows does not allow this process to be terminated (protected process or insufficient rights).", false, false);
            }
            return new(EnforcementStatuses.Failed, "open_failed", $"The process could not be opened (Windows error {err}).", false, false);
        }

        if (WaitForSingleObject(h, 0) == WAIT_OBJECT_0)
            return new(EnforcementStatuses.Failed, "already_exited", "The process had already exited; nothing was terminated.", false, false);

        var image = ImagePathOf(h);
        if (image is null) return Reject("identity_unavailable", "The process's executable path could not be read; it was not terminated.");
        var name = Path.GetFileName(image);
        if (!string.Equals(FileQuarantineService.Normalize(image), FileQuarantineService.Normalize(target.ExecutablePath), StringComparison.OrdinalIgnoreCase))
            return Reject("identity_mismatch", "The process with that id is a different program now (PID reused); it was not terminated.", image, name);
        if (target.StartTime is { } expected)
        {
            var started = StartTimeOf(h);
            if (started is null || (started.Value - expected).Duration() > StartTimeTolerance)
                return Reject("identity_mismatch", "The process with that id started at a different time (PID reused); it was not terminated.", image, name);
        }

        ProcessIdToSessionId((uint)target.ProcessId, out var session);
        IsProcessCritical(h, out var critical);
        var protectedReason = ProcessProtection.Check(target.ProcessId, image, AllowSessionZeroForTests && session == 0 ? 1 : (int)session, critical, _selfPid, _protectedRoots);
        if (protectedReason is not null)
            return Reject(protectedReason, "This process is protected and is never terminated by the agent.", image, name);

        if (dryRun) return new(EnforcementStatuses.Succeeded, "dry_run_ok", "Dry run: the process matches and may be terminated; nothing was changed.", false, false, image, name);

        if (!TerminateProcess(h, 1))
        {
            var err = Marshal.GetLastWin32Error();
            return new(EnforcementStatuses.Failed, err == ERROR_ACCESS_DENIED ? "access_denied" : "terminate_failed",
                $"Windows refused to terminate the process (error {err}).", true, false, image, name);
        }
        var exited = WaitForSingleObject(h, (uint)ExitWait.TotalMilliseconds) == WAIT_OBJECT_0;
        _logger.LogInformation("[PROCESS] Terminated pid {Pid} ({Name}); exit confirmed: {Exited}.", target.ProcessId, name, exited);
        return exited
            ? new(EnforcementStatuses.Succeeded, "terminated", "The process was terminated and Windows confirmed it exited.", true, true, image, name)
            : new(EnforcementStatuses.Succeeded, "terminate_unconfirmed", "Termination was accepted but the process had not exited within 5 s.", true, false, image, name);
    }

    private static ProcessKillOutcome Reject(string code, string text, string? image = null, string? name = null) =>
        new(EnforcementStatuses.Rejected, code, text, false, false, image, name);

    private static string? ImagePathOf(SafeProcessHandle h)
    {
        var buffer = new char[1024];
        var size = (uint)buffer.Length;
        return QueryFullProcessImageNameW(h, 0, buffer, ref size) ? new string(buffer, 0, (int)size) : null;
    }

    private static DateTimeOffset? StartTimeOf(SafeProcessHandle h) =>
        GetProcessTimes(h, out var created, out _, out _, out _) ? DateTimeOffset.FromFileTime(created).ToUniversalTime() : null;

    private const uint PROCESS_TERMINATE = 0x0001, PROCESS_QUERY_LIMITED_INFORMATION = 0x1000, SYNCHRONIZE = 0x00100000;
    private const int ERROR_ACCESS_DENIED = 5, ERROR_INVALID_PARAMETER = 87;
    private const uint WAIT_OBJECT_0 = 0;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeProcessHandle h, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle h, uint ms);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle h, uint flags, [Out] char[] buffer, ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(SafeProcessHandle h, out long creation, out long exit, out long kernel, out long user);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint pid, out uint session);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessCritical(SafeProcessHandle h, out bool critical);
}

// kill_process through the engine. TargetId = PID; ProcessImagePath is
// required; ProcessStartTime optional. Parameter dry_run=true validates only.
[SupportedOSPlatform("windows")]
public sealed class ProcessEnforcementAdapter : IEnforcementAdapter
{
    private readonly ProcessEnforcementService _service;

    public ProcessEnforcementAdapter(ProcessEnforcementService service) => _service = service;

    public EnforcementAdapterDescriptor Descriptor { get; } = new(
        "process-termination", "1",
        new HashSet<string> { EnforcementActions.KillProcess },
        new HashSet<string> { EnforcementTargetTypes.Process },
        "LocalSystem (PROCESS_TERMINATE); Windows-protected processes refuse it regardless",
        "One process per request, user sessions only; Windows, agent, security-software, critical and service processes are refused.",
        Reversible: false,
        VerificationAvailable: true,
        "Open by PID, verify executable path (and start time), TerminateProcess on the same handle, wait up to 5 s for exit.",
        "Mismatch or protection -> rejected; Windows refusal -> failed; no exit seen -> succeeded but unverified.");

    public Task<AdapterOutcome> ExecuteAsync(EnforcementRequest request, CancellationToken ct)
    {
        if (!int.TryParse(request.TargetId, out var pid) || pid <= 0)
            return Task.FromResult(AdapterOutcome.Reject("invalid_pid", "The target must be a process id."));
        var dryRun = request.Parameters.TryGetValue("dry_run", out var d) && d == "true";
        var o = _service.Terminate(new ProcessTarget(pid, request.ProcessImagePath ?? "", request.ProcessStartTime), dryRun);
        var data = new Dictionary<string, string>();
        if (o.ProcessName is not null) data["process_name"] = o.ProcessName;
        if (o.ImagePath is not null) data["image_path"] = o.ImagePath;
        if (dryRun) data["dry_run"] = "true";
        return Task.FromResult(new AdapterOutcome(o.Status, o.Attempted, o.Verified, o.Code, o.Explanation,
            o.Status == EnforcementStatuses.Succeeded ? null : o.Code, data));
    }
}
