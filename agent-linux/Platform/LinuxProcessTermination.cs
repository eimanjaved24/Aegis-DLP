using System.Runtime.InteropServices;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.Enforcement;

namespace EndpointDlp.Agent.Platform;

// kill_process on Linux. Same rules as Windows: one process, named by PID
// AND executable path (and start time when given), checked and signalled
// through one pidfd so a reused PID can never be hit. Only an ordinary
// user's own programs: never uid < 1000, system directories, the agent, or
// a login / desktop session process. SIGTERM, then SIGKILL after 5 seconds.
public sealed class LinuxProcessTerminationAdapter : IEnforcementAdapter
{
    private const long PidfdOpen = 434, PidfdSendSignal = 424; // same numbers on x64 and arm64
    private const int Term = 15, Kill = 9;
    private static readonly string[] ProtectedRoots = { "/usr/lib/systemd", "/lib/systemd", "/usr/sbin", "/sbin", "/usr/libexec", "/usr/lib/openssh", "/opt/aegis-dlp" };
    private static readonly HashSet<string> SessionPrograms = new(StringComparer.Ordinal)
    {
        "systemd", "dbus-daemon", "dbus-broker", "gnome-shell", "gnome-session-binary", "gnome-session-b", "Xorg", "Xwayland", "kwin_wayland", "kwin_x11", "plasmashell",
        "ksmserver", "xfce4-session", "login", "sshd", "gdm-x-session", "gdm-wayland-session", "polkitd",
    };

    public EnforcementAdapterDescriptor Descriptor { get; } = new(
        "linux-process-termination", "1",
        new HashSet<string> { EnforcementActions.KillProcess }, new HashSet<string> { EnforcementTargetTypes.Process },
        "CAP_KILL and CAP_SYS_PTRACE (off by default: Agent:Linux:AllowProcessTermination)",
        "One process per request, ordinary users' programs only.", Reversible: false, VerificationAvailable: true,
        "pidfd_open, verify path and start time, SIGTERM, wait 5 s, SIGKILL, wait 2 s for exit.",
        "Mismatch or protection -> rejected; kernel refusal -> failed; exit is confirmed through the pidfd.");

    internal static string? Protected(int pid, int uid, string exe) =>
        pid <= 1 ? "protected_system_process"
        : pid == Environment.ProcessId ? "protected_agent_process"
        : uid < 1000 ? "protected_service_process"
        : SessionPrograms.Contains(Path.GetFileName(exe)) ? "protected_session_process"
        : ProtectedRoots.Append(AppContext.BaseDirectory.TrimEnd('/')).Any(r => exe.StartsWith(r + "/", StringComparison.Ordinal)) ? "protected_location" : null;

    public Task<AdapterOutcome> ExecuteAsync(EnforcementRequest request, CancellationToken ct) => Task.Run(() => Execute(request), ct);

    private static AdapterOutcome Execute(EnforcementRequest request)
    {
        if (!int.TryParse(request.TargetId, out var pid) || pid <= 0) return AdapterOutcome.Reject("invalid_pid", "The target must be a process id.");
        if (request.ProcessImagePath is not { } wanted || !wanted.StartsWith('/')) return AdapterOutcome.Reject("ambiguous_target", "The process must be identified by its full executable path as well as its id.");
        var fd = (int)Native.syscall(PidfdOpen, pid, 0, 0, 0);
        if (fd < 0) return AdapterOutcome.Fail("process_not_found", "No process with that id is running (it may have exited).", attempted: false);
        try
        {
            if (ProcFs.Exe(pid) is not { } exe || ProcFs.Uid(pid) is not { } uid || ProcFs.ReadStat(pid) is not { } stat)
                return AdapterOutcome.Reject("identity_unavailable", "The process's executable path could not be read; it was not terminated.");
            if (exe != wanted) return AdapterOutcome.Reject("identity_mismatch", "The process with that id is a different program now; it was not terminated.");
            if (request.ProcessStartTime is { } start && (new DateTimeOffset(ProcFs.StartTimeUtc(stat, ProcFs.BootTimeUtc())) - start).Duration() > TimeSpan.FromSeconds(2))
                return AdapterOutcome.Reject("identity_mismatch", "The process with that id started at a different time; it was not terminated.");
            if (Protected(pid, uid, exe) is { } why) return AdapterOutcome.Reject(why, "This process is protected and is never terminated by the agent.");
            // Everything above was read while the pidfd was held: if that
            // process had exited meanwhile, the signal below fails.
            if (request.Parameters.TryGetValue("dry_run", out var dry) && dry == "true")
                return new AdapterOutcome(EnforcementStatuses.Succeeded, false, false, "dry_run_ok", "Dry run: the process may be terminated; nothing was changed.", null, new Dictionary<string, string> { ["dry_run"] = "true" });
            foreach (var (signal, wait) in new[] { (Term, 5000), (Kill, 2000) })
            {
                if (Native.syscall(PidfdSendSignal, fd, signal, 0, 0) != 0)
                    return AdapterOutcome.Fail(Marshal.GetLastPInvokeError() == 1 ? "access_denied" : "terminate_failed", $"The kernel refused the signal (errno {Marshal.GetLastPInvokeError()}).", attempted: true);
                if (Native.WaitReadable(fd, wait)) return AdapterOutcome.Success("terminated", "The process was terminated and the kernel confirmed it exited.", verified: true);
            }
            return AdapterOutcome.Success("terminate_unconfirmed", "The signal was accepted but the process has not exited.", verified: false);
        }
        finally
        {
            Native.close(fd);
        }
    }
}
