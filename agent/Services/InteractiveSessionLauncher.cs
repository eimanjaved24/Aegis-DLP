using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace EndpointDlp.Agent.Services;

// Crosses from this agent's own process -- always Session 0, since the
// agent runs as a LocalSystem Windows Service (see Program.cs's
// AddWindowsService call and install.ps1's New-Service with no
// -Credential, which defaults to LocalSystem) -- into the currently
// active interactive user's own session, for the one operation that
// genuinely requires it: locking that user's workstation.
//
// user32.dll!LockWorkStation() called directly from this process always
// fails with ERROR_ACCESS_DENIED (5) when run for real as an installed
// LocalSystem service: Windows' own service-session isolation (every
// version since Vista) means a LocalSystem service process has no access
// to any interactive window station, full stop -- this was confirmed
// live (real installed service, SessionId 0, interactive desktop
// SessionId 7, real Win32 error 5) before this class existed. See
// RemoteCommandWorker's git history for that investigation. It is not a
// bug in the previous error-handling fix -- that fix correctly reported
// the failure instead of a false success; it just couldn't make the
// underlying capability exist.
//
// The fix: launch a momentary, single-purpose re-invocation of this same
// agent executable -- never a separate binary, never arbitrary
// caller-supplied input, only ever the fixed HelperArgument below --
// directly onto the active console session's own interactive desktop,
// running as that session's own already-logged-on user. WTSQueryUserToken
// hands back the token Windows already maintains for that session; no
// password or credential is ever read, stored, or handled here. The
// helper does nothing but call LockWorkStation() once, from the correct
// session this time, and exit with a code that says exactly what
// happened; this class waits for it and only ever reports success if
// that exit code says the lock genuinely happened -- same "verify, don't
// assume" discipline this agent uses everywhere else (see
// WindowsPrintEnforcer's pause+delete check, UpdateWorker's hash+
// signature gate).
[SupportedOSPlatform("windows")]
public static class InteractiveSessionLauncher
{
    // Fixed, internal-only invocation marker. Program.cs checks for
    // exactly this one literal argument before any normal host/service
    // startup runs -- a process launched this way never becomes the full
    // six-worker agent, and this is the *only* value ever passed on that
    // command line, never anything derived from the remote command or
    // any other external input. This is what keeps the helper mode from
    // ever becoming a general-purpose "run arbitrary command" primitive.
    public const string HelperArgument = "--internal-lock-workstation-helper";

    private const uint NO_ACTIVE_SESSION = 0xFFFFFFFF;
    private const int HelperTimeoutMs = 10_000;

    public static bool IsHelperInvocation(string[] args) =>
        args.Length == 1 && string.Equals(args[0], HelperArgument, StringComparison.Ordinal);

    // --- Helper-side: runs inside the momentary child process, already
    //     relaunched into the interactive session by the code below.
    //     Program.cs calls this and exits with whatever it returns --
    //     0 means LockWorkStation() genuinely succeeded; anything else is
    //     the real Win32 error that made it fail. Same TRUE-but-still-
    //     failed check as the original fix, just now running in a
    //     process that actually has an interactive desktop to lock. -----
    public static int RunHelperAndReturnExitCode()
    {
        var ok = LockWorkStation();
        if (!ok)
        {
            var error = Marshal.GetLastWin32Error();
            return error != 0 ? error : 1;
        }

        // LockWorkStation() can return TRUE while still setting a
        // non-zero last Win32 error -- a TRUE return with an error code
        // means the lock did NOT actually happen, so this must still be
        // treated as failure, not success (this is exactly the defect
        // the original fix addressed; it applies here too).
        var lastError = Marshal.GetLastWin32Error();
        return lastError;
    }

    // --- Service-side: called from RemoteCommandWorker.
    //     Determines the active console session, obtains its user's own
    //     token, and launches this same executable (with HelperArgument)
    //     onto that session's interactive desktop, then waits for it and
    //     reports exactly what its exit code says. --------------------
    public static async Task<(bool success, string result)> LockActiveInteractiveSessionAsync(CancellationToken ct)
    {
        var sessionId = WTSGetActiveConsoleSessionId();
        if (sessionId == NO_ACTIVE_SESSION)
        {
            return (false, "No interactive user session is currently active at the console (e.g. sitting at the logon screen) -- nothing to lock.");
        }

        // SE_TCB_NAME is required for WTSQueryUserToken to succeed at all
        // (LocalSystem holds this privilege but it is disabled by
        // default, like every Windows privilege). SE_ASSIGN_PRIMARYTOKEN_NAME
        // and SE_INCREASE_QUOTA_NAME are what CreateProcessAsUser needs
        // for a token that represents a different user than the caller;
        // CreateProcessAsUser will silently self-enable these two if
        // present-but-disabled, but this enables all three explicitly
        // and disables them again immediately after, so the privilege
        // window is deliberate and visible here rather than implicit.
        using var privilegeGuard = EnabledPrivileges.TryEnable(
            out var privilegeError,
            "SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege");
        if (privilegeGuard is null)
        {
            return (false, $"Could not enable the privileges required to reach the interactive session: {privilegeError}");
        }

        if (!WTSQueryUserToken(sessionId, out var userToken) || userToken.IsInvalid)
        {
            return (false, $"WTSQueryUserToken failed (Win32 error {Marshal.GetLastWin32Error()}).");
        }

        using (userToken)
        {
            const uint desiredAccess = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID;

            if (!DuplicateTokenEx(
                    userToken,
                    desiredAccess,
                    IntPtr.Zero,
                    SECURITY_IMPERSONATION_LEVEL.SecurityImpersonation,
                    TOKEN_TYPE.TokenPrimary,
                    out var primaryToken) || primaryToken.IsInvalid)
            {
                return (false, $"DuplicateTokenEx failed (Win32 error {Marshal.GetLastWin32Error()}).");
            }

            using (primaryToken)
            {
                using var environmentBlock = CreateUserEnvironmentBlock(primaryToken, out var envError);
                if (environmentBlock is null)
                {
                    return (false, $"CreateEnvironmentBlock failed (Win32 error {envError}).");
                }

                var exePath = Environment.ProcessPath;
                if (string.IsNullOrEmpty(exePath))
                {
                    return (false, "Could not resolve this agent's own executable path to relaunch as the interactive-session helper.");
                }

                // StringBuilder, not string: CreateProcessAsUserW is
                // documented to modify its command-line buffer in place,
                // so it must never be a read-only literal.
                var commandLine = new StringBuilder($"\"{exePath}\" {HelperArgument}", 1024);

                var startupInfo = new STARTUPINFO
                {
                    cb = Marshal.SizeOf<STARTUPINFO>(),
                    lpDesktop = "winsta0\\default",
                };

                var created = CreateProcessAsUser(
                    primaryToken,
                    null,
                    commandLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                    environmentBlock.DangerousGetHandle(),
                    null,
                    ref startupInfo,
                    out var processInfo);

                if (!created)
                {
                    return (false, $"CreateProcessAsUser failed (Win32 error {Marshal.GetLastWin32Error()}).");
                }

                using var threadHandle = new SafeProcessHandle(processInfo.hThread, ownsHandle: true);
                using var processHandle = new SafeProcessHandle(processInfo.hProcess, ownsHandle: true);

                return await WaitForHelperAsync(processHandle, ct);
            }
        }
    }

    private static async Task<(bool success, string result)> WaitForHelperAsync(SafeProcessHandle processHandle, CancellationToken ct)
    {
        // No async native wait is used here (RegisterWaitForSingleObject
        // would work but adds real complexity for a helper that in
        // practice exits in well under a second); polling
        // WaitForSingleObject with a short timeout on a background task
        // keeps this simple and still fully cancellable/bounded.
        var waited = 0;
        const int pollMs = 100;
        while (waited < HelperTimeoutMs)
        {
            ct.ThrowIfCancellationRequested();
            var waitResult = WaitForSingleObject(processHandle, (uint)pollMs);
            if (waitResult == WAIT_OBJECT_0)
            {
                if (!GetExitCodeProcess(processHandle, out var exitCode))
                {
                    return (false, $"Helper process exited but its exit code could not be read (Win32 error {Marshal.GetLastWin32Error()}).");
                }

                return exitCode == 0
                    ? (true, "Workstation locked (via interactive-session helper).")
                    : (false, $"Interactive-session helper reported failure (Win32 error {exitCode}).");
            }

            waited += pollMs;
            await Task.Delay(1, ct); // yield without adding real latency on top of the native wait above
        }

        TryTerminate(processHandle);
        return (false, $"Interactive-session helper did not exit within {HelperTimeoutMs}ms -- treating as failed, not assuming success.");
    }

    private static void TryTerminate(SafeProcessHandle processHandle)
    {
        try
        {
            TerminateProcess(processHandle, 1);
        }
        catch
        {
            // Best-effort only -- a helper that won't even terminate
            // cleanly has already been reported as a timeout failure;
            // nothing further to do here.
        }
    }

    // --- Long-lived per-session helper (clipboard / screen text) ------
    //
    // Same token path as lock_workstation above, with two differences: the
    // helper is launched into a given session (not only the console one)
    // and is NOT waited for -- it keeps running until the service tells it
    // to stop or its pipe closes. Its command line is this executable, the
    // fixed SessionHelperArgument and a pipe name this service generated
    // (validated against SessionHelperPipe's exact format by both sides);
    // nothing from any external input. lock_workstation's own code path is
    // untouched.
    public const string SessionHelperArgument = "--internal-session-helper";

    private const uint BELOW_NORMAL_PRIORITY_CLASS = 0x00004000;

    public static bool IsSessionHelperInvocation(string[] args) =>
        args.Length == 2
        && string.Equals(args[0], SessionHelperArgument, StringComparison.Ordinal)
        && SessionHelperPipe.IsValidPipeName(args[1]);

    // The SID of the user logged on to sessionId -- what the helper will
    // run as, and so the only non-SYSTEM principal its pipe admits.
    public static SecurityIdentifier? TryGetSessionUserSid(int sessionId, out string? error)
    {
        using var privilegeGuard = EnabledPrivileges.TryEnable(out var privilegeError, "SeTcbPrivilege");
        if (privilegeGuard is null)
        {
            error = $"Could not enable SeTcbPrivilege: {privilegeError}";
            return null;
        }

        if (!WTSQueryUserToken((uint)sessionId, out var userToken) || userToken.IsInvalid)
        {
            error = $"WTSQueryUserToken failed (Win32 error {Marshal.GetLastWin32Error()}).";
            return null;
        }

        using (userToken)
        using (var identity = new WindowsIdentity(userToken.DangerousGetHandle()))
        {
            error = identity.User is null ? "The session token has no user SID." : null;
            return identity.User;
        }
    }

    // Returns the helper's process handle (the caller owns it) and id, or
    // null with a reason. Below-normal priority: OCR must never compete with
    // the user's foreground work.
    public static (SafeProcessHandle Process, int ProcessId)? TryLaunchSessionHelper(int sessionId, string pipeName, out string? error)
    {
        if (!SessionHelperPipe.IsValidPipeName(pipeName))
        {
            error = "Refusing to launch the session helper with an invalid pipe name.";
            return null;
        }

        using var privilegeGuard = EnabledPrivileges.TryEnable(
            out var privilegeError,
            "SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege");
        if (privilegeGuard is null)
        {
            error = $"Could not enable the privileges required to reach the interactive session: {privilegeError}";
            return null;
        }

        if (!WTSQueryUserToken((uint)sessionId, out var userToken) || userToken.IsInvalid)
        {
            error = $"WTSQueryUserToken failed (Win32 error {Marshal.GetLastWin32Error()}).";
            return null;
        }

        using (userToken)
        {
            const uint desiredAccess = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID;
            if (!DuplicateTokenEx(userToken, desiredAccess, IntPtr.Zero, SECURITY_IMPERSONATION_LEVEL.SecurityImpersonation,
                    TOKEN_TYPE.TokenPrimary, out var primaryToken) || primaryToken.IsInvalid)
            {
                error = $"DuplicateTokenEx failed (Win32 error {Marshal.GetLastWin32Error()}).";
                return null;
            }

            using (primaryToken)
            {
                using var environmentBlock = CreateUserEnvironmentBlock(primaryToken, out var envError);
                if (environmentBlock is null)
                {
                    error = $"CreateEnvironmentBlock failed (Win32 error {envError}).";
                    return null;
                }

                var exePath = Environment.ProcessPath;
                if (string.IsNullOrEmpty(exePath))
                {
                    error = "Could not resolve this agent's own executable path.";
                    return null;
                }

                var commandLine = new StringBuilder($"\"{exePath}\" {SessionHelperArgument} {pipeName}", 1024);
                var startupInfo = new STARTUPINFO
                {
                    cb = Marshal.SizeOf<STARTUPINFO>(),
                    lpDesktop = "winsta0\\default",
                };

                if (!CreateProcessAsUser(primaryToken, null, commandLine, IntPtr.Zero, IntPtr.Zero, false,
                        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | BELOW_NORMAL_PRIORITY_CLASS,
                        environmentBlock.DangerousGetHandle(), null, ref startupInfo, out var processInfo))
                {
                    error = $"CreateProcessAsUser failed (Win32 error {Marshal.GetLastWin32Error()}).";
                    return null;
                }

                using (new SafeProcessHandle(processInfo.hThread, ownsHandle: true)) { }
                error = null;
                return (new SafeProcessHandle(processInfo.hProcess, ownsHandle: true), processInfo.dwProcessId);
            }
        }
    }

    public static bool HasExited(SafeProcessHandle process) => WaitForSingleObject(process, 0) == WAIT_OBJECT_0;

    // The exit code once the process has exited; null while it runs.
    public static int? TryGetExitCode(SafeProcessHandle process) =>
        HasExited(process) && GetExitCodeProcess(process, out var code) ? code : null;

    public static void Terminate(SafeProcessHandle process) => TryTerminate(process);

    private static SafeEnvironmentBlockHandle? CreateUserEnvironmentBlock(SafeAccessTokenHandle token, out int win32Error)
    {
        if (!CreateEnvironmentBlock(out var block, token, false))
        {
            win32Error = Marshal.GetLastWin32Error();
            return null;
        }

        win32Error = 0;
        return new SafeEnvironmentBlockHandle(block);
    }

    // ---------------------------------------------------------------
    // Win32 interop. Structs/signatures verified against Microsoft Learn
    // (wtsapi32/WTSQueryUserToken, securitybaseapi/DuplicateTokenEx,
    // processthreadsapi/CreateProcessAsUser, userenv/CreateEnvironmentBlock,
    // winbase/WTSGetActiveConsoleSessionId) before writing this file --
    // not assumed from memory.
    // ---------------------------------------------------------------

    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    private const uint WAIT_OBJECT_0 = 0x00000000;

    private const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
    private const uint TOKEN_DUPLICATE = 0x0002;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_ADJUST_DEFAULT = 0x0080;
    private const uint TOKEN_ADJUST_SESSIONID = 0x0100;

    private enum SECURITY_IMPERSONATION_LEVEL
    {
        SecurityAnonymous,
        SecurityIdentification,
        SecurityImpersonation,
        SecurityDelegation,
    }

    private enum TOKEN_TYPE
    {
        TokenPrimary = 1,
        TokenImpersonation = 2,
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out SafeAccessTokenHandle phToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        SafeAccessTokenHandle hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        SECURITY_IMPERSONATION_LEVEL impersonationLevel,
        TOKEN_TYPE tokenType,
        out SafeAccessTokenHandle phNewToken);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, SafeAccessTokenHandle hToken, bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUser(
        SafeAccessTokenHandle hToken,
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle hProcess, out int lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateProcess(SafeProcessHandle hProcess, uint uExitCode);

    // Owns the raw environment-block pointer CreateEnvironmentBlock
    // returns -- not a HANDLE, but still an unmanaged resource that must
    // be released via DestroyEnvironmentBlock, so it gets the same
    // SafeHandle treatment as every other native resource in this class.
    private sealed class SafeEnvironmentBlockHandle : SafeHandle
    {
        public SafeEnvironmentBlockHandle(IntPtr block) : base(IntPtr.Zero, true) => SetHandle(block);
        public override bool IsInvalid => handle == IntPtr.Zero;
        protected override bool ReleaseHandle() => DestroyEnvironmentBlock(handle);
    }

    // Enables the given privilege names on this process's own token for
    // the lifetime of the returned guard, and restores them to disabled
    // on Dispose -- so the enabled window is exactly as long as needed
    // and no longer, per the "only for the duration required" rule this
    // was built to satisfy, and never touches any token but this
    // service's own.
    private sealed class EnabledPrivileges : IDisposable
    {
        private readonly SafeAccessTokenHandle _processToken;
        private readonly string[] _names;

        private EnabledPrivileges(SafeAccessTokenHandle processToken, string[] names)
        {
            _processToken = processToken;
            _names = names;
        }

        public static EnabledPrivileges? TryEnable(out string? error, params string[] privilegeNames)
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out var processToken) || processToken.IsInvalid)
            {
                error = $"OpenProcessToken failed (Win32 error {Marshal.GetLastWin32Error()}).";
                return null;
            }

            foreach (var name in privilegeNames)
            {
                if (!TryAdjust(processToken, name, enable: true, out var adjustError))
                {
                    // Best-effort rollback of whatever was already enabled
                    // this call, then report the real failure.
                    foreach (var alreadyEnabled in privilegeNames)
                    {
                        if (alreadyEnabled == name) break;
                        TryAdjust(processToken, alreadyEnabled, enable: false, out _);
                    }

                    processToken.Dispose();
                    error = $"Enabling privilege '{name}' failed: {adjustError}";
                    return null;
                }
            }

            error = null;
            return new EnabledPrivileges(processToken, privilegeNames);
        }

        public void Dispose()
        {
            foreach (var name in _names)
            {
                TryAdjust(_processToken, name, enable: false, out _);
            }

            _processToken.Dispose();
        }

        private static bool TryAdjust(SafeAccessTokenHandle token, string privilegeName, bool enable, out string? error)
        {
            if (!LookupPrivilegeValue(null, privilegeName, out var luid))
            {
                error = $"LookupPrivilegeValue failed (Win32 error {Marshal.GetLastWin32Error()}).";
                return false;
            }

            var privileges = new TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = enable ? SE_PRIVILEGE_ENABLED : 0,
            };

            if (!AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero))
            {
                error = $"AdjustTokenPrivileges failed (Win32 error {Marshal.GetLastWin32Error()}).";
                return false;
            }

            // AdjustTokenPrivileges can return TRUE while not actually
            // having assigned the privilege (ERROR_NOT_ALL_ASSIGNED) --
            // the same "TRUE is not proof" lesson the original
            // LockWorkStation fix applied, deliberately reused here.
            var lastError = Marshal.GetLastWin32Error();
            if (enable && lastError == ERROR_NOT_ALL_ASSIGNED)
            {
                error = $"privilege '{privilegeName}' is not held by this process token (ERROR_NOT_ALL_ASSIGNED).";
                return false;
            }

            error = null;
            return true;
        }

        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const int ERROR_NOT_ALL_ASSIGNED = 1300;

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out SafeAccessTokenHandle tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeValue(string? lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(
            SafeAccessTokenHandle tokenHandle,
            [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
            ref TOKEN_PRIVILEGES newState,
            uint bufferLengthInBytes,
            IntPtr previousState,
            IntPtr returnLengthInBytes);
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool LockWorkStation();
}
