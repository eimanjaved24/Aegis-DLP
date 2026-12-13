using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace EndpointDlp.Agent.Services;

// Windows sessions as the service (LocalSystem, Session 0) sees them, for
// user activity monitoring and USB console attribution. Read-only queries:
// nothing here changes, delays or blocks a logon, logoff or lock.
public interface IWindowsUserSessions
{
    // Sessions other than 0 that are active (a user can be at them) or
    // disconnected (RDP / switched-away users), with their user.
    IReadOnlyList<WindowsSessionSnapshot> Enumerate();
    WindowsSessionIdentity? Identify(int sessionId);
    // WTSGetActiveConsoleSessionId; -1 when there is none.
    int ActiveConsoleSessionId();
    DateTimeOffset BootTimeUtc();
}

[SupportedOSPlatform("windows")]
public sealed class WindowsUserSessions : IWindowsUserSessions
{
    private readonly Dictionary<int, (WindowsSessionIdentity Identity, DateTime At)> _cache = new();
    private readonly object _lock = new();
    // A session id's user cannot change without a logoff/logon; the cache is
    // short anyway so a reused id is re-read quickly.
    private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(2);

    public IReadOnlyList<WindowsSessionSnapshot> Enumerate()
    {
        var result = new List<WindowsSessionSnapshot>();
        IntPtr buffer;
        int count;
        try
        {
            if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out buffer, out count)) return result;
        }
        catch (DllNotFoundException)
        {
            return result;
        }
        try
        {
            var size = Marshal.SizeOf<WTS_SESSION_INFOW>();
            for (var i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<WTS_SESSION_INFOW>(buffer + i * size);
                if (info.SessionId == 0) continue;
                if (info.State is not (WTS_CONNECTSTATE_CLASS.WTSActive or WTS_CONNECTSTATE_CLASS.WTSDisconnected)) continue;
                var identity = Identify(info.SessionId);
                if (identity?.UserName is null) continue; // logon screen
                result.Add(new WindowsSessionSnapshot(identity, info.State == WTS_CONNECTSTATE_CLASS.WTSActive, IsLocked(info.SessionId)));
            }
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
        return result;
    }

    public WindowsSessionIdentity? Identify(int sessionId)
    {
        if (sessionId <= 0) return null;
        lock (_lock)
        {
            if (_cache.TryGetValue(sessionId, out var c) && DateTime.UtcNow - c.At < CacheTtl) return c.Identity;
        }
        WindowsSessionIdentity? identity;
        try
        {
            var user = QueryString(sessionId, WTS_INFO_CLASS.WTSUserName);
            if (string.IsNullOrEmpty(user))
            {
                return null;
            }
            var domain = QueryString(sessionId, WTS_INFO_CLASS.WTSDomainName);
            var name = string.IsNullOrEmpty(domain) ? user : $"{domain}\\{user}";
            var sid = TokenSid(sessionId);
            var kind = QueryProtocol(sessionId) switch { 0 => UserActivityValues.Console, 2 => UserActivityValues.Remote, _ => UserActivityValues.Unknown };
            identity = new WindowsSessionIdentity(sessionId, sid, name, AccountScope(domain), kind,
                sid is null ? UserActivityValues.SessionQuery : UserActivityValues.SessionToken);
        }
        catch (DllNotFoundException)
        {
            return null;
        }
        lock (_lock)
        {
            if (_cache.Count > 256) _cache.Clear();
            _cache[sessionId] = (identity, DateTime.UtcNow);
        }
        return identity;
    }

    // Logon / logoff can reuse an id for another user: forget it.
    public void Forget(int sessionId)
    {
        lock (_lock) _cache.Remove(sessionId);
    }

    public int ActiveConsoleSessionId()
    {
        try
        {
            var id = WTSGetActiveConsoleSessionId();
            return id == unchecked((int)0xFFFFFFFF) ? -1 : id;
        }
        catch (DllNotFoundException)
        {
            return -1;
        }
    }

    public DateTimeOffset BootTimeUtc() => DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);

    private static string AccountScope(string? domain)
    {
        if (string.IsNullOrEmpty(domain)) return "unknown";
        if (string.Equals(domain, Environment.MachineName, StringComparison.OrdinalIgnoreCase)) return "local";
        if (string.Equals(domain, "NT AUTHORITY", StringComparison.OrdinalIgnoreCase) || string.Equals(domain, "BUILTIN", StringComparison.OrdinalIgnoreCase)) return "local";
        return "domain";
    }

    // The session user's SID from the session's own primary token (needs
    // SE_TCB_NAME, which LocalSystem has). Null when not available.
    private static string? TokenSid(int sessionId)
    {
        if (!WTSQueryUserToken(sessionId, out var token)) return null;
        try
        {
            GetTokenInformation(token, 1 /* TokenUser */, IntPtr.Zero, 0, out var needed);
            if (needed <= 0 || needed > 4096) return null;
            var buffer = Marshal.AllocHGlobal(needed);
            try
            {
                if (!GetTokenInformation(token, 1, buffer, needed, out _)) return null;
                return new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        catch (Exception)
        {
            return null;
        }
        finally
        {
            CloseHandle(token);
        }
    }

    // WTSINFOEX = { DWORD Level; WTSINFOEX_LEVEL Data; }. The union holds
    // LARGE_INTEGER times, so it is 8-byte aligned: the level-1 data starts at
    // offset 8 -- SessionId @8, SessionState @12, SessionFlags @16,
    // WinStationName @20. (Reading @12 returns SessionState, 0 for every
    // active session, i.e. "locked": defect D1, seen on Windows 10 19045.)
    internal const int SessionFlagsOffset = 16;
    private const int MinInfoExBytes = SessionFlagsOffset + sizeof(int);

    // SessionFlags: WTS_SESSIONSTATE_LOCK 0 = locked, WTS_SESSIONSTATE_UNLOCK 1 =
    // unlocked, WTS_SESSIONSTATE_UNKNOWN -1 = unknown. (Windows 7 / Server 2008
    // R2 swap 0 and 1; the agent does not support them.)
    internal static bool? ParseLockFlag(ReadOnlySpan<byte> infoEx)
    {
        if (infoEx.Length < MinInfoExBytes) return null;
        if (System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(infoEx) != 1) return null; // level 1 only
        return System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(infoEx[SessionFlagsOffset..]) switch
        {
            0 => true,
            1 => false,
            _ => null,
        };
    }

    private static bool? IsLocked(int sessionId)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, WTS_INFO_CLASS.WTSSessionInfoEx, out var buffer, out var bytes)) return null;
        try
        {
            if (bytes < MinInfoExBytes) return null;
            var head = new byte[MinInfoExBytes];
            Marshal.Copy(buffer, head, 0, head.Length);
            return ParseLockFlag(head);
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    private static int QueryProtocol(int sessionId)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, WTS_INFO_CLASS.WTSClientProtocolType, out var buffer, out var bytes)) return -1;
        try
        {
            return bytes >= 2 ? Marshal.ReadInt16(buffer) : -1;
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    private static string? QueryString(int sessionId, WTS_INFO_CLASS infoClass)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, infoClass, out var buffer, out var bytes)) return null;
        try
        {
            return bytes > 2 ? Marshal.PtrToStringUni(buffer) : null;
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    private enum WTS_INFO_CLASS
    {
        WTSUserName = 5,
        WTSDomainName = 7,
        WTSClientProtocolType = 16,
        WTSSessionInfoEx = 25,
    }

    private enum WTS_CONNECTSTATE_CLASS
    {
        WTSActive, WTSConnected, WTSConnectQuery, WTSShadow, WTSDisconnected, WTSIdle, WTSListen, WTSReset, WTSDown, WTSInit,
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WTS_SESSION_INFOW
    {
        public int SessionId;
        public IntPtr pWinStationName;
        public WTS_CONNECTSTATE_CLASS State;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSEnumerateSessionsW(IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int pCount);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WTSQuerySessionInformationW(IntPtr hServer, int sessionId, WTS_INFO_CLASS infoClass, out IntPtr ppBuffer, out int pBytesReturned);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(int sessionId, out IntPtr token);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);

    [DllImport("kernel32.dll")]
    private static extern int WTSGetActiveConsoleSessionId();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int infoClass, IntPtr info, int length, out int returned);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}

// Raised (on the Service Control Manager's thread) for every session change
// Windows reports to the service. Handlers must not block: Windows is in the
// middle of a logon / logoff / lock.
public sealed class SessionChangeNotifications
{
    public event Action<SessionChangeKind, int, DateTimeOffset>? Changed;

    public void Report(SessionChangeKind kind, int sessionId) => Changed?.Invoke(kind, sessionId, DateTimeOffset.UtcNow);
}

// Who a USB device plugged in now can be attributed to: the user of the
// ACTIVE, UNLOCKED CONSOLE session (a device is plugged in physically, at
// the console) -- never a remote session, never a locked or empty console,
// never "the last active user". Otherwise the device event stays
// device-level. Only while monitor_user_activity is on.
public sealed record ConsoleAttribution(string Attribution, string? UserName, string? UserSid, int? SessionId)
{
    public static readonly ConsoleAttribution NoUser = new("no_console_user", null, null, null);
    public static readonly ConsoleAttribution LockedConsole = new("console_locked", null, null, null);
    public static readonly ConsoleAttribution Unavailable = new("unavailable", null, null, null);

    public static ConsoleAttribution Decide(int consoleSessionId, IReadOnlyList<WindowsSessionSnapshot> sessions)
    {
        if (consoleSessionId <= 0) return NoUser;
        var s = sessions.FirstOrDefault(x => x.Identity.SessionId == consoleSessionId);
        if (s is null || !s.Connected || s.Identity.UserName is null || s.Identity.IsServiceAccount) return NoUser;
        if (s.Identity.SessionKind == UserActivityValues.Remote) return NoUser;
        return s.Locked switch
        {
            true => LockedConsole,
            null => Unavailable, // Windows did not say whether it is locked: do not guess
            false => new ConsoleAttribution("console_session", s.Identity.UserName, s.Identity.UserSid, s.Identity.SessionId),
        };
    }
}

// Who a browser event belongs to: the account of the BROWSER PROCESS's own
// token (process_token), with the process's Windows session -- never the
// console user or the last active user. unresolved when the token cannot be
// read (process gone, access denied) or is a service account. Only while
// monitor_user_activity is on; otherwise events carry no attribution, as
// before.
public sealed record ProcessAttribution(string Attribution, string? UserName, string? UserSid, int? SessionId)
{
    public static readonly ProcessAttribution Unresolved = new("unresolved", null, null, null);
}

public interface IProcessAttributor
{
    // Null when attribution is off (monitor_user_activity disabled).
    ProcessAttribution? Attribute(int processId);
}

public sealed class ProcessAttributor : IProcessAttributor
{
    private readonly IProcessInfoResolver _processes;
    private readonly UserActivityPolicyState _policy;
    private readonly Func<int, int?> _sessionOf;

    public ProcessAttributor(IProcessInfoResolver processes, UserActivityPolicyState policy, Func<int, int?>? sessionOf = null)
    {
        _processes = processes;
        _policy = policy;
        _sessionOf = sessionOf ?? ProcessSession;
    }

    public ProcessAttribution? Attribute(int processId)
    {
        var policy = _policy.Current;
        if (!policy.Active) return null;
        if (processId <= 0) return ProcessAttribution.Unresolved;
        ProcessInfo info;
        try
        {
            info = _processes.Resolve(processId);
        }
        catch (Exception)
        {
            return ProcessAttribution.Unresolved;
        }
        var name = UserActivityValues.Printable(info.User, 256);
        int? session = null;
        try
        {
            session = _sessionOf(processId);
        }
        catch (Exception)
        {
            session = null;
        }
        if (session is < 0 or > 65535) session = null;
        if (info.UserStatus != "resolved" || name is null || UserActivityValues.IsServiceName(name) || policy.Settings.IsExcluded(name))
        {
            return ProcessAttribution.Unresolved with { SessionId = session };
        }
        return new ProcessAttribution("process_token", name, null, session);
    }

    private static int? ProcessSession(int processId) =>
        OperatingSystem.IsWindows() && ProcessIdToSessionId((uint)processId, out var s) ? (int)s : null;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);
}
