using System.Runtime.InteropServices;

namespace EndpointDlp.Agent.Services;

// The agent runs as a Windows Service under LocalSystem, so
// Environment.UserName always reports "SYSTEM" rather than whoever is
// actually sitting at the machine. This queries the OS session table via
// wtsapi32 instead -- the same API `query user` uses -- to find who's
// logged in at the active console session.
public static class LoggedInUserResolver
{
    private enum WTS_INFO_CLASS
    {
        WTSUserName = 5,
        WTSDomainName = 7,
    }

    [DllImport("kernel32.dll")]
    private static extern int WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQuerySessionInformation(
        IntPtr hServer, int sessionId, WTS_INFO_CLASS wtsInfoClass, out IntPtr ppBuffer, out int pBytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);

    // Returns "DOMAIN\username", or null if no one is logged in at the
    // console (locked/logged-off screens still count as logged in; only an
    // empty session table returns null).
    public static string? GetActiveConsoleUser()
    {
        try
        {
            var sessionId = WTSGetActiveConsoleSessionId();
            if (sessionId == -1) return null;

            var userName = QuerySessionString(sessionId, WTS_INFO_CLASS.WTSUserName);
            if (string.IsNullOrEmpty(userName)) return null;

            var domain = QuerySessionString(sessionId, WTS_INFO_CLASS.WTSDomainName);
            return string.IsNullOrEmpty(domain) ? userName : $"{domain}\\{userName}";
        }
        catch (DllNotFoundException)
        {
            // Non-Windows host (e.g. running the agent under a test runner).
            return null;
        }
    }

    private static string? QuerySessionString(int sessionId, WTS_INFO_CLASS infoClass)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, infoClass, out var buffer, out var bytesReturned))
        {
            return null;
        }

        try
        {
            return bytesReturned > 1 ? Marshal.PtrToStringAnsi(buffer) : null;
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }
}
