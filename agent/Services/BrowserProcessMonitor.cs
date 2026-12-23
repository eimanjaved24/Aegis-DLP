using System.Diagnostics;

namespace EndpointDlp.Agent.Services;

// Identifies whether a given process ID belongs to a browser
// BrowserUploadDetector monitors. Standalone from BrowserUploadDetector
// itself since a future milestone (clipboard-into-browser, browser
// extension install detection, etc.) would want the same "is this PID a
// monitored browser" check without depending on the file-dialog-watching
// code.
public static class BrowserProcessMonitor
{
    // Process.ProcessName excludes the .exe suffix.
    // NOTE: this is the only place in the agent that currently needs a
    // "what counts as a browser" list -- if a future milestone
    // (clipboard-into-browser, a browser-extension-based upload blocker,
    // etc.) needs the same concept, promote this to a shared list instead
    // of letting each detector maintain its own, same principle as
    // BrowserUploadMonitoredExtensions reusing block_file_copy's list
    // rather than re-declaring one.
    private static readonly HashSet<string> MonitoredBrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome",
        "msedge",
        "firefox",
    };

    public static bool IsMonitoredName(string? processName) =>
        processName is not null && MonitoredBrowserProcessNames.Contains(processName);

    // Whether a process a session helper named really is that browser, in
    // that session. Null: the process has already exited.
    public static bool? IsBrowserInSession(int processId, string browserName, int sessionId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            return process.SessionId == sessionId && string.Equals(process.ProcessName, browserName, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    // Checks whether the given process ID belongs to a monitored browser.
    // Returns false (rather than throwing) if the process has already
    // exited by the time we check -- this happens often since dialogs can
    // close fast relative to our handler running.
    public static bool IsBrowserProcess(int processId, out string processName)
    {
        processName = string.Empty;
        try
        {
            using var process = Process.GetProcessById(processId);
            if (MonitoredBrowserProcessNames.Contains(process.ProcessName))
            {
                processName = process.ProcessName;
                return true;
            }
            return false;
        }
        catch (ArgumentException)
        {
            // No process with this ID -- it already exited.
            return false;
        }
        catch (InvalidOperationException)
        {
            // Process exited between GetProcessById and reading ProcessName.
            return false;
        }
    }

    // Diagnostic-only helper: returns the process name for any PID
    // regardless of whether it's a monitored browser, so unexpected dialogs
    // can be logged with useful context while troubleshooting.
    public static string TryGetAnyProcessName(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            return process.ProcessName;
        }
        catch (ArgumentException)
        {
            return "(exited)";
        }
        catch (InvalidOperationException)
        {
            return "(exited)";
        }
    }
}
