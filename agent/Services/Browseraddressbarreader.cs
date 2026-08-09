using System.Runtime.InteropServices;
using System.Windows.Automation;
using Microsoft.Extensions.Logging;

namespace EndpointDlp.Agent.Services;

/// <summary>
/// Reads the address bar text from a monitored browser's main window at
/// the moment a file-open dialog is detected -- this replaces
/// DnsQueryMonitor as BrowserUploadDetector's "Layer 2" corroboration
/// signal (see that class's remarks for why it was retired). Uses the same
/// UI Automation mechanism FileDialogWatcher already uses successfully for
/// the filename field, applied to a different control.
///
/// WHY THIS INSTEAD OF DNS/ETW CORRELATION:
///  - No elevated/Administrator privileges needed -- starting a real-time
///    ETW trace session requires an elevated process token (or
///    LocalSystem), which broke ad-hoc `dotnet run` testing entirely
///    (UnauthorizedAccessException). UI Automation reads don't have that
///    requirement -- FileDialogWatcher already proves this works
///    unelevated.
///  - No caching/timing window to miss -- DNS corroboration depended on a
///    fresh DNS query happening to fall inside a ~20s window around the
///    dialog closing, which silently failed whenever the OS already had
///    the hostname cached from an earlier visit. Reading the address bar
///    is a direct read of current state, not a race against a network
///    event that may or may not fire again.
///  - No domain-coverage guessing -- DNS correlation required knowing in
///    advance which exact hostname an upload POST would target (which is
///    often NOT the domain the page itself is on, e.g. an upload API
///    subdomain vs. the page's own domain). The address bar shows the page
///    the user was actually looking at, which is arguably a clearer
///    "destination" for a DLP console anyway.
///
/// WHAT THIS DOES NOT PROVE: same caveat as everywhere else in this
/// milestone -- "the address bar showed X when the dialog closed" is
/// corroboration, not confirmation of where a file went. The address bar
/// could reflect a page the user navigated away from without submitting
/// anything, or (rarely) unsubmitted text the user typed but didn't
/// navigate to yet.
///
/// WINDOW RESOLUTION -- WHY OWNER-HANDLE, NOT JUST PROCESS ID:
/// The first version of this matched the browser's main window by
/// (ProcessId + known ClassName) among the Desktop's top-level children,
/// using the SAME process ID FileDialogWatcher captures for the dialog
/// itself. Live testing on a real Edge build showed that process ID does
/// NOT reliably own any top-level window at all -- i.e. the native file
/// picker is shown from a different OS process (plausibly a sandboxed
/// utility process) than the one that owns the actual browser window with
/// the address bar, mirroring the exact same category of problem
/// DnsQueryMonitor hit (dialog process != the process doing the thing you
/// actually want to correlate against).
///
/// The fix: FileDialogWatcher now captures the dialog's native OWNER
/// window handle (Win32 GetWindow(hwnd, GW_OWNER)) at dialog-OPEN time,
/// while the dialog is guaranteed to still exist. That's Windows' own
/// window-ownership link, set by whoever invoked the dialog -- it points
/// directly at the real browser window regardless of which process either
/// window happens to run in, sidestepping the process-boundary guessing
/// game entirely. This class resolves that handle straight to an
/// AutomationElement via AutomationElement.FromHandle, with a short
/// bounded walk further up the owner chain in case the immediate owner is
/// an intermediate wrapper rather than the main frame itself.
///
/// The original PID+ClassName Desktop search is kept as a fallback ONLY
/// (for the case where no owner handle was captured, e.g.
/// NativeWindowHandle was 0) -- not because it's expected to work when the
/// owner-handle path fails, but because degrading to "no address bar
/// found" is preferable to throwing, and it costs nothing to leave in.
///
/// NOT VERIFIED ON A REAL WINDOWS MACHINE AFTER THIS CHANGE (same caveat
/// as FileDialogWatcher and the DnsQueryMonitor code originally replaced
/// here -- no Windows/UI Automation available in this environment).
/// Confirm before relying on it:
///  - "OmniboxViewViews" (ClassName) is CONFIRMED correct via live testing
///    against a real Chrome build (window resolution via the owner-handle
///    fix above, plus a DumpEditControls diagnostic dump, together showed
///    it directly: Name "Address and search bar", Value the actual page
///    URL). The commonly-documented "Chrome_OmniboxView" was tried first
///    and confirmed WRONG (zero matches) on that same build -- kept as a
///    cautionary note, not used anywhere anymore. A Name-contains-"address"
///    fallback (FindAddressBarControl) exists in case ClassName drifts on
///    a different Chrome/Edge version.
///  - "urlbar-input" is the commonly-documented AutomationId for
///    Firefox's address bar -- same caveat.
///  - Address bar text can be ELIDED by the browser (showing e.g.
///    "drive.google.com" instead of the full URL) depending on the
///    browser's "show full website address" setting -- treat the result
///    as a hostname/page hint, not a guaranteed full URL. TryExtractHost
///    tolerates both a full URL and a bare host/host+path elided value.
/// </summary>
public static class BrowserAddressBarReader
{
    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

    private const uint GW_OWNER = 4;
    private const int MaxOwnerChainHops = 5;

    // Main-frame window classes for the browsers BrowserProcessMonitor
    // already monitors (chrome, msedge, firefox) -- deliberately does NOT
    // include "#32770" (the file dialog's own class), so this never
    // mistakes the dialog itself for the browser's main window.
    private static readonly HashSet<string> BrowserMainWindowClassNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Chrome_WidgetWin_1", // Chrome and Edge (Chromium) main browser window
        "MozillaWindowClass", // Firefox main browser window
    };

    // Returns the address bar's current displayed text for the browser
    // window that owned the file dialog, or null if no matching
    // window/control could be found. `dialogOwnerWindowHandle` (from
    // BrowserFileDialogDetection.DialogOwnerWindowHandle) is the primary
    // lookup path -- see class remarks for why this replaced a
    // ProcessId-based search. `logger` is optional purely so this stays
    // usable from a quick console/test harness without a DI logger on
    // hand -- BrowserUploadDetector always passes its own logger in
    // practice.
    public static string? TryGetAddressBarText(
        int browserProcessId,
        string browserProcessName,
        long dialogOwnerWindowHandle,
        ILogger? logger = null)
    {
        try
        {
            var browserWindow = ResolveViaOwnerHandle(dialogOwnerWindowHandle, logger)
                ?? FindMainBrowserWindow(browserProcessId, logger);

            if (browserWindow is null)
            {
                // Both paths already logged specifics.
                return null;
            }

            string windowClassName;
            string windowName;
            try
            {
                windowClassName = browserWindow.Current.ClassName;
                windowName = browserWindow.Current.Name;
            }
            catch (ElementNotAvailableException)
            {
                logger?.LogDebug("Resolved browser main window disappeared before it could be read (pid {Pid}).", browserProcessId);
                return null;
            }

            var isFirefox = string.Equals(browserProcessName, "firefox", StringComparison.OrdinalIgnoreCase);

            var addressBar = FindAddressBarControl(browserWindow, isFirefox, logger);
            if (addressBar is null)
            {
                logger?.LogDebug(
                    "Found browser main window (class '{Class}', title '{Title}'), but no descendant matched any known address-bar control ({Match}). Either the ClassName/AutomationId/Name heuristics don't match this browser build, or the omnibox wasn't reachable via UI Automation from this window.",
                    windowClassName, windowName,
                    isFirefox ? "AutomationId=urlbar-input" : "ClassName=OmniboxViewViews, or Name containing 'address'");

                if (logger?.IsEnabled(LogLevel.Debug) == true)
                {
                    DumpEditControls(browserWindow, logger);
                }

                return null;
            }

            if (addressBar.TryGetCurrentPattern(ValuePattern.Pattern, out var patternObj) &&
                patternObj is ValuePattern valuePattern)
            {
                var text = valuePattern.Current.Value;
                if (string.IsNullOrWhiteSpace(text))
                {
                    logger?.LogDebug("Address-bar control found (pid {Pid}) but its Value pattern returned empty text.", browserProcessId);
                    return null;
                }
                return text.Trim();
            }

            logger?.LogDebug("Address-bar control found (pid {Pid}) but it doesn't support the Value pattern.", browserProcessId);
            return null;
        }
        catch (ElementNotAvailableException ex)
        {
            // Window/control already gone by the time we got here -- same
            // "already exited/closed" reasoning FileDialogWatcher and
            // BrowserProcessMonitor use elsewhere.
            logger?.LogDebug(ex, "Address-bar read for pid {Pid} hit an already-closed window/control.", browserProcessId);
            return null;
        }
        catch (Exception ex)
        {
            // Best-effort corroboration layered on top of the
            // Medium-confidence file-dialog detection, which must keep
            // working on its own even if this fails for any reason (wrong
            // ClassName/AutomationId on this browser build, UI Automation
            // hiccup, etc.) -- same "never take down the core signal for a
            // corroboration feature" principle DnsQueryMonitor used. Logged
            // (not silently swallowed) so a real bug here is still visible
            // in agent.log with Debug logging on.
            logger?.LogDebug(ex, "Address-bar read failed unexpectedly for pid {Pid}.", browserProcessId);
            return null;
        }
    }

    // Layered address-bar control lookup -- ClassName-exact first, then a
    // Name-contains fallback, since a single hardcoded ClassName has
    // already been wrong once (see class remarks): the commonly-documented
    // "Chrome_OmniboxView" turned out not to match a real Chrome/Edge
    // build at all; live testing (DumpEditControls output) found the real
    // control has ClassName "OmniboxViewViews" and Name "Address and
    // search bar" instead. Mirrors FileDialogWatcher's own layered
    // by-AutomationId / by-Name fallback for the filename field, for the
    // same reason: a single exact-match assumption is fragile across
    // browser versions, so degrade gracefully instead of an all-or-nothing
    // match.
    private static AutomationElement? FindAddressBarControl(AutomationElement browserWindow, bool isFirefox, ILogger? logger)
    {
        if (isFirefox)
        {
            // Not yet independently re-confirmed the way the Chrome/Edge
            // value below now has been -- same caveat as the class remarks.
            return browserWindow.FindFirst(
                TreeScope.Descendants,
                new PropertyCondition(AutomationElement.AutomationIdProperty, "urlbar-input"));
        }

        // Layer 1 -- live-confirmed ClassName for Chrome/Edge (Chromium).
        var byClassName = browserWindow.FindFirst(
            TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ClassNameProperty, "OmniboxViewViews"));
        if (byClassName is not null)
        {
            return byClassName;
        }

        logger?.LogDebug("ClassName 'OmniboxViewViews' didn't match -- falling back to a Name-based search among Edit controls.");

        // Layer 2 fallback -- PropertyCondition only supports exact match,
        // and the accessible Name is locale-dependent text ("Address and
        // search bar" in English), so this can't be expressed as a single
        // PropertyCondition; scan Edit-type descendants (same bounded
        // scope as DumpEditControls) for one whose Name contains
        // "address", case-insensitive.
        AutomationElementCollection edits;
        try
        {
            edits = browserWindow.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit));
        }
        catch (ElementNotAvailableException)
        {
            return null;
        }

        foreach (AutomationElement edit in edits)
        {
            try
            {
                if (edit.Current.Name.Contains("address", StringComparison.OrdinalIgnoreCase))
                {
                    return edit;
                }
            }
            catch (ElementNotAvailableException)
            {
                // Try the next one.
            }
        }

        return null;
    }

    // Diagnostic only, called when the exact ClassName/AutomationId match
    // fails -- dumps every Edit-type descendant of the browser window
    // (ClassName, AutomationId, Name, current Value) so the real address
    // bar control's identifying properties on THIS browser build can be
    // read off the log, instead of guessing a third string to match on.
    // Same "dump everything for diagnosis" pattern FileDialogWatcher
    // already uses for the filename field. Scoped to ControlType.Edit
    // specifically (not a full descendant dump) to keep this reasonably
    // fast even on a page with a large accessibility tree; capped at
    // MaxDumpedControls for the same reason -- if the address bar isn't in
    // the first batch, that's itself informative (it means Edit controls
    // are numerous enough that this dump approach needs tightening, e.g.
    // scoping to a toolbar-region ancestor first).
    private const int MaxDumpedControls = 40;

    private static void DumpEditControls(AutomationElement browserWindow, ILogger logger)
    {
        try
        {
            var editCondition = new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit);
            var edits = browserWindow.FindAll(TreeScope.Descendants, editCondition);

            logger.LogDebug("Dumping Edit-type controls in the browser window for diagnosis ({Count} found, showing up to {Max}):", edits.Count, MaxDumpedControls);

            var shown = 0;
            foreach (AutomationElement edit in edits)
            {
                if (shown >= MaxDumpedControls)
                {
                    logger.LogDebug("  ... {Remaining} more not shown", edits.Count - shown);
                    break;
                }

                try
                {
                    var c = edit.Current;
                    var value = "?";
                    if (edit.TryGetCurrentPattern(ValuePattern.Pattern, out var vp))
                    {
                        value = ((ValuePattern)vp).Current.Value;
                    }
                    logger.LogDebug(
                        "  [{Index}] ClassName='{ClassName}' AutomationId='{AutomationId}' Name='{Name}' Value='{Value}'",
                        shown + 1, c.ClassName, c.AutomationId, c.Name, value);
                }
                catch (ElementNotAvailableException)
                {
                    logger.LogDebug("  [{Index}] (unavailable)", shown + 1);
                }

                shown++;
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Edit-control dump itself failed -- not fatal, just means no extra diagnostic info this time.");
        }
    }

    // Best-effort extraction of a bare host from address-bar text, which
    // may be a full URL ("https://drive.google.com/drive/folders/...") or
    // an elided display value with no scheme ("drive.google.com/folders/..."
    // or just "drive.google.com") depending on the browser's "show full
    // website address" setting. Returns null if nothing host-shaped could
    // be parsed (e.g. the omnibox held in-progress typed text rather than
    // a navigated address).
    public static string? TryExtractHost(string addressBarText)
    {
        var candidate = addressBarText.Trim();
        if (candidate.Length == 0)
        {
            return null;
        }

        if (!candidate.Contains("://", StringComparison.Ordinal))
        {
            candidate = "https://" + candidate;
        }

        return Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host)
            ? uri.Host
            : null;
    }

    // Primary resolution path: walk from the dialog's captured owner
    // handle, via AutomationElement.FromHandle, checking whether it's
    // already a known browser main-window ClassName. If the immediate
    // owner is an intermediate wrapper window instead of the main frame,
    // walks further up the owner chain (bounded to MaxOwnerChainHops) via
    // GetWindow(hwnd, GW_OWNER) again. Returns null (falling back to
    // FindMainBrowserWindow) if the handle is 0, unresolvable, or the
    // chain never reaches a known browser main-window class within the
    // hop limit.
    private static AutomationElement? ResolveViaOwnerHandle(long ownerWindowHandle, ILogger? logger)
    {
        if (ownerWindowHandle == 0)
        {
            logger?.LogDebug("No dialog owner window handle was captured -- falling back to the process-id-based window search.");
            return null;
        }

        var current = new IntPtr(ownerWindowHandle);

        for (var hop = 0; hop < MaxOwnerChainHops && current != IntPtr.Zero; hop++)
        {
            AutomationElement element;
            try
            {
                element = AutomationElement.FromHandle(current);
            }
            catch (Exception ex)
            {
                logger?.LogDebug(ex, "AutomationElement.FromHandle failed for owner-chain handle {Handle} (hop {Hop}) -- falling back to the process-id-based window search.", current, hop);
                return null;
            }

            string className;
            try
            {
                className = element.Current.ClassName;
            }
            catch (ElementNotAvailableException)
            {
                logger?.LogDebug("Owner-chain window {Handle} (hop {Hop}) was already gone -- falling back to the process-id-based window search.", current, hop);
                return null;
            }

            if (BrowserMainWindowClassNames.Contains(className))
            {
                logger?.LogDebug("Resolved browser main window via dialog owner handle after {Hops} hop(s): class '{Class}'.", hop + 1, className);
                return element;
            }

            logger?.LogDebug(
                "Owner-chain window {Handle} (hop {Hop}) has class '{Class}', not a known browser main-window class -- walking to its owner next.",
                current, hop, className);

            current = GetWindow(current, GW_OWNER);
        }

        logger?.LogDebug(
            "Owner chain from handle {Handle} never reached a known browser main-window class within {MaxHops} hop(s) -- falling back to the process-id-based window search.",
            new IntPtr(ownerWindowHandle), MaxOwnerChainHops);
        return null;
    }

    // FALLBACK ONLY -- see class remarks for why this alone wasn't
    // sufficient (a real Edge build showed the dialog's own process
    // doesn't reliably own any top-level window at all). Finds the
    // top-level main browser window owned by browserProcessId; if more
    // than one matches, prefers whichever is currently the foreground
    // window.
    private static AutomationElement? FindMainBrowserWindow(int browserProcessId, ILogger? logger)
    {
        var condition = new AndCondition(
            new PropertyCondition(AutomationElement.ProcessIdProperty, browserProcessId),
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window));

        var candidates = AutomationElement.RootElement.FindAll(TreeScope.Children, condition);
        if (candidates.Count == 0)
        {
            logger?.LogDebug(
                "No top-level Window-type element owned by pid {Pid} was found at all under the Desktop root.",
                browserProcessId);
            return null;
        }

        AutomationElement? first = null;
        var seenClassNames = new List<string>();
        var foregroundHandle = GetForegroundWindow();

        foreach (AutomationElement candidate in candidates)
        {
            string className;
            try
            {
                className = candidate.Current.ClassName;
            }
            catch (ElementNotAvailableException)
            {
                continue;
            }

            seenClassNames.Add(className);

            if (!BrowserMainWindowClassNames.Contains(className))
            {
                continue;
            }

            first ??= candidate;

            if (new IntPtr(candidate.Current.NativeWindowHandle) == foregroundHandle)
            {
                return candidate;
            }
        }

        if (first is null)
        {
            logger?.LogDebug(
                "Found {Count} top-level window(s) owned by pid {Pid}, but none matched a known browser main-window ClassName. ClassNames seen: {ClassNames}",
                candidates.Count, browserProcessId, seenClassNames.Count == 0 ? "(none readable)" : string.Join(", ", seenClassNames));
        }

        return first;
    }
}