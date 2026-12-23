using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Automation;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

/// <summary>
/// Watches for the Windows file-open dialog appearing on top of a
/// monitored browser process, and reads back the file the user selects.
///
/// This is the reliable core signal for browser upload detection: unlike
/// network correlation (see the root README's "8. Browser upload
/// detection" section for why that was deliberately not built here), this
/// tells you exactly which process, at exactly which moment, had exactly
/// which file in its filename field.
///
/// DESIGN DECISION -- why this reports at dialog-close time instead of
/// hooking an "Open" button (and why that approach was abandoned):
/// An "Open button invoke" approach was tried first, to get a precise
/// Open-vs-Cancel signal. Live testing showed the dialog's Open action is
/// not consistently identifiable: it sometimes exposes as ControlType.Pane
/// and sometimes AutomationId "1" collides with the first row of the file
/// list (ControlType.ListItem), because list items are commonly
/// index-numbered starting at 1. Matching on that ID risked occasionally
/// invoking the wrong element -- i.e. this tool could have ended up
/// triggering an action on an arbitrary file in the list, which is not
/// acceptable for a passive monitoring tool. That approach was dropped
/// rather than shipped as a flaky "fix".
///
/// Instead, this tracks the filename field's value live and reports
/// whatever it last held when the dialog closes, for ANY reason.
///
/// KNOWN LIMITATION FROM THAT TRADE-OFF (say this plainly, don't bury it):
/// this cannot distinguish "user clicked Open" from "user clicked
/// Cancel/pressed Escape after selecting a filename". If a
/// monitored-extension filename was sitting in the field when the dialog
/// closed for ANY reason, an event fires. That raises the false-positive
/// rate compared to a true Open-confirmed signal, and is reflected in every
/// emitted event's Notes field so downstream consumers aren't misled into
/// treating this as more certain than it is.
///
/// OTHER KNOWN LIMITATIONS:
///  - Only handles dialogs that raise a standard Window-opened UIA event; a
///    browser could in principle draw a fully custom in-page file picker
///    that never uses any OS dialog -- invisible to this.
///  - The edit control usually holds names only: no folder, and no extension
///    either while Explorer hides them (the default). FileDialogPathResolver
///    looks the full path up; if it can't, SelectedFilePath is the bare name.
///
/// Verified against a live prototype build on Windows 11 / Edge before
/// being ported into this agent -- see the root README's "8. Browser
/// upload detection" section, "Verifying it's working", for what that
/// testing covered and how to re-verify it in this agent.
/// </summary>
public sealed class FileDialogWatcher : IDisposable
{
    private readonly ILogger<FileDialogWatcher> _logger;
    private readonly Action<BrowserFileDialogDetection> _onDetection;
    // Whether a selected file (by extension, without the dot; null if it
    // has none) is in scope -- see BrowserUploadPolicySnapshot.IsInScope.
    private readonly Func<string?, bool> _isInScope;
    private readonly FileDialogPathResolver _paths = new();

    internal const string DetectionNotes =
        "A filename in scope was present in a browser file-picker dialog when it closed. " +
        "Cannot distinguish Open-confirmed from Cancelled -- see docs/browser-upload-security.md.";

    private AutomationEventHandler? _windowOpenedHandler;

    // Per-dialog state, keyed by the dialog's AutomationElement.
    private readonly Dictionary<AutomationElement, string?> _lastKnownFileName = new();
    private readonly Dictionary<AutomationElement, (int processId, string browserName, long ownerWindowHandle)> _dialogInfo = new();

    private readonly List<(AutomationElement element, AutomationProperty property, AutomationPropertyChangedEventHandler handler)> _valueHandlers = new();
    private readonly List<(AutomationElement element, AutomationEvent evt, AutomationEventHandler handler)> _closeHandlers = new();

    [DllImport("user32.dll")]
    private static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

    private const uint GW_OWNER = 4;

    public FileDialogWatcher(
        ILogger<FileDialogWatcher> logger,
        Action<BrowserFileDialogDetection> onDetection,
        Func<string?, bool> isInScope)
    {
        _logger = logger;
        _onDetection = onDetection;
        _isInScope = isInScope;
    }

    public void Start()
    {
        _windowOpenedHandler = OnWindowOpened;
        Automation.AddAutomationEventHandler(
            WindowPattern.WindowOpenedEvent,
            AutomationElement.RootElement,
            TreeScope.Subtree,
            _windowOpenedHandler);
    }

    public void Stop()
    {
        if (_windowOpenedHandler is not null)
        {
            Automation.RemoveAutomationEventHandler(
                WindowPattern.WindowOpenedEvent,
                AutomationElement.RootElement,
                _windowOpenedHandler);
            _windowOpenedHandler = null;
        }

        foreach (var (element, _, handler) in _valueHandlers)
        {
            try { Automation.RemoveAutomationPropertyChangedEventHandler(element, handler); }
            catch (ElementNotAvailableException) { }
        }
        _valueHandlers.Clear();

        foreach (var (element, evt, handler) in _closeHandlers)
        {
            try { Automation.RemoveAutomationEventHandler(evt, element, handler); }
            catch (ElementNotAvailableException) { }
        }
        _closeHandlers.Clear();

        _lastKnownFileName.Clear();
        _dialogInfo.Clear();
    }

    public void Dispose() => Stop();

    private void OnWindowOpened(object sender, AutomationEventArgs e)
    {
        if (sender is not AutomationElement dialogElement)
        {
            return;
        }

        try
        {
            var current = dialogElement.Current;
            var anyProcessName = BrowserProcessMonitor.TryGetAnyProcessName(current.ProcessId);

            _logger.LogDebug(
                "Window opened: class='{ClassName}' name='{Name}' process='{Process}' (pid {Pid})",
                current.ClassName, current.Name, anyProcessName, current.ProcessId);

            if (current.ClassName != "#32770")
            {
                return;
            }

            if (!BrowserProcessMonitor.IsBrowserProcess(current.ProcessId, out var browserName))
            {
                _logger.LogDebug(
                    "Class matched #32770 but process '{Process}' is not a monitored browser -- skipping",
                    anyProcessName);
                return;
            }

            _logger.LogDebug("Matched a file dialog for browser '{Browser}'", browserName);

            // Captured HERE, at open time, not at close time: the dialog's
            // native HWND is guaranteed valid right now, but may not be by
            // the time OnDetection eventually reads the address bar (well
            // after close). GW_OWNER is Windows' own window-ownership
            // link, set by whoever invoked the dialog -- it points at the
            // real browser window regardless of which OS process either
            // window belongs to, which matters because current.ProcessId
            // (this dialog's own process) is NOT reliably the same process
            // that owns the browser's main UI window (confirmed by live
            // testing -- see BrowserAddressBarReader's remarks).
            var dialogHandle = new IntPtr(current.NativeWindowHandle);
            var ownerHandle = dialogHandle != IntPtr.Zero ? GetWindow(dialogHandle, GW_OWNER) : IntPtr.Zero;
            _logger.LogDebug(
                "Dialog hwnd {DialogHandle}, owner hwnd {OwnerHandle}",
                dialogHandle, ownerHandle);

            _dialogInfo[dialogElement] = (current.ProcessId, browserName, ownerHandle.ToInt64());
            AttachFileNameValueTracking(dialogElement);
            AttachCloseHandler(dialogElement);
        }
        catch (ElementNotAvailableException)
        {
            // Dialog closed before we finished inspecting it -- fine, skip it.
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Unexpected exception in OnWindowOpened -- this window will not be watched.");
        }
    }

    private void AttachFileNameValueTracking(AutomationElement dialogElement)
    {
        var edit = FindFileNameEditControl(dialogElement);
        if (edit is null)
        {
            _logger.LogDebug("No Edit control found to track for filename value");
            return;
        }

        if (edit.TryGetCurrentPattern(ValuePattern.Pattern, out var initialPattern))
        {
            _lastKnownFileName[dialogElement] = ((ValuePattern)initialPattern).Current.Value;
        }

        AutomationPropertyChangedEventHandler handler = (sender, args) =>
        {
            if (args.Property != ValuePattern.ValueProperty || sender is not AutomationElement el)
            {
                return;
            }

            try
            {
                if (el.TryGetCurrentPattern(ValuePattern.Pattern, out var pattern))
                {
                    var value = ((ValuePattern)pattern).Current.Value;
                    _lastKnownFileName[dialogElement] = value;
                    _logger.LogDebug("Filename field changed: '{Value}'", value);
                }
            }
            catch (ElementNotAvailableException)
            {
                // Control disappeared mid-read -- the cached value we
                // already have is the best we'll get.
            }
        };

        Automation.AddAutomationPropertyChangedEventHandler(
            edit,
            TreeScope.Element,
            handler,
            ValuePattern.ValueProperty);

        _valueHandlers.Add((edit, ValuePattern.ValueProperty, handler));
        _logger.LogDebug("Filename value-change handler attached");
    }

    private void AttachCloseHandler(AutomationElement dialogElement)
    {
        AutomationEventHandler handler = (_, _) => HandleDialogClosed(dialogElement);

        Automation.AddAutomationEventHandler(
            WindowPattern.WindowClosedEvent,
            dialogElement,
            TreeScope.Element,
            handler);

        _closeHandlers.Add((dialogElement, WindowPattern.WindowClosedEvent, handler));
    }

    private void HandleDialogClosed(AutomationElement dialogElement)
    {
        _logger.LogDebug("Dialog closed -- checking last known filename value");

        _lastKnownFileName.TryGetValue(dialogElement, out var rawValue);
        _dialogInfo.TryGetValue(dialogElement, out var info);

        _lastKnownFileName.Remove(dialogElement);
        _dialogInfo.Remove(dialogElement);

        var valueHandlersForThisDialog = _valueHandlers.Where(h => Equals(h.element, dialogElement) || SafeIsDescendantOf(h.element, dialogElement)).ToList();
        foreach (var entry in valueHandlersForThisDialog)
        {
            try { Automation.RemoveAutomationPropertyChangedEventHandler(entry.element, entry.handler); }
            catch (ElementNotAvailableException) { }
            _valueHandlers.Remove(entry);
        }

        var closeHandlersForThisDialog = _closeHandlers.Where(h => Equals(h.element, dialogElement)).ToList();
        foreach (var entry in closeHandlersForThisDialog)
        {
            try { Automation.RemoveAutomationEventHandler(entry.evt, entry.element, entry.handler); }
            catch (ElementNotAvailableException) { }
            _closeHandlers.Remove(entry);
        }

        if (string.IsNullOrWhiteSpace(rawValue) || info == default)
        {
            _logger.LogDebug("No usable filename value at close time -- nothing to report");
            return;
        }

        _logger.LogDebug("Raw filename value at close: '{RawValue}'", rawValue);
        EmitDetectionsForRawValue(rawValue, info.processId, info.browserName, info.ownerWindowHandle);
    }

    private void EmitDetectionsForRawValue(string rawValue, int processId, string browserName, long ownerWindowHandle)
    {
        foreach (var path in _paths.Resolve(ParseSelectedFilePaths(rawValue).ToList()))
        {
            var extensionWithDot = SafeGetExtension(path);
            var extensionWithoutDot = string.IsNullOrEmpty(extensionWithDot)
                ? null
                : extensionWithDot.TrimStart('.');

            if (!_isInScope(extensionWithoutDot))
            {
                continue;
            }

            var detection = new BrowserFileDialogDetection
            {
                TimestampUtc = DateTime.UtcNow,
                BrowserProcessName = browserName,
                BrowserProcessId = processId,
                DialogOwnerWindowHandle = ownerWindowHandle,
                SelectedFilePath = path,
                SelectedFileExtension = extensionWithoutDot,
                Confidence = BrowserUploadConfidence.Medium,
                Notes = DetectionNotes
            };

            _onDetection(detection);
        }
    }

    internal static string? SafeGetExtension(string path)
    {
        try { return Path.GetExtension(path); }
        catch (ArgumentException) { return null; }
    }

    /// <summary>
    /// Handles the two common formats seen in the filename edit control: a
    /// single bare path, or multiple quoted filenames separated by spaces
    /// (e.g. "a.pdf" "b.docx"). Multi-select quoted entries are often
    /// filename-only, without a directory -- see class-level remarks.
    /// </summary>
    internal static IEnumerable<string> ParseSelectedFilePaths(string rawValue)
    {
        rawValue = rawValue.Trim();

        if (rawValue.Contains('"'))
        {
            var matches = System.Text.RegularExpressions.Regex.Matches(rawValue, "\"([^\"]+)\"");
            if (matches.Count > 0)
            {
                foreach (System.Text.RegularExpressions.Match m in matches)
                {
                    yield return m.Groups[1].Value;
                }
                yield break;
            }
        }

        yield return rawValue;
    }

    private static bool SafeIsDescendantOf(AutomationElement candidate, AutomationElement ancestor)
    {
        try
        {
            var walker = TreeWalker.ControlViewWalker;
            var node = walker.GetParent(candidate);
            while (node is not null)
            {
                if (Equals(node, ancestor)) return true;
                node = walker.GetParent(node);
            }
            return false;
        }
        catch (ElementNotAvailableException)
        {
            return false;
        }
    }

    private AutomationElement? FindFileNameEditControl(AutomationElement dialogElement)
    {
        var editCondition = new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit);
        AutomationElementCollection edits;
        try
        {
            edits = dialogElement.FindAll(TreeScope.Descendants, editCondition);
        }
        catch (ElementNotAvailableException)
        {
            return null;
        }

        _logger.LogDebug("Edit controls found in dialog: {Count}", edits.Count);

        // Confirmed by testing (not assumed): the file list's Name/Date
        // modified/Type/Size columns also match ControlType.Edit, but with
        // ClassName "UIProperty" -- those are per-row cell values, NOT the
        // filename input. The real filename box has ClassName "Edit" and a
        // stable AutomationId of "1148", with Name "File name:".
        AutomationElement? byId = null;
        AutomationElement? byName = null;
        AutomationElement? firstGenuineEdit = null;

        foreach (AutomationElement edit in edits)
        {
            try
            {
                var c = edit.Current;

                if (c.ClassName != "Edit")
                {
                    continue; // skip UIProperty list-cell pseudo-edits entirely
                }

                firstGenuineEdit ??= edit;

                if (c.AutomationId == "1148")
                {
                    byId = edit;
                }

                if (byName is null && c.Name.Contains("file name", StringComparison.OrdinalIgnoreCase))
                {
                    byName = edit;
                }
            }
            catch (ElementNotAvailableException)
            {
                // Try the next one.
            }
        }

        if (byId is not null)
        {
            _logger.LogDebug("Found filename field via AutomationId '1148'");
            return byId;
        }

        if (byName is not null)
        {
            _logger.LogDebug("Found filename field via Name containing 'File name'");
            return byName;
        }

        if (firstGenuineEdit is not null)
        {
            _logger.LogDebug("No exact match -- using first genuine Edit-class control (excluding UIProperty cells)");
            return firstGenuineEdit;
        }

        _logger.LogDebug("No genuine Edit-class control found at all -- dumping everything for diagnosis:");
        int i = 0;
        foreach (AutomationElement edit in edits)
        {
            i++;
            try
            {
                var c = edit.Current;
                string value = "?";
                if (edit.TryGetCurrentPattern(ValuePattern.Pattern, out var vp))
                {
                    value = ((ValuePattern)vp).Current.Value;
                }
                _logger.LogDebug(
                    "  [{Index}] Name='{Name}' AutomationId='{AutomationId}' ClassName='{ClassName}' Value='{Value}'",
                    i, c.Name, c.AutomationId, c.ClassName, value);
            }
            catch (ElementNotAvailableException)
            {
                _logger.LogDebug("  [{Index}] (unavailable)", i);
            }
        }

        return null;
    }
}