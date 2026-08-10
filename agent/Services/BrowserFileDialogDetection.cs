using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// What FileDialogWatcher hands to BrowserUploadDetector for one detected
// file-dialog selection, before it's translated into a
// BrowserUploadEventItem (Models/BrowserUploadModels.cs) and queued. Kept
// as its own internal type rather than building the wire model directly
// inside FileDialogWatcher: FileDialogWatcher's job is "what did the
// dialog show", not "how do we serialize that to the manager" -- occurred_at
// as a real DateTime here vs. an ISO-8601 string on the wire model is a
// small example of why keeping those concerns separate is worth the extra
// type.
public sealed class BrowserFileDialogDetection
{
    public required DateTime TimestampUtc { get; init; }
    public required string BrowserProcessName { get; init; }
    public required int BrowserProcessId { get; init; }

    // The dialog's native owner window handle (GetWindow(hwnd, GW_OWNER)),
    // captured at dialog-OPEN time while the dialog is guaranteed to still
    // exist -- 0 if unavailable. This is Windows' own window-ownership
    // link, set by whoever invoked the dialog, and points directly at the
    // real browser window regardless of which OS process either one runs
    // in. Needed because BrowserProcessId (the dialog's own process)
    // turned out NOT to reliably own the browser's main UI window on a
    // real Edge build -- see BrowserAddressBarReader's remarks. Agent-
    // internal only; never sent to the manager.
    public long DialogOwnerWindowHandle { get; init; }

    // Best-effort path/filename read from the dialog's filename field. May
    // be filename-only (no directory) for multi-select -- see
    // FileDialogWatcher's remarks before trusting this as a full path.
    public string? SelectedFilePath { get; init; }
    public string? SelectedFileExtension { get; init; }

    public required BrowserUploadConfidence Confidence { get; init; }

    // Human-readable justification for the confidence tier -- always
    // populate this, since "High" or "Medium" alone don't explain *why*,
    // and both a reviewer and the Browser Activity console page need that.
    public required string Notes { get; init; }
}