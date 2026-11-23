namespace EndpointDlp.WebcamPrivacy.Enforcement;

// One monitor, in physical pixels in virtual-screen coordinates.
public sealed record DisplayInfo(string DeviceName, int Left, int Top, int Width, int Height, bool IsPrimary);

public interface IDisplayProvider
{
    IReadOnlyList<DisplayInfo> GetDisplays();
}

public static class DisplaySelector
{
    // Primary monitor only, or every monitor. Drops zero-sized entries and
    // duplicates. If no monitor is flagged primary, the first one is used.
    // Empty when there is nothing usable (the controller then fails open).
    public static IReadOnlyList<DisplayInfo> Select(IReadOnlyList<DisplayInfo>? displays, bool allDisplays)
    {
        if (displays is null) return [];
        var usable = displays
            .Where(d => d is not null && d.Width > 0 && d.Height > 0)
            .DistinctBy(d => (d.Left, d.Top, d.Width, d.Height))
            .ToList();
        if (usable.Count == 0) return [];
        if (allDisplays) return usable;
        return [usable.FirstOrDefault(d => d.IsPrimary) ?? usable[0]];
    }
}

public sealed record OverlayRequest(
    IReadOnlyList<DisplayInfo> Displays,
    // Null = plain black, no text.
    string? Title,
    string? Message,
    bool ShowManualRestore,
    // The overlay closes itself after this long no matter what the
    // controller does: the backstop if the controller is stuck or gone.
    TimeSpan MaxLifetime);

public enum OverlayUserActionKind
{
    // Restore button / Esc (only offered when manual override is enabled).
    ManualRestore,
    // Ctrl+Shift+R. Always available.
    EmergencyRestore,
    // The user closed an overlay window (e.g. Alt+F4). Always allowed.
    ClosedByUser,
    // The overlay hit its own MaxLifetime and closed itself.
    SelfExpired,
}

public sealed class OverlayUserActionEventArgs(OverlayUserActionKind kind) : EventArgs
{
    public OverlayUserActionKind Kind { get; } = kind;
}

// The visual half of enforcement. Real implementation: Windows/WpfBlackoutOverlay.
// Tests use a fake. Implementations must:
//  * never capture, save or display screenshots or webcam frames;
//  * never install global keyboard/mouse hooks or block system input;
//  * close themselves after MaxLifetime even if HideAsync is never called;
//  * let the user close them (UserAction is raised when they do);
//  * raise UserAction off their UI thread.
public interface IBlackoutOverlay : IAsyncDisposable
{
    bool IsShown { get; }

    // Shows (or replaces) the overlay. Throws on failure; a failed or
    // cancelled show may leave partial windows up, which the caller removes
    // with HideAsync.
    Task ShowAsync(OverlayRequest request, CancellationToken cancellationToken);

    // Idempotent: hiding a hidden overlay is a no-op.
    Task HideAsync(CancellationToken cancellationToken);

    event EventHandler<OverlayUserActionEventArgs>? UserAction;
}
