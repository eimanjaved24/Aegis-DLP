using System.Runtime.Versioning;
using EndpointDlp.WebcamPrivacy.Enforcement;
using EndpointDlp.WebcamPrivacy.Enforcement.Windows;

namespace EndpointDlp.Agent.Services;

// monitor_webcam in blackout mode (FYP-1 Module 3): covers the screen while a
// phone or camera is in front of the webcam. Runs inside the per-session
// helper (the only process that can draw on the user's desktop), driven
// directly by the webcam worker's confirmed detections -- no round trip to
// the service, so the screen goes black within one detection interval.
public interface IWebcamBlackout : IAsyncDisposable
{
    // A confirmed detection. Returns whether the screen is covered now.
    Task<bool> OnDetectionAsync(WebcamReport detection, CancellationToken ct);

    // Nothing has been seen for a while: uncover the screen.
    Task ClearAsync(CancellationToken ct);
}

// The overlay from WebcamPrivacy/Enforcement: PrivacyEnforcementController
// (decisions, timeout, restore rules, fail-open) over WpfBlackoutOverlay.
//   * Confirmed upstream: the worker's stabilizer already required several
//     frames, so one report is enough here.
//   * One blackout lasts at most BlackoutSeconds; it ends earlier when the
//     object leaves view (ClearAsync). If it is still in view after the
//     maximum, it is covered again after the library's 10 s cooldown.
//   * The user can always close it (Ctrl+Shift+R, Esc / Restore button,
//     Alt+F4), and any overlay error leaves the screen visible.
//   * Never captures, stores or shows an image.
[SupportedOSPlatform("windows")]
public sealed class OverlayWebcamBlackout : IWebcamBlackout
{
    private readonly WpfBlackoutOverlay _overlay;
    private readonly PrivacyEnforcementController _controller;
    private readonly int _cameraId;

    public OverlayWebcamBlackout(HelperWebcamPolicy policy)
    {
        _cameraId = policy.CameraId;
        _overlay = new WpfBlackoutOverlay();
        _overlay.WarmUp(); // the first blackout must not wait for WPF to start
        _controller = new PrivacyEnforcementController(Options(policy), _overlay, new Win32DisplayProvider());
    }

    internal static PrivacyEnforcementOptions Options(HelperWebcamPolicy policy) => new()
    {
        Enabled = true,
        BlackoutEnabled = true,
        // the worker applies the policy's confidence threshold before reporting
        MinimumConfidence = 0,
        RequiredConsecutiveDetections = 1,
        BlackoutDurationSeconds = Math.Clamp(policy.BlackoutSeconds, 5, PrivacyEnforcementOptions.MaxBlackoutDurationSeconds),
        RestoreOnDetectionClear = true,
        ManualOverrideEnabled = true,
        MonitorAllDisplays = true,
        ShowStatusMessage = true,
    };

    public async Task<bool> OnDetectionAsync(WebcamReport detection, CancellationToken ct)
    {
        var decision = await _controller.HandleDetectionAsync(ToEvent(detection, _cameraId, DateTimeOffset.UtcNow), ct);
        return decision.Action is EnforcementAction.BlackoutActivated or EnforcementAction.AlreadyActive;
    }

    internal static PrivacyDetectionEvent ToEvent(WebcamReport detection, int cameraId, DateTimeOffset now) => new()
    {
        EventId = Guid.NewGuid().ToString(),
        DetectionType = detection.DetectionClass ?? WebcamDetectionClasses.Phone,
        Confidence = Math.Clamp(detection.Confidence ?? 0, 0, 1),
        DetectedAt = now,
        CameraId = $"camera-{cameraId}",
        Confirmed = true,
    };

    public Task ClearAsync(CancellationToken ct) => _controller.ClearDetectionAsync(ct);

    public async ValueTask DisposeAsync()
    {
        await _controller.DisposeAsync(); // restores the screen first
        await _overlay.DisposeAsync();
    }
}
