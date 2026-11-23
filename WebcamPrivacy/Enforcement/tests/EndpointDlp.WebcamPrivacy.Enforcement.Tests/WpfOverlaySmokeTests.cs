using EndpointDlp.WebcamPrivacy.Enforcement.Windows;
using Xunit;

namespace EndpointDlp.WebcamPrivacy.Enforcement.Tests;

// Real windows on the real desktop. Opt-in only, because it blacks out the
// screen for a few seconds: set AEGIS_OVERLAY_UI_TESTS=1 and run from an
// interactive, unlocked desktop session. Otherwise each test passes as a no-op.
public class WpfOverlaySmokeTests
{
    private static bool Enabled => Environment.GetEnvironmentVariable("AEGIS_OVERLAY_UI_TESTS") == "1";

    private static OverlayRequest Request(IReadOnlyList<DisplayInfo> displays, TimeSpan lifetime) =>
        new(displays, PrivacyEnforcementController.DefaultTitle, PrivacyEnforcementController.DefaultMessage, true, lifetime);

    [Fact]
    public void Display_enumeration_finds_exactly_one_primary()
    {
        if (!Enabled) return;
        var displays = new Win32DisplayProvider().GetDisplays();
        Assert.NotEmpty(displays);
        Assert.Single(displays, d => d.IsPrimary);
        Assert.All(displays, d => Assert.True(d.Width > 0 && d.Height > 0));
    }

    [Fact]
    public async Task Overlay_covers_each_monitor_topmost_and_hides_completely()
    {
        if (!Enabled) return;
        var displays = new Win32DisplayProvider().GetDisplays();
        await using var overlay = new WpfBlackoutOverlay();

        await overlay.ShowAsync(Request(displays, TimeSpan.FromSeconds(30)), CancellationToken.None);
        var diag = await overlay.GetDiagnosticsAsync();

        Assert.True(overlay.IsShown);
        Assert.Equal(displays.Count, diag.Count);
        foreach (var (d, w) in displays.Zip(diag))
        {
            Assert.True(w.Visible);
            Assert.True(w.Topmost);
            Assert.Equal((d.Left, d.Top, d.Width, d.Height), (w.Left, w.Top, w.Width, w.Height));
        }

        await overlay.HideAsync(CancellationToken.None);
        Assert.False(overlay.IsShown);
        Assert.Empty(await overlay.GetDiagnosticsAsync());
    }

    [Fact]
    public async Task Overlay_closes_itself_at_its_lifetime_limit()
    {
        if (!Enabled) return;
        var primary = new Win32DisplayProvider().GetDisplays().Where(d => d.IsPrimary).ToList();
        await using var overlay = new WpfBlackoutOverlay();
        var expired = new TaskCompletionSource<OverlayUserActionKind>();
        overlay.UserAction += (_, e) => expired.TrySetResult(e.Kind);

        await overlay.ShowAsync(Request(primary, TimeSpan.FromSeconds(2)), CancellationToken.None);

        Assert.Equal(OverlayUserActionKind.SelfExpired, await expired.Task.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.False(overlay.IsShown);
    }

    [Fact]
    public async Task Controller_with_real_overlay_restores_on_timeout()
    {
        if (!Enabled) return;
        await using var overlay = new WpfBlackoutOverlay();
        await using var controller = new PrivacyEnforcementController(
            new() { BlackoutDurationSeconds = 2, RequiredConsecutiveDetections = 1 }, overlay, new Win32DisplayProvider());

        var d = await controller.HandleDetectionAsync(new()
        {
            EventId = "smoke-001", DetectionType = "phone", Confidence = 0.95, DetectedAt = DateTimeOffset.UtcNow, Confirmed = true,
        });
        Assert.Equal(EnforcementAction.BlackoutActivated, d.Action);
        Assert.True(overlay.IsShown);

        await Harness.WaitUntil(() => controller.State.Status != EnforcementStatus.Active, 10_000);
        Assert.False(overlay.IsShown);
        Assert.Equal("timeout", controller.State.LastReason);
    }
}
