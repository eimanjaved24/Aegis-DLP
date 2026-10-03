using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

public class ClipboardPolicyStateTests
{
    private static PolicyItem Item(string type, bool enabled) =>
        new(Guid.NewGuid().ToString(), type, enabled, "2026-09-30T00:00:00Z");

    [Fact]
    public void NoClipboardPolicies_EverythingOff()
    {
        var s = ClipboardPolicySnapshot.FromPolicies(new[] { Item("block_usb_storage", true), Item("pii_discovery", true) });

        Assert.False(s.MonitoringActive);
        Assert.False(s.BlockingActive);
        Assert.Equal(ClipboardPolicySnapshot.Off, s);
    }

    [Fact]
    public void DisabledPoliciesPresent_EverythingOff()
    {
        var s = ClipboardPolicySnapshot.FromPolicies(new[] { Item("monitor_clipboard", false), Item("block_sensitive_clipboard", false) });

        Assert.False(s.MonitoringActive);
        Assert.False(s.BlockingActive);
    }

    [Fact]
    public void MonitorOnly_MonitorsWithoutBlocking()
    {
        var s = ClipboardPolicySnapshot.FromPolicies(new[] { Item("monitor_clipboard", true) });

        Assert.True(s.MonitoringActive);
        Assert.False(s.BlockingActive);
        Assert.False(s.MonitoringImpliedByBlocking);
    }

    [Fact]
    public void BlockWithoutMonitor_TurnsMonitoringOnAndSaysSo()
    {
        // Blocking depends on monitoring having scanned the clipboard, so
        // it can never be "on" while monitoring is off.
        var s = ClipboardPolicySnapshot.FromPolicies(new[] { Item("monitor_clipboard", false), Item("block_sensitive_clipboard", true) });

        Assert.True(s.BlockingActive);
        Assert.True(s.MonitoringActive);
        Assert.True(s.MonitoringImpliedByBlocking);
    }

    [Fact]
    public void BothOn()
    {
        var s = ClipboardPolicySnapshot.FromPolicies(new[] { Item("monitor_clipboard", true), Item("block_sensitive_clipboard", true) });

        Assert.True(s.MonitoringActive);
        Assert.True(s.BlockingActive);
        Assert.False(s.MonitoringImpliedByBlocking);
    }

    [Fact]
    public void State_StartsOff_AndReportsTransitions()
    {
        var state = new ClipboardPolicyState();
        Assert.Equal(ClipboardPolicySnapshot.Off, state.Current);

        Assert.True(state.Apply(new ClipboardPolicySnapshot(true, false)));
        Assert.True(state.Current.MonitoringActive);

        Assert.False(state.Apply(new ClipboardPolicySnapshot(true, false))); // unchanged

        Assert.True(state.Apply(new ClipboardPolicySnapshot(true, true)));
        Assert.True(state.Current.BlockingActive);

        Assert.True(state.Apply(ClipboardPolicySnapshot.Off));
        Assert.False(state.Current.MonitoringActive);
        Assert.False(state.Current.BlockingActive);
    }

    [Fact]
    public void State_IsPerInstance()
    {
        var a = new ClipboardPolicyState();
        var b = new ClipboardPolicyState();

        a.Apply(new ClipboardPolicySnapshot(true, true));

        Assert.True(a.Current.BlockingActive);
        Assert.Equal(ClipboardPolicySnapshot.Off, b.Current);
    }

    [Fact]
    public void BlockingGeneration_ChangesOnlyWhenBlockingTurnsOnOrOff()
    {
        var s = new ClipboardPolicyState();
        Assert.False(s.BlockingActive(out var g0));

        s.Apply(new ClipboardPolicySnapshot(true, false));   // monitoring only
        Assert.False(s.BlockingActive(out var g1));
        Assert.Equal(g0, g1);

        s.Apply(new ClipboardPolicySnapshot(true, true));    // blocking on
        Assert.True(s.BlockingActive(out var g2));
        Assert.NotEqual(g1, g2);

        s.Apply(new ClipboardPolicySnapshot(false, true));   // monitor flag changes, blocking stays on
        s.Apply(new ClipboardPolicySnapshot(false, true));   // same again
        Assert.True(s.BlockingActive(out var g3));
        Assert.Equal(g2, g3);

        s.Apply(ClipboardPolicySnapshot.Off);                // off...
        s.Apply(new ClipboardPolicySnapshot(true, true));    // ...and on: a new period
        Assert.True(s.BlockingActive(out var g4));
        Assert.NotEqual(g3, g4);
    }

    [Fact]
    public void ScreenText_OnlyEnabledByItsOwnEnabledPolicy()
    {
        Assert.False(ScreenTextPolicyState.IsEnabledIn(Array.Empty<PolicyItem>()));
        Assert.False(ScreenTextPolicyState.IsEnabledIn(new[] { Item("detect_screen_text", false) }));
        Assert.False(ScreenTextPolicyState.IsEnabledIn(new[] { Item("monitor_clipboard", true), Item("detect_phishing_url", true) }));
        Assert.True(ScreenTextPolicyState.IsEnabledIn(new[] { Item("detect_screen_text", true) }));
    }

    [Fact]
    public void ScreenTextState_StartsOffAndIsPerInstance()
    {
        var a = new ScreenTextPolicyState();
        var b = new ScreenTextPolicyState();
        Assert.False(a.Enabled);

        a.Enabled = true;
        Assert.False(b.Enabled);
    }
}
