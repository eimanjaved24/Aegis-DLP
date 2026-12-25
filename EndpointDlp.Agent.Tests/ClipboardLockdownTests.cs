using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// disable_clipboard: the timed paste lockdown (FYP Module 8 automatic
// enforcement). Helper and supervisor behaviour are covered in
// PasteInterceptionTests and SessionHelperSupervisorTests.
public class ClipboardLockdownTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 22, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Activate_StartsALockdown_ThatEndsOnTime()
    {
        var s = new ClipboardLockdownState();
        Assert.False(s.IsActive(T0));
        var until = s.Activate(TimeSpan.FromMinutes(30), T0);
        Assert.Equal(T0.AddMinutes(30), until);
        Assert.True(s.IsActive(T0.AddMinutes(29)));
        Assert.False(s.IsActive(T0.AddMinutes(30)));
    }

    [Fact]
    public void Activate_ExtendsButNeverShortens()
    {
        var s = new ClipboardLockdownState();
        s.Activate(TimeSpan.FromMinutes(60), T0);
        Assert.Equal(T0.AddMinutes(60), s.Activate(TimeSpan.FromMinutes(5), T0));
        Assert.Equal(T0.AddMinutes(70), s.Activate(TimeSpan.FromMinutes(60), T0.AddMinutes(10)));
    }

    [Fact]
    public void Activate_RaisesChanged_AndRefusesOutOfRangeDurations()
    {
        var s = new ClipboardLockdownState();
        var raised = 0;
        s.Changed += () => raised++;
        s.Activate(TimeSpan.FromMinutes(1), T0);
        s.Clear();
        Assert.Equal(2, raised);
        Assert.Throws<ArgumentOutOfRangeException>(() => s.Activate(TimeSpan.Zero, T0));
        Assert.Throws<ArgumentOutOfRangeException>(() => s.Activate(TimeSpan.FromMinutes(ClipboardLockdownState.MaxMinutes + 1), T0));
    }

    [Theory]
    [InlineData(null, 30)]
    [InlineData("", 30)]
    [InlineData("1", 1)]
    [InlineData("240", 240)]
    public void ParseMinutes_AcceptsDefaultsAndRange(string? raw, int expected)
    {
        var p = raw is null ? null : new Dictionary<string, string> { ["minutes"] = raw };
        var (minutes, error) = ClipboardLockdownState.ParseMinutes(p);
        Assert.Null(error);
        Assert.Equal(expected, minutes);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("241")]
    [InlineData("-5")]
    [InlineData("1.5")]
    [InlineData("ten")]
    public void ParseMinutes_RefusesAnythingElse(string raw)
    {
        var (minutes, error) = ClipboardLockdownState.ParseMinutes(new Dictionary<string, string> { ["minutes"] = raw });
        Assert.Null(minutes);
        Assert.NotNull(error);
    }

    [Fact]
    public async Task HelperPolicy_PasteLockdown_RoundTrips_AndIsOmittedWhenOff()
    {
        var on = HelperPolicy.AllOff with { PasteLockdown = true };
        Assert.Null(on.Validate());
        Assert.Contains("paste_lockdown", System.Text.Encoding.UTF8.GetString(SessionHelperProtocol.Encode(on)));
        Assert.DoesNotContain("paste_lockdown", System.Text.Encoding.UTF8.GetString(SessionHelperProtocol.Encode(HelperPolicy.AllOff)));

        using var ms = new MemoryStream();
        await SessionHelperProtocol.WriteAsync(ms, on, default);
        ms.Position = 0;
        var back = await SessionHelperProtocol.ReadAsync(ms, SessionHelperProtocol.Direction.ServiceToHelper, default);
        Assert.Equal(on, back);
    }
}
