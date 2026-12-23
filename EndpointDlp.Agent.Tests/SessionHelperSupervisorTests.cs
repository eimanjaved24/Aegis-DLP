using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// SessionHelperSupervisor's lifecycle decisions, with fake sessions and fake
// helper instances (no processes, no pipes).
public class SessionHelperSupervisorTests
{
    private sealed class FakeSessions : IInteractiveSessionSource
    {
        public List<InteractiveSessionInfo> Active { get; set; } = new();
        public int Calls { get; private set; }

        public IReadOnlyList<InteractiveSessionInfo> GetActiveSessions()
        {
            Calls++;
            return Active.ToList();
        }
    }

    private sealed class FakeInstance : IHelperInstance
    {
        public FakeInstance(InteractiveSessionInfo session, HelperPolicy policy)
        {
            Session = session;
            Policy = policy;
        }

        public InteractiveSessionInfo Session { get; }
        public TaskCompletionSource Done { get; } = new();
        public Task Completion => Done.Task;
        public HelperPolicy Policy { get; private set; }
        public List<HelperPolicy> Updates { get; } = new();
        public bool Stopped { get; private set; }
        public bool FailUpdates { get; set; }
        public bool SessionEndingReported { get; set; }

        // The helper noticed its session ending, said so, and exited.
        public void ExitForSessionEnd()
        {
            SessionEndingReported = true;
            Done.SetResult();
        }

        public Task UpdatePolicyAsync(HelperPolicy policy, CancellationToken ct)
        {
            if (FailUpdates) throw new IOException("pipe gone");
            Policy = policy;
            Updates.Add(policy);
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken ct)
        {
            Stopped = true;
            Done.TrySetResult();
            return Task.CompletedTask;
        }
    }

    private sealed class FakeFactory : IHelperInstanceFactory
    {
        public List<FakeInstance> Started { get; } = new();

        public IHelperInstance Start(InteractiveSessionInfo session, HelperPolicy policy)
        {
            var i = new FakeInstance(session, policy);
            Started.Add(i);
            return i;
        }
    }

    private sealed class Harness
    {
        public ClipboardPolicyState Clipboard { get; } = new();
        public ScreenTextPolicyState Screen { get; } = new();
        public FakeSessions Sessions { get; } = new();
        public FakeFactory Factory { get; } = new();
        public DateTime Now { get; set; } = new(2026, 9, 30, 10, 0, 0, DateTimeKind.Utc);
        public SessionLogoffNotifications Logoffs { get; } = new();
        public SessionHelperSupervisor Supervisor { get; }

        public Harness()
        {
            Supervisor = new SessionHelperSupervisor(Clipboard, Screen, Sessions, Factory,
                new StaticOptions(new AgentOptions { ScreenTextIntervalSeconds = 45 }), NullLogger<SessionHelperSupervisor>.Instance, Logoffs)
            {
                UtcNow = () => Now,
            };
        }

        public Task Tick() => Supervisor.TickAsync(default);
    }

    private sealed class StaticOptions : IOptionsMonitor<AgentOptions>
    {
        public StaticOptions(AgentOptions value) => CurrentValue = value;
        public AgentOptions CurrentValue { get; }
        public AgentOptions Get(string? name) => CurrentValue;
        public IDisposable? OnChange(Action<AgentOptions, string?> listener) => null;
    }

    private static readonly InteractiveSessionInfo Alice = new(2, "CORP\\alice");
    private static readonly InteractiveSessionInfo Bob = new(3, "CORP\\bob");

    [Fact]
    public async Task NoPolicy_NoHelpers_AndSessionsAreNotEvenEnumerated()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        await h.Tick();
        Assert.Empty(h.Factory.Started);
        Assert.Equal(0, h.Sessions.Calls);
    }

    [Fact]
    public async Task Policy_StartsOneHelperPerActiveSession_NeverSessionZero()
    {
        var h = new Harness();
        h.Sessions.Active.AddRange(new[] { Alice, Bob, new InteractiveSessionInfo(0, "SYSTEM"), Alice });
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));

        await h.Tick();
        await h.Tick();

        Assert.Equal(new[] { 2, 3 }, h.Factory.Started.Select(i => i.Session.SessionId).OrderBy(x => x));
        Assert.Equal(new HelperPolicy(true, false, false, 45), h.Factory.Started[0].Policy);
    }

    [Fact]
    public async Task ScreenTextAlone_AlsoStartsHelpers()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Screen.Enabled = true;
        await h.Tick();
        Assert.Equal(new HelperPolicy(false, false, true, 45), Assert.Single(h.Factory.Started).Policy);
    }

    [Fact]
    public async Task BlockingAlone_ImpliesWatching()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(false, true));
        await h.Tick();
        Assert.Equal(new HelperPolicy(true, true, false, 45, ClipboardSecuritySettings.Default.ToHelperPastePolicy()), Assert.Single(h.Factory.Started).Policy);
    }

    [Fact]
    public async Task PolicyChange_IsPushedToRunningHelpers()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, true));
        h.Screen.Enabled = true;
        await h.Tick();
        await h.Tick(); // unchanged -> not re-sent

        var i = Assert.Single(h.Factory.Started);
        Assert.Equal(new[] { new HelperPolicy(true, true, true, 45, ClipboardSecuritySettings.Default.ToHelperPastePolicy()) }, i.Updates);
    }

    [Fact]
    public async Task AllPoliciesOff_StopsEveryHelper()
    {
        var h = new Harness();
        h.Sessions.Active.AddRange(new[] { Alice, Bob });
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, true));
        await h.Tick();

        h.Clipboard.Apply(ClipboardPolicySnapshot.Off);
        await h.Tick();

        Assert.All(h.Factory.Started, i => Assert.True(i.Stopped));
        Assert.Empty(h.Supervisor.RunningSessions);
    }

    [Fact]
    public async Task Logoff_StopsThatSessionsHelperOnly()
    {
        var h = new Harness();
        h.Sessions.Active.AddRange(new[] { Alice, Bob });
        h.Screen.Enabled = true;
        await h.Tick();

        h.Sessions.Active.Remove(Bob);
        await h.Tick();

        Assert.False(h.Factory.Started.Single(i => i.Session == Alice).Stopped);
        Assert.True(h.Factory.Started.Single(i => i.Session == Bob).Stopped);
    }

    [Fact]
    public async Task DifferentUserInSameSessionId_GetsAFreshHelper()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Screen.Enabled = true;
        await h.Tick();

        h.Sessions.Active[0] = new InteractiveSessionInfo(2, "CORP\\mallory");
        await h.Tick(); // stop alice's
        await h.Tick(); // start mallory's

        Assert.True(h.Factory.Started[0].Stopped);
        Assert.Equal("CORP\\mallory", h.Factory.Started[1].Session.UserName);
    }

    [Fact]
    public async Task CrashingHelper_IsRestartedWithBackoff()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Screen.Enabled = true;

        await h.Tick();
        h.Factory.Started[0].Done.SetResult(); // crashed immediately
        await h.Tick();                          // noticed; backoff 5s
        await h.Tick();
        Assert.Single(h.Factory.Started);

        h.Now += TimeSpan.FromSeconds(5);
        await h.Tick();
        Assert.Equal(2, h.Factory.Started.Count);

        h.Factory.Started[1].Done.SetResult(); // crashed again -> 10s
        await h.Tick();
        h.Now += TimeSpan.FromSeconds(9);
        await h.Tick();
        Assert.Equal(2, h.Factory.Started.Count);
        h.Now += TimeSpan.FromSeconds(1);
        await h.Tick();
        Assert.Equal(3, h.Factory.Started.Count);
    }

    [Fact]
    public async Task UnexpectedExit_WhileSessionStaysActive_IsRestarted()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        h.Factory.Started[0].Done.SetResult(); // killed / crashed, no session_ending
        await h.Tick();
        h.Now += SessionHelperSupervisor.MinBackoff;
        await h.Tick();

        Assert.Equal(2, h.Factory.Started.Count);
        Assert.Equal(Alice, h.Factory.Started[1].Session);
        Assert.Equal(new[] { 2 }, h.Supervisor.RunningSessions);
    }

    [Fact]
    public async Task IntentionalStop_PolicyOff_IsNotRestarted()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        h.Clipboard.Apply(ClipboardPolicySnapshot.Off);
        for (var i = 0; i < 5; i++)
        {
            await h.Tick();
            h.Now += SessionHelperSupervisor.MaxBackoff;
        }

        Assert.True(Assert.Single(h.Factory.Started).Stopped);
        Assert.Empty(h.Supervisor.RunningSessions);
    }

    [Fact]
    public async Task IntentionalStop_ServiceShutdown_IsNotRestarted()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        await h.Supervisor.StopAllAsync("agent stopping");

        Assert.True(Assert.Single(h.Factory.Started).Stopped);
        Assert.Empty(h.Supervisor.RunningSessions);
    }

    // The installed-service logoff: the helper exits (having said why) while
    // Windows still lists the session as active for a few seconds.
    [Fact]
    public async Task SessionEnding_NoRestartIntoTheClosingSession()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        h.Factory.Started[0].ExitForSessionEnd();
        for (var i = 0; i < 6; i++) // 30 s with the session still listed
        {
            await h.Tick();
            h.Now += TimeSpan.FromSeconds(5);
        }

        Assert.Single(h.Factory.Started);
        Assert.Empty(h.Supervisor.RunningSessions);
    }

    [Fact]
    public async Task SessionEnding_ThenLogoffAndNewLogon_OnlyTheNewSessionGetsAHelper()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        h.Factory.Started[0].ExitForSessionEnd();
        await h.Tick();
        h.Now += TimeSpan.FromSeconds(5);
        h.Sessions.Active.Clear();                 // logoff finished
        await h.Tick();
        var aliceAgain = new InteractiveSessionInfo(4, "CORP\\alice");
        h.Sessions.Active.Add(aliceAgain);         // logged back on: new session id
        await h.Tick();

        Assert.Equal(2, h.Factory.Started.Count);
        Assert.Equal(aliceAgain, h.Factory.Started[1].Session);
        Assert.Equal(new[] { 4 }, h.Supervisor.RunningSessions); // nothing left for session 2
    }

    [Fact]
    public async Task SessionEnding_ButSessionStillActiveAfterGrace_IsRestarted()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        h.Factory.Started[0].ExitForSessionEnd(); // claimed, but the session never ends
        await h.Tick();
        h.Now += SessionHelperSupervisor.SessionEndingGrace - TimeSpan.FromSeconds(1);
        await h.Tick();
        Assert.Single(h.Factory.Started);

        h.Now += TimeSpan.FromSeconds(1);
        await h.Tick();
        Assert.Equal(2, h.Factory.Started.Count);
        Assert.Equal(new[] { 2 }, h.Supervisor.RunningSessions);
    }

    [Fact]
    public async Task SessionEnding_ThenAnotherUserGetsTheSameSessionId_StartsImmediately()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        h.Factory.Started[0].ExitForSessionEnd();
        await h.Tick();
        var mallory = new InteractiveSessionInfo(2, "CORP\\mallory");
        h.Sessions.Active[0] = mallory;
        await h.Tick();

        Assert.Equal(mallory, h.Factory.Started[1].Session);
    }

    [Fact]
    public async Task SessionEnding_ReportIsForgottenWhenPolicyGoesOff()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();
        h.Factory.Started[0].ExitForSessionEnd();
        await h.Tick();

        h.Clipboard.Apply(ClipboardPolicySnapshot.Off);
        await h.Tick();
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        Assert.Equal(2, h.Factory.Started.Count);
    }

    // Windows' own logoff report (SCM session-change) -- the case the
    // installed test hit: the helper was ended before it could say anything.
    [Fact]
    public async Task WindowsLogoff_StopsTheHelper_AndNothingIsRestartedIntoTheClosingSession()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        h.Logoffs.ReportLoggedOff(2);
        for (var i = 0; i < 6; i++) // still listed for 30 s
        {
            await h.Tick();
            h.Now += TimeSpan.FromSeconds(5);
        }

        Assert.True(Assert.Single(h.Factory.Started).Stopped);
        Assert.Empty(h.Supervisor.RunningSessions);
    }

    [Fact]
    public async Task WindowsLogoff_AfterTheHelperAlreadyDied_NoRestart()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        h.Factory.Started[0].Done.SetResult(); // killed by the logoff, said nothing
        await h.Tick();                          // looks like a crash: backoff 5 s
        h.Logoffs.ReportLoggedOff(2);            // ...then Windows reports the logoff
        h.Now += SessionHelperSupervisor.MinBackoff;
        await h.Tick();
        h.Now += SessionHelperSupervisor.MinBackoff;
        await h.Tick();

        Assert.Single(h.Factory.Started);
    }

    [Fact]
    public async Task WindowsLogoff_ArrivingAfterARelaunch_StopsTheRelaunchedHelper()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();
        h.Factory.Started[0].Done.SetResult();
        await h.Tick();
        h.Now += SessionHelperSupervisor.MinBackoff;
        await h.Tick();                           // relaunched (logoff not reported yet)
        Assert.Equal(2, h.Factory.Started.Count);

        h.Logoffs.ReportLoggedOff(2);
        await h.Tick();

        Assert.True(h.Factory.Started[1].Stopped);
        Assert.Empty(h.Supervisor.RunningSessions);
    }

    [Fact]
    public async Task WindowsLogoff_ThenNewLogon_GetsAHelper()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        h.Logoffs.ReportLoggedOff(2);
        await h.Tick();
        h.Sessions.Active.Clear();
        await h.Tick();
        var again = new InteractiveSessionInfo(4, "CORPlice");
        h.Sessions.Active.Add(again);
        await h.Tick();

        Assert.Equal(again, h.Factory.Started[1].Session);
        Assert.Equal(new[] { 4 }, h.Supervisor.RunningSessions);
    }

    [Fact]
    public async Task WindowsLogoff_WhilePoliciesAreOff_LeavesNoMark()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Logoffs.ReportLoggedOff(2);
        await h.Tick();

        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();
        Assert.Single(h.Factory.Started);
    }

    [Fact]
    public async Task SessionSwitch_LeavesNoStaleHelper()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        // Fast user switch: alice's session disconnects, bob's becomes active.
        h.Sessions.Active.Clear();
        h.Sessions.Active.Add(Bob);
        await h.Tick();
        await h.Tick();

        Assert.True(h.Factory.Started[0].Stopped);
        Assert.Equal(Bob, h.Factory.Started[1].Session);
        Assert.Equal(new[] { 3 }, h.Supervisor.RunningSessions);
    }

    [Fact]
    public async Task HelperThatRanHealthily_RestartsQuickly()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Screen.Enabled = true;
        await h.Tick();

        h.Now += SessionHelperSupervisor.HealthyRunTime;
        h.Factory.Started[0].Done.SetResult();
        await h.Tick();
        h.Now += SessionHelperSupervisor.MinBackoff;
        await h.Tick();
        Assert.Equal(2, h.Factory.Started.Count);
    }

    [Fact]
    public async Task FailedPolicyDelivery_StopsTheHelper()
    {
        var h = new Harness();
        h.Sessions.Active.Add(Alice);
        h.Screen.Enabled = true;
        await h.Tick();
        h.Factory.Started[0].FailUpdates = true;

        h.Clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        await h.Tick();

        Assert.True(h.Factory.Started[0].Stopped);
    }

    [Fact]
    public async Task Shutdown_StopsAll()
    {
        var h = new Harness();
        h.Sessions.Active.AddRange(new[] { Alice, Bob });
        h.Screen.Enabled = true;
        await h.Tick();

        await h.Supervisor.StopAllAsync("test");
        Assert.All(h.Factory.Started, i => Assert.True(i.Stopped));
    }

    [Theory]
    [InlineData(1, 5)]
    [InlineData(2, 10)]
    [InlineData(3, 20)]
    [InlineData(7, 300)]
    [InlineData(50, 300)]
    public void Backoff_DoublesAndCaps(int failures, int seconds) =>
        Assert.Equal(TimeSpan.FromSeconds(seconds), SessionHelperSupervisor.BackoffFor(failures));

    [Fact]
    public async Task ClipboardLockdown_StartsHelpers_WithPasteLockdown_AndClearsItWhenItEnds()
    {
        var h = new Harness();
        var lockdown = new ClipboardLockdownState();
        var s = new SessionHelperSupervisor(h.Clipboard, h.Screen, h.Sessions, h.Factory,
            new StaticOptions(new AgentOptions()), NullLogger<SessionHelperSupervisor>.Instance, lockdown: lockdown)
        {
            UtcNow = () => h.Now,
        };
        h.Sessions.Active.Add(Alice);

        await s.TickAsync(default);
        Assert.Empty(h.Factory.Started); // no policy, no lockdown: no helper

        lockdown.Activate(TimeSpan.FromMinutes(30), new DateTimeOffset(h.Now));
        await s.TickAsync(default);
        var helper = Assert.Single(h.Factory.Started);
        Assert.True(helper.Policy.PasteLockdown);
        Assert.False(helper.Policy.WatchClipboard); // the lockdown reads nothing
        Assert.Null(helper.Policy.Validate());

        h.Now = h.Now.AddMinutes(31);
        await s.TickAsync(default);
        Assert.False(s.CurrentHelperPolicy().PasteLockdown);
        Assert.True(helper.Completion.IsCompleted || !helper.Policy.PasteLockdown); // stopped (nothing else needs it) or updated
    }

    [Fact]
    public void ScreenInterval_IsClamped()
    {
        var h = new Harness();
        var s = new SessionHelperSupervisor(h.Clipboard, h.Screen, h.Sessions, h.Factory,
            new StaticOptions(new AgentOptions { ScreenTextIntervalSeconds = 1 }), NullLogger<SessionHelperSupervisor>.Instance);
        Assert.Equal(5, s.CurrentHelperPolicy().ScreenIntervalSeconds);
        Assert.Null(s.CurrentHelperPolicy().Validate());
    }
}
