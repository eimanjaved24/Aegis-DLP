using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// monitor_user_activity: pure logic only. Windows sessions, the SCM and the
// helper are faked here -- nothing in these tests logs on, locks, or touches
// the desktop. Real-session behaviour still needs a device test (see
// docs/USER_ACTIVITY_MONITORING.md).
public class UserActivityTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 12, 9, 0, 0, TimeSpan.Zero);
    private const string AliceSid = "S-1-5-21-1000-2000-3000-1001";

    private static WindowsSessionIdentity Alice(int id = 2, string kind = UserActivityValues.Console) =>
        new(id, AliceSid, @"CORP\alice", "domain", kind, UserActivityValues.SessionToken);

    private static WindowsSessionSnapshot Snap(WindowsSessionIdentity id, bool connected = true, bool? locked = false) => new(id, connected, locked);

    // ---- settings / policy ------------------------------------------------

    [Fact]
    public void Settings_default_and_clamp()
    {
        var d = UserActivitySettings.From(null);
        Assert.False(d.RecordExecutablePath);
        Assert.Equal(300, d.IdleThresholdSeconds);
        var c = UserActivitySettings.From(new UserActivityConfig(IdleThresholdSeconds: 5, SampleIntervalSeconds: 9999, ExcludedUsers: new() { " CORP\\svc ", "corp\\SVC", "" }));
        Assert.Equal(60, c.IdleThresholdSeconds);
        Assert.Equal(300, c.SampleIntervalSeconds);
        Assert.Single(c.ExcludedUsers);
        Assert.True(c.IsExcluded(@"corp\svc"));
        Assert.Equal(UserActivitySettings.From(null), UserActivitySettings.From(new UserActivityConfig()));
    }

    [Fact]
    public void Snapshot_is_off_unless_an_enabled_policy_exists()
    {
        Assert.False(UserActivityPolicySnapshot.FromPolicies(null).Active);
        Assert.False(UserActivityPolicySnapshot.FromPolicies(new[] { new PolicyItem("p", "monitor_user_activity", false, "x") }).Active);
        var on = UserActivityPolicySnapshot.FromPolicies(new[] { new PolicyItem("p", "monitor_user_activity", true, "x") });
        Assert.True(on.Active);
        Assert.NotNull(on.HelperPolicy);
        var sessionsOnly = UserActivityPolicySnapshot.FromPolicies(new[]
        {
            new PolicyItem("p", "monitor_user_activity", true, "x", UserActivityConfig: new UserActivityConfig(TrackIdle: false, TrackApplications: false)),
        });
        Assert.Null(sessionsOnly.HelperPolicy); // no helper is started for sessions alone
    }

    [Fact]
    public void Policy_item_reads_user_activity_config_from_json()
    {
        var item = JsonSerializer.Deserialize<PolicyItem>(
            """{"id":"p","type":"monitor_user_activity","enabled":true,"updated_at":"x","user_activity_config":{"idle_threshold_seconds":600,"track_applications":false}}""")!;
        var s = UserActivitySettings.From(item.UserActivityConfig);
        Assert.Equal(600, s.IdleThresholdSeconds);
        Assert.False(s.TrackApplications);
    }

    // ---- session tracker ----------------------------------------------------

    [Fact]
    public void Logon_then_logoff_is_confirmed_with_duration()
    {
        var t = new UserSessionTracker(new InMemoryUserSessionStateStore());
        t.Start(T0, Array.Empty<WindowsSessionSnapshot>(), T0);
        var logon = Assert.Single(t.OnChange(SessionChangeKind.Logon, 2, Alice(), T0));
        Assert.Equal("session.logon", logon.EventType);
        Assert.Equal("scm", logon.Source);
        Assert.Equal("confirmed", logon.Confidence);
        Assert.Equal(AliceSid, logon.UserSid);
        var off = Assert.Single(t.OnChange(SessionChangeKind.Logoff, 2, null, T0.AddMinutes(30)));
        Assert.Equal("session.logoff", off.EventType);
        Assert.Equal(logon.SessionKey, off.SessionKey);
        Assert.Equal(off.OccurredAt, off.EndedAt);
        Assert.Equal("logoff", off.EndReason);
        Assert.Equal(1800, off.DurationSeconds);
        Assert.Empty(t.Sessions);
    }

    [Fact]
    public void Duplicate_and_meaningless_notifications_are_dropped()
    {
        var t = new UserSessionTracker(new InMemoryUserSessionStateStore());
        t.Start(T0, Array.Empty<WindowsSessionSnapshot>(), T0);
        t.OnChange(SessionChangeKind.Logon, 2, Alice(), T0);
        Assert.Empty(t.OnChange(SessionChangeKind.ConsoleConnect, 2, Alice(), T0)); // connect right after logon is not a reconnect
        Assert.Equal("session.lock", Assert.Single(t.OnChange(SessionChangeKind.Lock, 2, Alice(), T0.AddMinutes(1))).EventType);
        Assert.Empty(t.OnChange(SessionChangeKind.Lock, 2, Alice(), T0.AddMinutes(2)));
        Assert.True(t.IsLocked(2));
        Assert.Equal("session.unlock", Assert.Single(t.OnChange(SessionChangeKind.Unlock, 2, Alice(), T0.AddMinutes(3))).EventType);
        Assert.Equal("session.disconnect", Assert.Single(t.OnChange(SessionChangeKind.RemoteDisconnect, 2, Alice(), T0.AddMinutes(4))).EventType);
        Assert.Equal("session.reconnect", Assert.Single(t.OnChange(SessionChangeKind.RemoteConnect, 2, Alice(), T0.AddMinutes(5))).EventType);
        Assert.Empty(t.OnChange(SessionChangeKind.Logon, 0, Alice(0), T0)); // session 0 is never a user
        var system = new WindowsSessionIdentity(3, "S-1-5-18", @"NT AUTHORITY\SYSTEM", "local", UserActivityValues.Console, UserActivityValues.SessionToken);
        Assert.Empty(t.OnChange(SessionChangeKind.Logon, 3, system, T0));
    }

    [Fact]
    public void Lock_of_an_untracked_session_is_observed_first_never_a_logon()
    {
        var t = new UserSessionTracker(new InMemoryUserSessionStateStore());
        t.Start(T0, Array.Empty<WindowsSessionSnapshot>(), T0);
        var events = t.OnChange(SessionChangeKind.Lock, 2, Alice(), T0);
        Assert.Equal(new[] { "session.observed", "session.lock" }, events.Select(e => e.EventType));
        Assert.Equal("inferred", events[0].Confidence);
        Assert.Null(events[0].StartedAt); // start time unknown, never invented
    }

    [Fact]
    public void Open_sessions_at_start_are_observed_and_kept_across_agent_restarts()
    {
        var store = new InMemoryUserSessionStateStore();
        var t = new UserSessionTracker(store);
        var first = Assert.Single(t.Start(T0, new[] { Snap(Alice()) }, T0));
        Assert.Equal("session.observed", first.EventType);
        Assert.Equal("wts_reconcile", first.Source);

        // Agent restarts, same boot, same user: same session, no events.
        var again = new UserSessionTracker(store);
        Assert.Empty(again.Start(T0, new[] { Snap(Alice()) }, T0.AddMinutes(10)));
        Assert.Equal(first.SessionKey, again.Find(2)!.SessionKey);
    }

    [Fact]
    public void Reboot_and_missed_logoff_end_sessions_without_an_end_time()
    {
        var store = new InMemoryUserSessionStateStore();
        var t = new UserSessionTracker(store);
        var opened = t.OnChange(SessionChangeKind.Logon, 2, Alice(), T0);
        t.Start(T0, new[] { Snap(Alice()) }, T0); // persists with boot T0

        // New boot: the old session ended while the machine was down.
        var afterReboot = new UserSessionTracker(store).Start(T0.AddHours(5), new[] { Snap(Alice()) }, T0.AddHours(5));
        var end = afterReboot.Single(e => e.EventType == "session.end_unobserved");
        Assert.Equal("system_restart", end.EndReason);
        Assert.Null(end.EndedAt);
        Assert.Equal("inferred", end.Confidence);
        Assert.Contains(afterReboot, e => e.EventType == "session.observed");

        // Same boot, user gone while the agent was down.
        var s2 = new InMemoryUserSessionStateStore();
        var t2 = new UserSessionTracker(s2);
        t2.Start(T0, new[] { Snap(Alice()) }, T0);
        var gone = Assert.Single(new UserSessionTracker(s2).Start(T0, Array.Empty<WindowsSessionSnapshot>(), T0.AddMinutes(1)));
        Assert.Equal("agent_restart", gone.EndReason);
        Assert.NotEmpty(opened);
    }

    [Fact]
    public void Reconcile_waits_for_the_late_logoff_before_ending_a_missing_session()
    {
        var t = new UserSessionTracker(new InMemoryUserSessionStateStore());
        t.Start(T0, new[] { Snap(Alice()) }, T0);
        Assert.Empty(t.Reconcile(Array.Empty<WindowsSessionSnapshot>(), T0.AddSeconds(30)));
        Assert.Empty(t.Reconcile(Array.Empty<WindowsSessionSnapshot>(), T0.AddSeconds(60)));
        var end = Assert.Single(t.Reconcile(Array.Empty<WindowsSessionSnapshot>(), T0.AddSeconds(30) + UserSessionTracker.MissingGrace));
        Assert.Equal("session_missing", end.EndReason);

        // A session that comes back inside the grace period is not ended.
        var t2 = new UserSessionTracker(new InMemoryUserSessionStateStore());
        t2.Start(T0, new[] { Snap(Alice()) }, T0);
        t2.Reconcile(Array.Empty<WindowsSessionSnapshot>(), T0.AddSeconds(30));
        Assert.Empty(t2.Reconcile(new[] { Snap(Alice()) }, T0.AddSeconds(60)));
        Assert.Empty(t2.Reconcile(Array.Empty<WindowsSessionSnapshot>(), T0.AddSeconds(200)));
    }

    [Fact]
    public void A_new_logon_on_a_tracked_session_id_ends_the_previous_instance()
    {
        var t = new UserSessionTracker(new InMemoryUserSessionStateStore());
        t.Start(T0, Array.Empty<WindowsSessionSnapshot>(), T0);
        var first = Assert.Single(t.OnChange(SessionChangeKind.Logon, 2, Alice(), T0));
        var bob = new WindowsSessionIdentity(2, "S-1-5-21-1000-2000-3000-1002", @"CORP\bob", "domain", UserActivityValues.Console, UserActivityValues.SessionToken);
        var events = t.OnChange(SessionChangeKind.Logon, 2, bob, T0.AddHours(1));
        Assert.Equal(new[] { "session.end_unobserved", "session.logon" }, events.Select(e => e.EventType));
        Assert.Equal(first.SessionKey, events[0].SessionKey);
        Assert.NotEqual(first.SessionKey, events[1].SessionKey);
        Assert.Equal(@"CORP\bob", events[1].UserName);
    }

    [Fact]
    public void Disconnected_session_is_reported_as_such_when_observed()
    {
        var t = new UserSessionTracker(new InMemoryUserSessionStateStore());
        t.Start(T0, new[] { Snap(Alice(kind: UserActivityValues.Remote), connected: false) }, T0);
        Assert.True(t.IsLocked(2)); // not active: no application time is counted
        Assert.Equal("session.reconnect", Assert.Single(t.OnChange(SessionChangeKind.RemoteConnect, 2, Alice(), T0.AddMinutes(1))).EventType);
    }

    // ---- application usage -------------------------------------------------

    private static TrackedSession Tracked(string key = "11111111-1111-1111-1111-111111111111") =>
        new(key, 2, AliceSid, @"CORP\alice", "domain", UserActivityValues.Console, UserActivityValues.SessionToken, UserActivityValues.Active, T0, T0);

    private static readonly ForegroundApplication Excel = new(100, "excel.exe", null, "Microsoft Corporation");
    private static readonly ForegroundApplication Word = new(200, "winword.exe", null, null);

    [Fact]
    public void Usage_is_split_per_app_and_per_clock_hour()
    {
        var acc = new ApplicationUsageAccumulator(TimeSpan.Zero) /* exact: no credit past the last report */;
        var s = Tracked();
        var start = T0.AddMinutes(58);
        acc.Report(s, Excel, start);
        for (var i = 1; i <= 8; i++) acc.Report(s, Excel, start.AddSeconds(30 * i)); // to 10:02
        acc.Report(s, Word, start.AddMinutes(4));                                    // 10:02 -> word
        acc.Report(s, Word, start.AddMinutes(5));                                    // 10:03

        var firstHour = acc.Flush(T0.AddHours(1).AddSeconds(1));
        var e9 = Assert.Single(firstHour);
        Assert.Equal("excel.exe", e9.ProcessName);
        Assert.Equal(120, e9.ForegroundSeconds);
        Assert.Equal(1, e9.Activations);
        Assert.Equal("app.usage", e9.EventType);
        Assert.Equal("helper", e9.Source);

        var rest = acc.Flush(T0.AddHours(2), all: true);
        Assert.Equal(120, rest.Single(e => e.ProcessName == "excel.exe").ForegroundSeconds);
        Assert.Equal(60, rest.Single(e => e.ProcessName == "winword.exe").ForegroundSeconds);
        foreach (var e in firstHour.Concat(rest))
        {
            var span = DateTimeOffset.Parse(e.EndedAt!) - DateTimeOffset.Parse(e.StartedAt!);
            Assert.InRange(span.TotalSeconds, 0, 3600);
            Assert.True(e.ForegroundSeconds <= Math.Ceiling(span.TotalSeconds));
        }
    }

    [Fact]
    public void Usage_never_runs_past_the_last_evidence()
    {
        var acc = new ApplicationUsageAccumulator(TimeSpan.FromMinutes(2));
        var s = Tracked();
        acc.Report(s, Excel, T0);
        // The helper went silent (sleep, hang): only 2 minutes are credited.
        var e = Assert.Single(acc.Flush(T0.AddHours(3), all: true));
        Assert.Equal(120, e.ForegroundSeconds);
    }

    [Fact]
    public void Paused_time_is_not_counted_and_nothing_is_double_counted()
    {
        var acc = new ApplicationUsageAccumulator(TimeSpan.Zero) /* exact: no credit past the last report */;
        var s = Tracked();
        acc.Report(s, Excel, T0);
        acc.Report(s, Excel, T0.AddSeconds(60));
        acc.Pause(s.SessionKey, T0.AddSeconds(60)); // locked
        acc.Pause(s.SessionKey, T0.AddSeconds(90)); // again: no effect
        acc.Report(s, Excel, T0.AddSeconds(600));   // unlocked: a new activation
        acc.Report(s, Excel, T0.AddSeconds(630));
        var e = Assert.Single(acc.Flush(T0.AddHours(1), all: true));
        Assert.Equal(90, e.ForegroundSeconds);
        Assert.Equal(2, e.Activations);
    }

    [Fact]
    public void Ending_a_session_flushes_only_that_session()
    {
        var acc = new ApplicationUsageAccumulator(TimeSpan.FromMinutes(5));
        var a = Tracked();
        var b = Tracked("22222222-2222-2222-2222-222222222222") with { WindowsSessionId = 3 };
        acc.Report(a, Excel, T0);
        acc.Report(b, Word, T0);
        var flushed = acc.Flush(T0.AddMinutes(1), endSessionKey: a.SessionKey);
        Assert.Equal(a.SessionKey, Assert.Single(flushed).SessionKey);
        Assert.Equal(1, acc.OpenBuckets);
    }

    // ---- idle ----------------------------------------------------------------

    [Fact]
    public void Idle_transitions_are_reported_once_with_the_idle_start()
    {
        var idle = new IdleStateTracker();
        var s = Tracked();
        Assert.Null(idle.Report(s, false, 3, T0));
        var went = idle.Report(s, true, 300, T0.AddMinutes(10));
        Assert.Equal("activity.idle", went!.EventType);
        Assert.Equal(UserActivityValues.Timestamp(T0.AddMinutes(5)), went.OccurredAt);
        Assert.Null(idle.Report(s, true, 360, T0.AddMinutes(11)));
        var back = idle.Report(s, false, 0, T0.AddMinutes(12));
        Assert.Equal("activity.active", back!.EventType);
        Assert.Equal(420, back.IdleSeconds);
    }

    // ---- helper sensor -------------------------------------------------------

    private sealed class NullChannel : ISessionHelperChannel
    {
        public List<HelperMessage> Sent { get; } = new();
        public Task SendAsync(HelperMessage message, CancellationToken ct)
        {
            Sent.Add(message);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public void Helper_sensor_reports_changes_and_a_keep_alive_only()
    {
        uint idleMs = 1000;
        uint pid = 42;
        var now = DateTime.UtcNow;
        var sensor = new UserActivityHelperSensors(new NullChannel(), () => idleMs, () => pid, p => p == 42 ? "excel.exe" : "winword.exe", () => now);
        var policy = new HelperUserActivityPolicy(15, 300, true, true);
        var first = sensor.Sample(policy);
        Assert.NotNull(first);
        Assert.False(first!.Idle);
        Assert.Equal("excel.exe", first.ForegroundProcess);
        now = now.AddSeconds(15);
        Assert.Null(sensor.Sample(policy));            // nothing changed
        pid = 43;
        Assert.Equal("winword.exe", sensor.Sample(policy)!.ForegroundProcess);
        idleMs = 301_000;
        Assert.True(sensor.Sample(policy)!.Idle);
        now = now.AddSeconds(UserActivitySample.KeepAliveSeconds);
        Assert.NotNull(sensor.Sample(policy));         // keep-alive

        var noForeground = new UserActivityHelperSensors(new NullChannel(), () => 0, () => 42, _ => "x.exe", () => now);
        var sample = noForeground.Sample(new HelperUserActivityPolicy(15, 300, true, false))!;
        Assert.Equal(0u, sample.ForegroundProcessId);
        Assert.Null(sample.ForegroundProcess);
    }

    [Fact]
    public async Task Protocol_round_trips_the_sample_and_the_policy()
    {
        var sample = new UserActivitySample(true, 400, 42, "excel.exe");
        using var ms = new MemoryStream();
        await SessionHelperProtocol.WriteAsync(ms, sample, default);
        ms.Position = 0;
        Assert.Equal(sample, await SessionHelperProtocol.ReadAsync(ms, SessionHelperProtocol.Direction.HelperToService, default));

        var policy = new HelperPolicy(false, false, false, 60, UserActivity: new HelperUserActivityPolicy(15, 300, true, true));
        using var ms2 = new MemoryStream();
        await SessionHelperProtocol.WriteAsync(ms2, policy, default);
        ms2.Position = 0;
        var read = Assert.IsType<HelperPolicy>(await SessionHelperProtocol.ReadAsync(ms2, SessionHelperProtocol.Direction.ServiceToHelper, default));
        Assert.Equal(policy.UserActivity, read.UserActivity);

        Assert.NotNull(new UserActivitySample(false, -1, 0, null).Validate());
        Assert.NotNull(new UserActivitySample(false, 0, 0, "x.exe").Validate());
        Assert.NotNull(new HelperUserActivityPolicy(1, 300, true, true).Validate());
        Assert.NotNull(new HelperUserActivityPolicy(15, 300, false, false).Validate());
    }

    // ---- USB console attribution ---------------------------------------------

    [Fact]
    public void Usb_attribution_names_only_the_unlocked_console_user()
    {
        Assert.Equal("no_console_user", ConsoleAttribution.Decide(-1, Array.Empty<WindowsSessionSnapshot>()).Attribution);
        Assert.Equal("no_console_user", ConsoleAttribution.Decide(2, Array.Empty<WindowsSessionSnapshot>()).Attribution);
        Assert.Equal("console_locked", ConsoleAttribution.Decide(2, new[] { Snap(Alice(), locked: true) }).Attribution);
        Assert.Equal("unavailable", ConsoleAttribution.Decide(2, new[] { Snap(Alice(), locked: null) }).Attribution);
        Assert.Equal("no_console_user", ConsoleAttribution.Decide(2, new[] { Snap(Alice(kind: UserActivityValues.Remote)) }).Attribution);
        var ok = ConsoleAttribution.Decide(2, new[] { Snap(Alice()) });
        Assert.Equal(("console_session", @"CORP\alice", AliceSid, 2), (ok.Attribution, ok.UserName, ok.UserSid, ok.SessionId));
        // Another session's user (an RDP user on session 3) is never used.
        Assert.Equal("no_console_user", ConsoleAttribution.Decide(5, new[] { Snap(Alice(3, UserActivityValues.Remote)) }).Attribution);
    }

    // ---- process-token attribution (browser / phishing) ----------------------

    private sealed class FakeProcesses : IProcessInfoResolver
    {
        public Dictionary<int, ProcessInfo> Map { get; } = new();
        public ProcessInfo Resolve(int pid) => Map.TryGetValue(pid, out var p) ? p : new ProcessInfo(pid, "exited", null, null, null);
    }

    private static UserActivityPolicyState PolicyOn(UserActivityConfig? config = null)
    {
        var state = new UserActivityPolicyState();
        state.Apply(UserActivityPolicySnapshot.FromPolicies(new[] { new PolicyItem("p", "monitor_user_activity", true, "x", UserActivityConfig: config) }));
        return state;
    }

    [Fact]
    public void Process_attribution_uses_the_process_token_only_when_the_policy_is_on()
    {
        var procs = new FakeProcesses();
        procs.Map[10] = new ProcessInfo(10, "running", "chrome.exe", null, null, @"CORP\alice", "resolved");
        procs.Map[11] = new ProcessInfo(11, "running", "chrome.exe", null, null, @"NT AUTHORITY\SYSTEM", "resolved");
        procs.Map[12] = new ProcessInfo(12, "running", "chrome.exe", null, null, null, "access_denied");

        Assert.Null(new ProcessAttributor(procs, new UserActivityPolicyState(), _ => 2).Attribute(10));
        var on = new ProcessAttributor(procs, PolicyOn(), _ => 2);
        Assert.Equal(new ProcessAttribution("process_token", @"CORP\alice", null, 2), on.Attribute(10));
        Assert.Equal("unresolved", on.Attribute(11)!.Attribution);
        Assert.Null(on.Attribute(11)!.UserName);
        Assert.Equal("unresolved", on.Attribute(12)!.Attribution);
        Assert.Equal("unresolved", on.Attribute(99)!.Attribution); // exited: never guessed
        var excluded = new ProcessAttributor(procs, PolicyOn(new UserActivityConfig(ExcludedUsers: new() { @"corp\alice" })), _ => 2);
        Assert.Equal("unresolved", excluded.Attribute(10)!.Attribution);
    }

    // ---- wire shape --------------------------------------------------------

    private static readonly HashSet<string> ManagerKeys = new()
    {
        "event_id", "schema_version", "event_type", "occurred_at", "session_key", "windows_session_id",
        "user_sid", "user_name", "user_resolution", "account_scope", "session_kind", "source", "confidence",
        "started_at", "ended_at", "duration_seconds", "idle_seconds", "end_reason",
        "process_name", "executable_path", "publisher", "process_id", "foreground_seconds", "activations",
    };

    [Fact]
    public void Events_carry_only_fields_the_manager_accepts_and_nothing_sensitive()
    {
        var t = new UserSessionTracker(new InMemoryUserSessionStateStore());
        t.Start(T0, Array.Empty<WindowsSessionSnapshot>(), T0);
        var e = t.OnChange(SessionChangeKind.Logon, 2, Alice(), T0).Single();
        var acc = new ApplicationUsageAccumulator(TimeSpan.FromMinutes(5));
        acc.Report(t.Find(2)!, Excel, T0);
        var app = acc.Flush(T0.AddMinutes(1), all: true).Single();
        foreach (var item in new[] { e, app })
        {
            using var doc = JsonDocument.Parse(JsonSerializer.Serialize(item));
            foreach (var p in doc.RootElement.EnumerateObject()) Assert.Contains(p.Name, ManagerKeys);
            Assert.DoesNotContain("title", doc.RootElement.GetRawText(), StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void Usb_and_browser_attribution_is_omitted_when_absent()
    {
        var usb = JsonSerializer.Serialize(new UsbDeviceEventItem("e", "connected", "k", "c", "t",
            new UsbDeviceMeta(null, null, null, "none", null, null, "storage", new(), new(), false, false, null, null, null, null, null, null, false, false, new(), 0, "x", "x", "x", new())
            , "allow", "r", null, false, "p", null, null, "none", null, "device", "none", "not_affected"));
        Assert.DoesNotContain("user_attribution", usb);
        Assert.DoesNotContain("attributed_", usb);
    }

    // ---- monitor ---------------------------------------------------------------

    private sealed class FakeSessions : IWindowsUserSessions
    {
        public List<WindowsSessionSnapshot> Current { get; } = new();
        public int Console { get; set; } = 2;
        public IReadOnlyList<WindowsSessionSnapshot> Enumerate() => Current.ToList();
        public WindowsSessionIdentity? Identify(int sessionId) => Current.FirstOrDefault(s => s.Identity.SessionId == sessionId)?.Identity;
        public int ActiveConsoleSessionId() => Console;
        public DateTimeOffset BootTimeUtc() => T0.AddDays(-1);
    }

    private sealed class CapturingQueue : UserActivityEventQueue
    {
        public CapturingQueue() : base(Path.Combine(Path.GetTempPath(), "ua-test-" + Guid.NewGuid())) { }
        public List<UserActivityEventItem> Items { get; } = new();
        public override void Enqueue(UserActivityEventItem item) => Items.Add(item);
    }

    private sealed class FixedApps : IForegroundApplicationResolver
    {
        public ForegroundApplication? Resolve(uint processId, string? helperName, UserActivitySettings settings) =>
            processId == 0 ? null : new ForegroundApplication((int)processId, ForegroundApplicationResolver.Clean(helperName) ?? "unknown", null, null);
    }

    private static (UserActivityMonitor Monitor, CapturingQueue Queue, FakeSessions Sessions, UserActivityPolicyState Policy) NewMonitor(UserActivityConfig? config = null, bool on = true)
    {
        var policy = on ? PolicyOn(config) : new UserActivityPolicyState();
        var sessions = new FakeSessions();
        var queue = new CapturingQueue();
        var monitor = new UserActivityMonitor(policy, sessions, queue, new FixedApps(), new SessionChangeNotifications(),
            new InMemoryUserSessionStateStore(), NullLogger<UserActivityMonitor>.Instance) { UtcNow = () => T0 };
        return (monitor, queue, sessions, policy);
    }

    private static InteractiveSessionInfo Info(int id = 2, string user = @"CORP\alice") => new(id, user);

    [Fact]
    public void Monitor_does_nothing_while_the_policy_is_off()
    {
        var (m, q, sessions, _) = NewMonitor(on: false);
        sessions.Current.Add(Snap(Alice()));
        m.Handle(new UserActivityMonitor.Tick(T0));
        m.Handle(new UserActivityMonitor.Change(SessionChangeKind.Logon, 2, T0));
        m.Handle(new UserActivityMonitor.Sample(2, @"CORP\alice", new UserActivitySample(false, 0, 7, "excel.exe"), T0));
        Assert.Empty(q.Items);
    }

    [Fact]
    public void Monitor_end_to_end_sessions_idle_and_application_time()
    {
        var (m, q, sessions, _) = NewMonitor();
        m.Handle(new UserActivityMonitor.Tick(T0));                       // start: nobody logged on
        sessions.Current.Add(Snap(Alice()));
        m.Handle(new UserActivityMonitor.Change(SessionChangeKind.Logon, 2, T0));
        var fg = new UserActivitySample(false, 0, 7, "EXCEL.EXE");
        for (var i = 0; i <= 10; i++) m.Handle(new UserActivityMonitor.Sample(2, @"CORP\alice", fg, T0.AddSeconds(15 * i)));
        m.Handle(new UserActivityMonitor.Change(SessionChangeKind.Lock, 2, T0.AddSeconds(150)));
        // Samples while locked count nothing.
        m.Handle(new UserActivityMonitor.Sample(2, @"CORP\alice", fg, T0.AddSeconds(500)));
        m.Handle(new UserActivityMonitor.Change(SessionChangeKind.Unlock, 2, T0.AddSeconds(600)));
        m.Handle(new UserActivityMonitor.Sample(2, @"CORP\alice", new UserActivitySample(true, 400, 7, "excel.exe"), T0.AddSeconds(1000)));
        m.Handle(new UserActivityMonitor.Sample(2, @"CORP\alice", fg, T0.AddSeconds(1100)));
        // Another user's report for this session id is ignored.
        m.Handle(new UserActivityMonitor.Sample(2, @"CORP\mallory", fg, T0.AddSeconds(1101)));
        sessions.Current.Clear();
        m.Handle(new UserActivityMonitor.Change(SessionChangeKind.Logoff, 2, T0.AddSeconds(1200)));

        var types = q.Items.Select(e => e.EventType).ToList();
        Assert.Equal(new[] { "session.logon", "session.lock", "session.unlock", "activity.idle", "activity.active", "app.usage", "session.logoff" }, types);
        var app = q.Items.Single(e => e.EventType == "app.usage");
        Assert.Equal("excel.exe", app.ProcessName);
        // 150 s before the lock, then unlock 600 -> last input at 1000-400=600: 0 s,
        // then 1100 -> 1200 (logoff): 100 s.
        Assert.Equal(250, app.ForegroundSeconds);
        Assert.All(q.Items, e => Assert.Equal(q.Items[0].SessionKey, e.SessionKey));
    }

    [Fact]
    public void Monitor_respects_excluded_users_and_disabled_parts()
    {
        var (m, q, sessions, _) = NewMonitor(new UserActivityConfig(ExcludedUsers: new() { @"CORP\alice" }));
        sessions.Current.Add(Snap(Alice()));
        m.Handle(new UserActivityMonitor.Tick(T0));
        m.Handle(new UserActivityMonitor.Change(SessionChangeKind.Lock, 2, T0));
        m.Handle(new UserActivityMonitor.Sample(2, @"CORP\alice", new UserActivitySample(false, 0, 7, "excel.exe"), T0));
        m.Handle(new UserActivityMonitor.Tick(T0.AddHours(2)));
        Assert.Empty(q.Items);

        var (m2, q2, s2, _) = NewMonitor(new UserActivityConfig(TrackSessions: false, TrackIdle: false));
        s2.Current.Add(Snap(Alice()));
        m2.Handle(new UserActivityMonitor.Tick(T0));
        m2.Handle(new UserActivityMonitor.Sample(2, @"CORP\alice", new UserActivitySample(true, 900, 7, "excel.exe"), T0));
        m2.Handle(new UserActivityMonitor.Change(SessionChangeKind.Lock, 2, T0.AddMinutes(1)));
        Assert.DoesNotContain(q2.Items, e => e.EventType.StartsWith("session.") || e.EventType.StartsWith("activity."));
    }

    [Fact]
    public void Monitor_stops_and_forgets_when_the_policy_is_switched_off()
    {
        var (m, q, sessions, policy) = NewMonitor();
        sessions.Current.Add(Snap(Alice()));
        m.Handle(new UserActivityMonitor.Tick(T0));
        Assert.Equal("session.observed", Assert.Single(q.Items).EventType);
        m.Handle(new UserActivityMonitor.Sample(2, @"CORP\alice", new UserActivitySample(false, 0, 7, "excel.exe"), T0));
        policy.Apply(UserActivityPolicySnapshot.Off);
        m.Handle(new UserActivityMonitor.Tick(T0.AddSeconds(30)));
        Assert.Contains(q.Items, e => e.EventType == "app.usage");    // usage so far is kept
        var count = q.Items.Count;
        m.Handle(new UserActivityMonitor.Change(SessionChangeKind.Logoff, 2, T0.AddMinutes(1)));
        Assert.Equal(count, q.Items.Count);
    }

    // Defect D1 (found on real Windows 10 19045, docs/USER_ACTIVITY_VALIDATION.md):
    // the start of a real WTSINFOEX buffer for an active, UNLOCKED console session
    // was @0 Level=1, @4 padding, @8 SessionId=1, @12 SessionState=0 (WTSActive),
    // @16 SessionFlags=1 (UNLOCK), @20 WinStationName "Console".
    private static byte[] InfoEx(int level, int sessionId, int state, int flags, int length = 40)
    {
        var b = new byte[length];
        void Put(int at, int v) { if (at + 4 <= b.Length) BitConverter.TryWriteBytes(b.AsSpan(at), v); }
        Put(0, level);
        Put(8, sessionId);
        Put(12, state);
        Put(16, flags);
        var name = System.Text.Encoding.Unicode.GetBytes("Console");
        if (b.Length >= 20 + name.Length) name.CopyTo(b, 20);
        return b;
    }

    [Fact]
    public void LockFlag_IsReadAtTheRealWtsInfoExOffset()
    {
        Assert.Equal(16, WindowsUserSessions.SessionFlagsOffset);
        // The recorded real buffer: active (state 0) and unlocked (flags 1).
        Assert.False(WindowsUserSessions.ParseLockFlag(InfoEx(1, 1, state: 0, flags: 1)));
        Assert.True(WindowsUserSessions.ParseLockFlag(InfoEx(1, 1, state: 0, flags: 0)));
        // A disconnected session (state 4) that is unlocked is still unlocked.
        Assert.False(WindowsUserSessions.ParseLockFlag(InfoEx(1, 2, state: 4, flags: 1)));
    }

    [Fact]
    public void LockFlag_UnknownWhenWindowsDoesNotSay()
    {
        Assert.Null(WindowsUserSessions.ParseLockFlag(InfoEx(1, 1, 0, flags: -1)));   // WTS_SESSIONSTATE_UNKNOWN
        Assert.Null(WindowsUserSessions.ParseLockFlag(InfoEx(2, 1, 0, flags: 1)));    // not level 1
        Assert.Null(WindowsUserSessions.ParseLockFlag(InfoEx(1, 1, 0, 1, length: 19))); // too short to hold the flags
        Assert.Null(WindowsUserSessions.ParseLockFlag(ReadOnlySpan<byte>.Empty));
        Assert.False(WindowsUserSessions.ParseLockFlag(InfoEx(1, 1, 0, 1, length: 20)));
    }

    [Fact]
    public void UnlockedConsole_WithTheRealBuffer_IsAttributedToItsUser()
    {
        var locked = WindowsUserSessions.ParseLockFlag(InfoEx(1, 2, state: 0, flags: 1));
        var sessions = new[] { new WindowsSessionSnapshot(Alice(2), true, locked) };
        var a = ConsoleAttribution.Decide(2, sessions);
        Assert.Equal("console_session", a.Attribution);
        Assert.Equal(@"CORP\alice", a.UserName);
    }
}
