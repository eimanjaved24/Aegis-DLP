using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using EndpointDlp.WebcamPrivacy.Capture;
using EndpointDlp.WebcamPrivacy.Detection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// monitor_webcam in the agent. No camera and no model file here: the worker
// gets a fake camera and a scripted inference backend, so every "detection"
// below is synthetic.
public class WebcamSecurityTests
{
    private static readonly InteractiveSessionInfo Alice = new(2, @"CORP\alice");
    private static readonly HelperWebcamPolicy Default = new(0, 2, 1, null);
    private static readonly DateTimeOffset T0 = new(2026, 12, 20, 9, 0, 0, TimeSpan.Zero);
    private const string PolicyId = "11111111-1111-1111-1111-111111111111";
    private static readonly string Hash = new('a', 64);

    private static PolicyItem Item(WebcamConfig? config = null, bool enabled = true, string type = "monitor_webcam") =>
        new(PolicyId, type, enabled, "2026-12-20T00:00:00Z", WebcamConfig: config, Version: 3, ContentHash: Hash);

    private static WebcamPolicySnapshot Snapshot(WebcamConfig? config = null) => WebcamPolicySnapshot.FromPolicies(new[] { Item(config) }, "set-hash");

    private sealed class FakeSessions : IWindowsUserSessions
    {
        public List<WindowsSessionSnapshot> Current { get; } = new() { Session(2, @"CORP\alice") };
        public int Console { get; set; } = 2;
        public IReadOnlyList<WindowsSessionSnapshot> Enumerate() => Current.ToList();
        public WindowsSessionIdentity? Identify(int sessionId) => Current.FirstOrDefault(s => s.Identity.SessionId == sessionId)?.Identity;
        public int ActiveConsoleSessionId() => Console;
        public DateTimeOffset BootTimeUtc() => T0.AddDays(-1);
    }

    private static WindowsSessionSnapshot Session(int id, string? user, string kind = "console", bool connected = true, bool? locked = false) =>
        new(new WindowsSessionIdentity(id, "S-1-5-21-1-2-3-1001", user, "domain", kind, "session_token"), connected, locked);

    // ---- policy --------------------------------------------------------------

    [Fact]
    public void Monitoring_is_off_unless_an_enabled_policy_asks_for_it()
    {
        Assert.False(WebcamPolicySnapshot.FromPolicies(Array.Empty<PolicyItem>(), null).Active);
        Assert.False(WebcamPolicySnapshot.FromPolicies(new[] { Item(enabled: false) }, null).Active);
        Assert.False(WebcamPolicySnapshot.FromPolicies(new[] { Item(type: "monitor_screenshots") }, null).Active);
        Assert.False(new WebcamPolicyState().Current.Active);

        var on = Snapshot();
        Assert.True(on.Active);
        Assert.Equal(new HelperWebcamPolicy(0, 2, 1, null), on.ToHelperPolicy());
        Assert.Equal(60, on.Settings.ThrottleSeconds);
        Assert.Equal((PolicyId, 3, Hash), (on.Provenance.PolicyId, on.Provenance.PolicyVersion, on.Provenance.ContentHash));
    }

    [Theory]
    [InlineData("log_only", true)]
    [InlineData(null, true)]
    [InlineData("blackout", true)]
    [InlineData("enforce", false)]
    [InlineData("", false)]
    public void An_unknown_mode_turns_the_module_off(string? mode, bool active) =>
        Assert.Equal(active, Snapshot(new WebcamConfig(Mode: mode)).Active);

    [Fact]
    public void Out_of_range_settings_are_clamped_to_safe_values()
    {
        var s = Snapshot(new WebcamConfig(CameraId: 99, CaptureFps: 60, DetectionIntervalSeconds: 0, ConfidenceThreshold: 0.01, ThrottleSeconds: 1)).Settings;
        Assert.Equal((15, 5, 1, null, 10), (s.CameraId, s.CaptureFps, s.DetectionIntervalSeconds, s.ConfidenceThreshold, s.ThrottleSeconds));
        Assert.Null(Snapshot(new WebcamConfig(CameraId: 99, CaptureFps: 60, DetectionIntervalSeconds: 600)).ToHelperPolicy().Validate());
    }

    [Fact]
    public void Policy_from_the_manager_is_read_and_unknown_settings_are_ignored()
    {
        var item = JsonSerializer.Deserialize<PolicyItem>("""
            {"id":"p","type":"monitor_webcam","enabled":true,"updated_at":"x",
             "webcam_config":{"mode":"log_only","confidence_threshold":0.5,"raise_incidents":true,"added_later":1}}
            """)!;
        Assert.Equal(0.5, WebcamPolicySnapshot.FromPolicies(new[] { item }, null).Settings.ConfidenceThreshold);
        // A manager without migration 0067 sends no webcam_config at all.
        var old = JsonSerializer.Deserialize<PolicyItem>("""{"id":"p","type":"monitor_usb_devices","enabled":true,"updated_at":"x"}""")!;
        Assert.Null(old.WebcamConfig);
    }

    [Fact]
    public void User_lists_decide_who_is_monitored()
    {
        bool Covers(WebcamConfig c, string? user) => WebcamSecuritySettings.From(c).Covers(user);
        Assert.True(Covers(new(), @"CORP\alice"));
        Assert.True(Covers(new(), null));
        Assert.False(Covers(new(ExcludedUsers: new() { "ALICE" }), @"CORP\alice"));
        Assert.True(Covers(new(ExcludedUsers: new() { "bob" }), @"CORP\alice"));
        Assert.False(Covers(new(ExcludedUsers: new() { "bob" }), null)); // could be bob
        Assert.True(Covers(new(MonitoredUsers: new() { @"CORP\alice" }), @"CORP\alice"));
        Assert.False(Covers(new(MonitoredUsers: new() { "bob" }), @"CORP\alice"));
        Assert.False(Covers(new(MonitoredUsers: new() { "alice" }, ExcludedUsers: new() { "alice" }), @"CORP\alice"));
    }

    // ---- who may be captured ---------------------------------------------------

    private static (WebcamPolicyState Policy, FakeSessions Sessions, WebcamSessionGate Gate, SessionChangeNotifications Notifications) NewGate(WebcamConfig? config = null)
    {
        var policy = new WebcamPolicyState();
        policy.Apply(Snapshot(config));
        var sessions = new FakeSessions();
        var notifications = new SessionChangeNotifications();
        return (policy, sessions, new WebcamSessionGate(policy, sessions, notifications), notifications);
    }

    [Fact]
    public void Only_the_active_unlocked_console_session_may_use_the_camera()
    {
        var (policy, sessions, gate, _) = NewGate();
        Assert.Null(gate.WhyNot(Alice));
        Assert.NotNull(gate.HelperPolicyFor(Alice));
        Assert.Equal("session_not_eligible", gate.WhyNot(new(3, @"CORP\bob"))); // another session

        void Only(WindowsSessionSnapshot s) { sessions.Current.Clear(); sessions.Current.Add(s); }
        Only(Session(2, @"CORP\alice", locked: true));
        Assert.Equal("session_locked", gate.WhyNot(Alice));
        Only(Session(2, @"CORP\alice", locked: null)); // Windows did not say
        Assert.Equal("session_not_eligible", gate.WhyNot(Alice));
        Only(Session(2, @"CORP\alice", kind: "remote"));
        Assert.Equal("session_not_eligible", gate.WhyNot(Alice));
        Only(Session(2, @"CORP\alice", connected: false));
        Assert.Equal("session_not_eligible", gate.WhyNot(Alice));
        Only(Session(2, null));
        Assert.Equal("session_not_eligible", gate.WhyNot(Alice));
        sessions.Current.Clear();
        Assert.Null(gate.HelperPolicyFor(Alice));

        Only(Session(2, @"CORP\alice"));
        Assert.NotNull(gate.HelperPolicyFor(Alice));
        policy.Apply(WebcamPolicySnapshot.Off);
        Assert.Equal("policy_disabled", gate.WhyNot(Alice));
        Assert.Null(gate.HelperPolicyFor(Alice));
    }

    private sealed class ActiveSessions : IInteractiveSessionSource
    {
        public List<InteractiveSessionInfo> List { get; } = new() { Alice };
        public IReadOnlyList<InteractiveSessionInfo> GetActiveSessions() => List.ToList();
    }

    private sealed class FakeHelper : IHelperInstance
    {
        public required InteractiveSessionInfo Session { get; init; }
        public Task Completion { get; } = new TaskCompletionSource().Task;
        public required HelperPolicy Policy { get; set; }
        public bool SessionEndingReported => false;
        public bool Stopped { get; private set; }
        public Task UpdatePolicyAsync(HelperPolicy policy, CancellationToken ct) { Policy = policy; return Task.CompletedTask; }
        public Task StopAsync(CancellationToken ct) { Stopped = true; return Task.CompletedTask; }
    }

    private sealed class FakeFactory : IHelperInstanceFactory
    {
        public List<FakeHelper> Started { get; } = new();
        public IHelperInstance Start(InteractiveSessionInfo session, HelperPolicy policy)
        {
            var h = new FakeHelper { Session = session, Policy = policy };
            Started.Add(h);
            return h;
        }
    }

    [Fact]
    public async Task The_supervisor_gives_the_camera_to_one_session_and_takes_it_back_on_lock_and_policy_off()
    {
        var (policy, sessions, gate, _) = NewGate();
        sessions.Current.Add(Session(3, @"CORP\bob", kind: "remote"));
        var active = new ActiveSessions();
        active.List.Add(new(3, @"CORP\bob"));
        var factory = new FakeFactory();
        var supervisor = new SessionHelperSupervisor(new ClipboardPolicyState(), new ScreenTextPolicyState(), active, factory,
            new TestOptionsMonitor<AgentOptions>(new AgentOptions()), NullLogger<SessionHelperSupervisor>.Instance, webcam: gate);

        policy.Apply(WebcamPolicySnapshot.Off);
        await supervisor.TickAsync(default);
        Assert.Empty(factory.Started); // policy off: no helper, so no camera

        policy.Apply(Snapshot());
        await supervisor.TickAsync(default);
        var alice = factory.Started.Single(h => h.Session.SessionId == 2);
        var bob = factory.Started.Single(h => h.Session.SessionId == 3);
        Assert.Equal(Default, alice.Policy.Webcam);
        Assert.Null(bob.Policy.Webcam);

        sessions.Current[0] = Session(2, @"CORP\alice", locked: true);
        await supervisor.TickAsync(default);
        Assert.Null(alice.Policy.Webcam);
        Assert.False(alice.Stopped); // the helper stays for the other modules

        sessions.Current[0] = Session(2, @"CORP\alice");
        await supervisor.TickAsync(default);
        Assert.NotNull(alice.Policy.Webcam);

        policy.Apply(WebcamPolicySnapshot.Off);
        await supervisor.TickAsync(default);
        Assert.True(alice.Stopped && bob.Stopped);
    }

    [Fact]
    public void A_lock_or_policy_change_wakes_the_supervisor()
    {
        var (policy, _, gate, notifications) = NewGate();
        var changes = 0;
        gate.Changed += () => changes++;
        notifications.Report(SessionChangeKind.Lock, 2);
        Assert.Equal(1, changes);
        policy.Apply(WebcamPolicySnapshot.Off);
        Assert.Equal(2, changes);
        notifications.Report(SessionChangeKind.Unlock, 2); // off: nothing to re-check
        Assert.Equal(2, changes);
    }

    // ---- protocol --------------------------------------------------------------

    private static WebcamReport Started(params string[] classes) => new(WebcamReport.Started, CameraId: 0,
        ModelName: "test-model", ModelVersion: "pretrained-aaaaaaaaaaaa", SupportedClasses: (classes.Length == 0 ? new[] { "phone" } : classes).ToList());
    private static WebcamReport Phone(double confidence = 0.6) => new(WebcamReport.Detection, "phone", confidence, CameraId: 0,
        ModelName: "test-model", ModelVersion: "pretrained-aaaaaaaaaaaa");

    [Fact]
    public void Reports_are_validated()
    {
        foreach (var ok in new[] { Started(), Started("phone", "camera"), Phone(), Phone(0), Phone(1), new WebcamReport("stopped"),
            new WebcamReport("unavailable", Reason: "camera_not_opened"), new WebcamReport("error", Reason: "worker_crashed") })
            Assert.Null(ok.Validate());
        foreach (var bad in new[]
        {
            new WebcamReport("blackout"), new WebcamReport("started"), Started("laptop"), Phone(1.01), Phone(-0.1), Phone(double.NaN),
            Phone() with { DetectionClass = "person" }, Phone() with { Reason = "worker_crashed" }, Phone() with { CameraId = 16 },
            Phone() with { ModelName = "a b" }, Phone() with { ModelVersion = new string('a', 65) },
            new WebcamReport("unavailable", Reason: "worker_crashed"), new WebcamReport("error", Reason: "C:\\x"), new WebcamReport("error"),
            new WebcamReport("stopped", Confidence: 0.5), new WebcamReport("stopped", Blackout: true),
        })
            Assert.NotNull(bad.Validate());
        Assert.NotNull(new HelperWebcamPolicy(0, 30, 1, null).Validate());
        Assert.Null((Phone() with { Blackout = true }).Validate());
        Assert.NotNull(new HelperWebcamPolicy(0, 2, 1, null, Blackout: true, BlackoutSeconds: 4).Validate());
        Assert.NotNull(new HelperWebcamPolicy(0, 2, 1, null, Blackout: true, BlackoutSeconds: 601).Validate());
        Assert.NotNull(new HelperPolicy(false, false, false, 60, Webcam: new(0, 2, 0, null)).Validate());
    }

    [Fact]
    public void The_pipe_refuses_a_report_that_carries_anything_else()
    {
        static HelperMessage Decode(string body) => SessionHelperProtocol.Decode(
            Encoding.UTF8.GetBytes("{\"v\":1,\"type\":\"webcam_report\",\"body\":" + body + "}"), SessionHelperProtocol.Direction.HelperToService);
        Assert.Equal(Phone(), Decode("""{"kind":"detection","detection_class":"phone","confidence":0.6,"camera_id":0,"model_name":"test-model","model_version":"pretrained-aaaaaaaaaaaa"}"""));
        foreach (var extra in new[] { "image", "frame", "thumbnail", "window_title" })
            Assert.Throws<SessionHelperProtocolException>(() => Decode($$"""{"kind":"detection","detection_class":"phone","confidence":0.6,"{{extra}}":"aGk="}"""));
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Decode(
            Encoding.UTF8.GetBytes("""{"v":1,"type":"webcam_report","body":{"kind":"stopped"}}"""), SessionHelperProtocol.Direction.ServiceToHelper));
    }

    private sealed class RecordingHandler : ISessionHelperMessageHandler
    {
        public List<WebcamReport> Received { get; } = new();
        public Task OnClipboardChangedAsync(InteractiveSessionInfo s, ClipboardChanged m, ISessionHelperChannel c, CancellationToken ct) => Task.CompletedTask;
        public Task OnPasteAttemptedAsync(InteractiveSessionInfo s, PasteAttempted m, CancellationToken ct) => Task.CompletedTask;
        public Task OnScreenTextAsync(InteractiveSessionInfo s, ScreenTextCaptured m, CancellationToken ct) => Task.CompletedTask;
        public void OnStatus(InteractiveSessionInfo s, HelperStatus m) { }
        public void OnDisconnected(InteractiveSessionInfo s) { }
        public void OnWebcamReport(InteractiveSessionInfo s, WebcamReport m) => Received.Add(m);
    }

    private sealed class ScriptedStream : MemoryStream
    {
        public ScriptedStream(params HelperMessage[] messages) : base(messages.SelectMany(SessionHelperProtocol.Encode).ToArray(), writable: false) { }
        public override bool CanWrite => true;
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task The_service_drops_detections_its_policy_does_not_allow()
    {
        async Task<List<string>> Run(HelperWebcamPolicy? policy, int pid = 4242)
        {
            var handler = new RecordingHandler();
            using var stream = new ScriptedStream(new HelperHello(4242, 2), Started(), Phone(), new WebcamReport("stopped"));
            await new SessionHelperConnection(stream, Alice, pid, new HelperPolicy(false, false, false, 60, Webcam: policy), handler, NullLogger.Instance).RunAsync(default);
            return handler.Received.Select(r => r.Kind).ToList();
        }
        Assert.Equal(new[] { "started", "detection", "stopped" }, await Run(Default));
        Assert.Equal(new[] { "stopped" }, await Run(null));
        // A process other than the one the service launched is refused.
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => Run(Default, pid: 1));
    }

    // ---- worker ----------------------------------------------------------------

    private sealed class FakeCamera : IWebcamProvider
    {
        public volatile bool Available = true;
        public volatile FakeDevice? Last;
        public int Opened;
        public int Open_;
        public IReadOnlyList<WebcamDeviceInfo> GetAvailableCameras() => new[] { new WebcamDeviceInfo(0, "fake") };
        public IWebcamDevice? Open(int cameraId, int width, int height)
        {
            if (!Available) return null;
            Interlocked.Increment(ref Opened);
            Interlocked.Increment(ref Open_);
            return Last = new FakeDevice(this);
        }
    }

    private sealed class FakeDevice : IWebcamDevice
    {
        private readonly FakeCamera _owner;
        private int _disposed;
        public FakeDevice(FakeCamera owner) => _owner = owner;
        public int CameraId => 0;
        public volatile bool Connected = true;
        public bool IsOpen => Connected && _disposed == 0;
        public bool TryRead(out WebcamRawFrame frame)
        {
            frame = IsOpen ? new WebcamRawFrame(new byte[64 * 64 * 3], 64, 64) : default;
            return IsOpen;
        }
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0) Interlocked.Decrement(ref _owner.Open_);
        }
    }

    private sealed class FakeBackend : IInferenceBackend
    {
        public volatile bool PhoneInView = true;
        public volatile bool Fails;
        public int InputSize => 64;
        public InferenceOutput Run(float[] input)
        {
            if (Fails) throw new DetectionInferenceException("scripted failure");
            // [1, 4 + 1 class, 8 boxes]: rows of cx, cy, w, h, score; only box 0 is real.
            var data = new float[5 * 8];
            (data[0], data[8], data[16], data[24], data[32]) = (32f, 32f, 20f, 20f, PhoneInView ? 0.8f : 0f);
            return new InferenceOutput(data, new[] { 1, 5, 8 });
        }
        public void Dispose() { }
    }

    private static WebcamDetectionEngine Engine(FakeBackend backend) => new(backend,
        new ModelInfo("test-model", "pretrained", 64, new Dictionary<int, string> { [0] = "phone" }, Hash), new DetectionOptions { ConfidenceThreshold = 0.3 });

    // Stdin that stays open until closed, like the helper's end of the pipe.
    private sealed class HeldInput : TextReader
    {
        private readonly Channel<string> _lines = Channel.CreateUnbounded<string>();
        public HeldInput(string first) => _lines.Writer.TryWrite(first);
        public void CloseInput() => _lines.Writer.TryComplete();
        public override async Task<string?> ReadLineAsync()
        {
            try { return await _lines.Reader.ReadAsync(); }
            catch (ChannelClosedException) { return null; }
        }
    }

    private sealed class LineWriter : TextWriter
    {
        public ConcurrentQueue<string> Lines { get; } = new();
        public override Encoding Encoding => Encoding.UTF8;
        public override void WriteLine(string? value) => Lines.Enqueue(value!);
        public List<WebcamReport> Reports => Lines.Where(l => l != WebcamWorkerHost.AliveLine).Select(l => WebcamWorkerHost.Parse(l)!).ToList();
        public bool Has(string kind) => Reports.Any(r => r.Kind == kind);
    }

    private static string PolicyLine(HelperWebcamPolicy p) => JsonSerializer.Serialize(p, SessionHelperProtocol.JsonOptions);

    private static async Task Until(Func<bool> condition, int seconds = 15)
    {
        for (var i = 0; i < seconds * 20 && !condition(); i++) await Task.Delay(50);
        Assert.True(condition());
    }

    [Fact]
    public async Task The_worker_reports_a_confirmed_phone_as_metadata_and_releases_the_camera_when_told_to_stop()
    {
        var camera = new FakeCamera();
        var input = new HeldInput(PolicyLine(Default));
        var output = new LineWriter();
        var run = WebcamWorkerHost.RunAsync(input, output, _ => Engine(new FakeBackend()), camera);
        await Until(() => output.Has("detection"));
        Assert.Equal(1, camera.Open_);

        input.CloseInput();
        Assert.Equal(WebcamWorkerHost.ExitStopped, await run.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal(0, camera.Open_);
        Assert.Equal(1, camera.Opened);

        var started = output.Reports.Single(r => r.Kind == "started");
        Assert.Equal(new[] { "phone" }, started.SupportedClasses);
        var found = output.Reports.First(r => r.Kind == "detection");
        Assert.Equal(("phone", 0.8, "test-model", "pretrained-aaaaaaaaaaaa"), (found.DetectionClass, found.Confidence, found.ModelName, found.ModelVersion));
        Assert.Contains(WebcamWorkerHost.AliveLine, output.Lines);
        Assert.All(output.Lines, l => Assert.True(l.Length < 400)); // nothing the size of an image
    }

    [Fact]
    public async Task Without_a_usable_model_the_camera_is_never_opened()
    {
        var empty = Directory.CreateTempSubdirectory("AegisWebcamModel_").FullName;
        try
        {
            async Task<string?> Reason()
            {
                var camera = new FakeCamera();
                var output = new LineWriter();
                var code = await WebcamWorkerHost.RunAsync(new HeldInput(PolicyLine(Default)), output, p => WebcamModelCatalog.Load(empty, p.ConfidenceThreshold), camera);
                Assert.Equal(WebcamWorkerHost.ExitFailed, code);
                Assert.Equal(0, camera.Opened);
                return output.Reports.Single().Reason;
            }
            Assert.Equal("model_unavailable", await Reason());

            // A file with the right name and a matching manifest, but not the pinned one.
            var dir = Directory.CreateDirectory(Path.Combine(empty, "pretrained")).FullName;
            var bytes = Encoding.UTF8.GetBytes("not the approved model");
            File.WriteAllBytes(Path.Combine(dir, "webcam-detector-pretrained.onnx"), bytes);
            var sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant();
            File.WriteAllText(Path.Combine(dir, "model-manifest.json"),
                """{"file":"webcam-detector-pretrained.onnx","sha256":"SHA","status":"pretrained","imgsz":640,"output_class_map":{"67":"phone"}}""".Replace("SHA", sha));
            Assert.Equal("model_rejected", await Reason());
        }
        finally
        {
            Directory.Delete(empty, recursive: true);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("{}")]
    [InlineData("not json")]
    [InlineData("""{"camera_id":0,"capture_fps":60,"detection_interval_seconds":1,"confidence_threshold":null}""")]
    public async Task The_worker_refuses_settings_it_cannot_trust(string line)
    {
        var camera = new FakeCamera();
        Assert.Equal(WebcamWorkerHost.ExitFailed, await WebcamWorkerHost.RunAsync(new StringReader(line), new LineWriter(), _ => Engine(new FakeBackend()), camera));
        Assert.Equal(0, camera.Opened);
    }

    [Fact]
    public async Task A_missing_camera_is_one_report_not_one_per_attempt()
    {
        var camera = new FakeCamera { Available = false };
        var input = new HeldInput(PolicyLine(Default));
        var output = new LineWriter();
        var run = WebcamWorkerHost.RunAsync(input, output, _ => Engine(new FakeBackend()), camera);
        await Until(() => output.Has("unavailable"));
        input.CloseInput();
        Assert.Equal(WebcamWorkerHost.ExitStopped, await run.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal("camera_not_opened", output.Reports.Single().Reason);
    }

    [Fact]
    public async Task An_unplugged_camera_is_reported()
    {
        var camera = new FakeCamera();
        var input = new HeldInput(PolicyLine(Default));
        var output = new LineWriter();
        var run = WebcamWorkerHost.RunAsync(input, output, _ => Engine(new FakeBackend()), camera);
        await Until(() => output.Has("started"));
        camera.Available = false;
        camera.Last!.Connected = false;
        await Until(() => output.Has("unavailable"));
        Assert.Equal("camera_disconnected", output.Reports.Single(r => r.Kind == "unavailable").Reason);
        Assert.Equal(0, camera.Open_);
        input.CloseInput();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Repeated_inference_failures_end_the_worker()
    {
        var camera = new FakeCamera();
        var output = new LineWriter();
        var code = await WebcamWorkerHost.RunAsync(new HeldInput(PolicyLine(Default)), output, _ => Engine(new FakeBackend { Fails = true }), camera)
            .WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(WebcamWorkerHost.ExitFailed, code);
        Assert.Equal("inference_failed", output.Reports.Single(r => r.Kind == "error").Reason);
        Assert.False(output.Has("detection"));
        Assert.Equal(0, camera.Open_);
    }

    [Fact]
    public void Only_the_exact_argument_starts_the_worker_and_stray_output_is_ignored()
    {
        Assert.True(WebcamWorkerHost.IsInvocation(new[] { "--internal-webcam-worker" }));
        Assert.False(WebcamWorkerHost.IsInvocation(new[] { "--internal-webcam-worker", "x" }));
        Assert.False(WebcamWorkerHost.IsInvocation(Array.Empty<string>()));
        Assert.Null(WebcamWorkerHost.Parse("[ WARN:0] global cap.cpp"));
        Assert.Null(WebcamWorkerHost.Parse("aegis-webcam {\"kind\":\"blackout\"}"));
        Assert.Null(WebcamWorkerHost.Parse("aegis-webcam null"));
        Assert.Null(WebcamWorkerHost.Parse("aegis-webcam {\"kind\":\"stopped\",\"image\":\"aGk=\"}"));
        var line = WebcamWorkerHost.Format(Phone());
        Assert.Equal(Phone(), WebcamWorkerHost.Parse(line));
    }

    // ---- helper ----------------------------------------------------------------

    private sealed class RecordingChannel : ISessionHelperChannel
    {
        public ConcurrentQueue<WebcamReport> Sent { get; } = new();
        public Task SendAsync(HelperMessage message, CancellationToken ct)
        {
            SessionHelperProtocol.Encode(message);
            Sent.Enqueue((WebcamReport)message);
            return Task.CompletedTask;
        }
        public int Count(string kind) => Sent.Count(r => r.Kind == kind);
    }

    private sealed class FakeWorkers
    {
        public int Running;
        public int MaxRunning;
        public ConcurrentQueue<FakeWorker> All { get; } = new();
        public Func<string?[]> Script = () => Array.Empty<string?>();
        public IWebcamWorker Start(HelperWebcamPolicy policy)
        {
            var w = new FakeWorker(this, policy);
            foreach (var line in Script()) w.Lines.Writer.TryWrite(line);
            All.Enqueue(w);
            MaxRunning = Math.Max(MaxRunning, Interlocked.Increment(ref Running));
            return w;
        }
    }

    private sealed class FakeWorker : IWebcamWorker
    {
        private readonly FakeWorkers _owner;
        public HelperWebcamPolicy Policy { get; }
        public Channel<string?> Lines { get; } = Channel.CreateUnbounded<string?>();
        public FakeWorker(FakeWorkers owner, HelperWebcamPolicy policy) { _owner = owner; Policy = policy; }
        public async Task<string?> ReadLineAsync() => await Lines.Reader.ReadAsync();
        public async ValueTask DisposeAsync()
        {
            await Task.Delay(30);
            Interlocked.Decrement(ref _owner.Running);
        }
    }

    [Fact]
    public async Task The_helper_runs_one_worker_while_the_policy_is_on_and_none_otherwise()
    {
        var channel = new RecordingChannel();
        var workers = new FakeWorkers { Script = () => new[] { WebcamWorkerHost.AliveLine, "stray native output", WebcamWorkerHost.Format(Started()), WebcamWorkerHost.Format(Phone()) } };
        var sensor = new WebcamHelperSensors(channel, workers.Start);
        sensor.Apply(null);
        await Task.Delay(50);
        Assert.Empty(workers.All); // off: no worker process at all

        sensor.Apply(Default);
        sensor.Apply(Default); // unchanged: nothing happens
        await Until(() => channel.Count("detection") == 1);
        Assert.Single(workers.All);

        var changed = Default with { CameraId = 1 };
        sensor.Apply(changed);
        await Until(() => channel.Count("detection") == 2);
        Assert.Equal(changed, workers.All.Last().Policy);
        Assert.Equal(1, channel.Count("stopped"));

        sensor.Apply(null);
        await Until(() => channel.Count("stopped") == 2 && workers.Running == 0);
        Assert.Equal(1, workers.MaxRunning); // never two on the camera
        await sensor.DisposeAsync();
    }

    private sealed class FakeBlackout : IWebcamBlackout
    {
        public int Detections;
        public int Clears;
        public bool Disposed;
        public bool Fail;
        public bool Covered;
        public Task<bool> OnDetectionAsync(WebcamReport detection, CancellationToken ct)
        {
            Interlocked.Increment(ref Detections);
            if (Fail) throw new InvalidOperationException("overlay broken");
            Covered = true;
            return Task.FromResult(true);
        }
        public Task ClearAsync(CancellationToken ct)
        {
            Interlocked.Increment(ref Clears);
            Covered = false;
            return Task.CompletedTask;
        }
        public ValueTask DisposeAsync()
        {
            Disposed = true;
            Covered = false;
            return ValueTask.CompletedTask;
        }
    }

    private static readonly HelperWebcamPolicy BlackoutPolicy = new(0, 2, 1, null, Blackout: true, BlackoutSeconds: 30);

    [Fact]
    public async Task Blackout_mode_covers_the_screen_on_a_detection_and_says_so_on_the_report()
    {
        var channel = new RecordingChannel();
        var workers = new FakeWorkers { Script = () => new[] { WebcamWorkerHost.Format(Started()), WebcamWorkerHost.Format(Phone()) } };
        var blackout = new FakeBlackout();
        var now = T0;
        var sensor = new WebcamHelperSensors(channel, workers.Start, blackout: _ => blackout, now: () => now, clearPoll: TimeSpan.FromMilliseconds(10));
        sensor.Apply(BlackoutPolicy);
        await Until(() => channel.Count("detection") == 1);
        Assert.True(channel.Sent.Single(r => r.Kind == "detection").Blackout);
        Assert.True(blackout.Covered);

        // nothing seen for longer than ClearAfter: the screen is uncovered
        now = now.Add(WebcamHelperSensors.ClearAfter(BlackoutPolicy));
        await Until(() => blackout.Clears == 1);
        Assert.False(blackout.Covered);

        sensor.Apply(null);
        await Until(() => blackout.Disposed); // policy off: overlay gone
        await sensor.DisposeAsync();
    }

    [Fact]
    public async Task Log_only_mode_never_creates_an_overlay_and_a_broken_overlay_fails_open()
    {
        var channel = new RecordingChannel();
        var workers = new FakeWorkers { Script = () => new[] { WebcamWorkerHost.Format(Started()), WebcamWorkerHost.Format(Phone()) } };
        var created = 0;
        var sensor = new WebcamHelperSensors(channel, workers.Start, blackout: _ => { created++; return new FakeBlackout(); });
        sensor.Apply(Default);
        await Until(() => channel.Count("detection") == 1);
        Assert.Equal(0, created);
        Assert.Null(channel.Sent.Single(r => r.Kind == "detection").Blackout);
        await sensor.DisposeAsync();

        var channel2 = new RecordingChannel();
        var broken = new FakeBlackout { Fail = true };
        var sensor2 = new WebcamHelperSensors(channel2, workers.Start, blackout: _ => broken);
        sensor2.Apply(BlackoutPolicy);
        await Until(() => channel2.Count("detection") == 1);
        Assert.False(channel2.Sent.Single(r => r.Kind == "detection").Blackout); // still reported, screen not covered
        await sensor2.DisposeAsync();

        var channel3 = new RecordingChannel();
        var sensor3 = new WebcamHelperSensors(channel3, workers.Start, blackout: _ => throw new InvalidOperationException("no desktop"));
        sensor3.Apply(BlackoutPolicy);
        await Until(() => channel3.Count("detection") == 1);
        Assert.Null(channel3.Sent.Single(r => r.Kind == "detection").Blackout);
        await sensor3.DisposeAsync();
    }

    [Fact]
    public void Blackout_overlay_options_are_valid_and_confirmed_events_need_one_report()
    {
        var o = OverlayWebcamBlackout.Options(BlackoutPolicy);
        Assert.Empty(o.Validate());
        Assert.Equal((1, 30, true, true), (o.RequiredConsecutiveDetections, o.BlackoutDurationSeconds, o.RestoreOnDetectionClear, o.ManualOverrideEnabled));
        var e = OverlayWebcamBlackout.ToEvent(Phone(0.7), 1, T0);
        Assert.Null(e.Validate());
        Assert.Equal(("phone", 0.7, "camera-1", true), (e.DetectionType, e.Confidence, e.CameraId, e.Confirmed));
        // blackout analyses every frame: the screen returns 2 s after the last sighting, whatever the interval
        Assert.Equal(TimeSpan.FromSeconds(2), WebcamHelperSensors.ClearAfter(BlackoutPolicy));
        Assert.Equal(TimeSpan.FromSeconds(2), WebcamHelperSensors.ClearAfter(BlackoutPolicy with { DetectionIntervalSeconds = 10 }));
        var logOnly = BlackoutPolicy with { Blackout = false };
        Assert.Equal(TimeSpan.FromSeconds(3), WebcamHelperSensors.ClearAfter(logOnly));
        Assert.Equal(TimeSpan.FromSeconds(21), WebcamHelperSensors.ClearAfter(logOnly with { DetectionIntervalSeconds = 10 }));
    }

    [Fact]
    public void Blackout_mode_uses_the_sensitive_threshold_unless_the_admin_set_one()
    {
        Assert.Equal(0.15, WebcamModelCatalog.ThresholdFor(BlackoutPolicy));
        Assert.Equal(0.4, WebcamModelCatalog.ThresholdFor(BlackoutPolicy with { ConfidenceThreshold = 0.4 }));
        Assert.Null(WebcamModelCatalog.ThresholdFor(BlackoutPolicy with { Blackout = false })); // the model's own default
    }

    [Fact]
    public void Blackout_reports_a_sure_sighting_at_once_and_waits_for_a_second_weak_one()
    {
        DetectionResult D(double c) => new("phone", c, new BoundingBox(0, 0, 10, 10), T0, "test");
        var none = Array.Empty<ConfirmedDetection>();
        // sure (>= 0.30): reported on its own frame
        var sure = WebcamBlackoutTuning.Report(true, new[] { D(0.2), D(0.34) }, none);
        Assert.Equal(0.34, Assert.Single(sure).Detection.Confidence);
        // weak: left to the stabilizer
        Assert.Empty(WebcamBlackoutTuning.Report(true, new[] { D(0.2) }, none));
        // log only never short-cuts the stabilizer
        Assert.Empty(WebcamBlackoutTuning.Report(false, new[] { D(0.9) }, none));
        // already confirmed: not reported twice
        var confirmed = new[] { new ConfirmedDetection(D(0.25), 2, 5, false) };
        Assert.Single(WebcamBlackoutTuning.Report(true, new[] { D(0.5) }, confirmed));
    }

    [Fact]
    public void Blackout_stabilizer_confirms_on_two_sightings_in_five_frames()
    {
        var o = WebcamBlackoutTuning.Stabilizer();
        Assert.Empty(o.Validate());
        var s = new DetectionStabilizer(o);
        var phone = new DetectionResult("phone", 0.18, new BoundingBox(0, 0, 10, 10), T0, "test");
        var t = T0;
        Assert.Empty(s.Update(new[] { phone }, t));                       // one noisy frame: not yet
        Assert.Empty(s.Update(Array.Empty<DetectionResult>(), t = t.AddMilliseconds(100)));
        Assert.Single(s.Update(new[] { phone }, t = t.AddMilliseconds(100))); // second sighting 0.2 s in: confirmed
    }

    [Fact]
    public void Blackout_mode_reaches_the_helper_policy_and_the_events()
    {
        var snap = Snapshot(new WebcamConfig(Mode: "blackout", BlackoutSeconds: 45));
        Assert.Equal((true, 45), (snap.ToHelperPolicy().Blackout, snap.ToHelperPolicy().BlackoutSeconds));
        Assert.Equal("blackout", snap.Mode);
        Assert.Equal(600, Snapshot(new WebcamConfig(Mode: "blackout", BlackoutSeconds: 9999)).Settings.BlackoutSeconds);
        Assert.False(Snapshot().ToHelperPolicy().Blackout);

        var rig = new Rig(new WebcamConfig(Mode: "blackout", ThrottleSeconds: 60));
        rig.Report(Started());
        rig.Report(Phone() with { Blackout = true });
        var e = rig.Sink.Of("phone_detected").Single();
        Assert.Equal(("blackout", true), (e.Mode, e.ScreenBlackout));
        Assert.Equal("blackout", rig.Sink.Items[0].Mode); // status events carry the mode too
        Assert.Null(rig.Sink.Items[0].ScreenBlackout);

        var logOnly = new Rig();
        logOnly.Report(Started());
        logOnly.Report(Phone());
        Assert.Equal(("log_only", (bool?)null), (logOnly.Sink.Of("phone_detected").Single().Mode, logOnly.Sink.Of("phone_detected").Single().ScreenBlackout));
    }

    [Fact]
    public async Task A_failing_worker_is_retried_with_a_growing_delay_and_reported_once()
    {
        var channel = new RecordingChannel();
        var workers = new FakeWorkers { Script = () => new string?[] { WebcamWorkerHost.Format(new WebcamReport("error", Reason: "model_unavailable")), null } };
        var sensor = new WebcamHelperSensors(channel, workers.Start, minBackoff: TimeSpan.FromMilliseconds(20));
        sensor.Apply(Default);
        await Until(() => workers.All.Count >= 4);
        Assert.Equal("model_unavailable", Assert.Single(channel.Sent).Reason);

        workers.Script = () => new[] { WebcamWorkerHost.Format(Started()), null }; // works, then crashes
        await Until(() => channel.Sent.Any(r => r.Reason == "worker_crashed"));
        Assert.Contains(channel.Sent, r => r.Kind == "started");
        await sensor.DisposeAsync();
        Assert.Equal(0, workers.Running);

        var real = new WebcamHelperSensors(channel);
        Assert.Equal(new[] { 10, 20, 40, 300, 300 }, new[] { 1, 2, 3, 10, 1000 }.Select(n => (int)real.BackoffFor(n).TotalSeconds));
    }

    [Fact]
    public async Task A_worker_that_goes_silent_or_cannot_start_is_replaced()
    {
        var channel = new RecordingChannel();
        var workers = new FakeWorkers();
        var sensor = new WebcamHelperSensors(channel, workers.Start, TimeSpan.FromMilliseconds(20), stallTimeout: TimeSpan.FromMilliseconds(100));
        sensor.Apply(Default);
        await Until(() => workers.All.Count >= 2);
        Assert.Equal("worker_stalled", channel.Sent.First().Reason);
        await sensor.DisposeAsync();

        var refused = new RecordingChannel();
        var broken = new WebcamHelperSensors(refused, _ => throw new InvalidOperationException("no"), TimeSpan.FromMilliseconds(20));
        broken.Apply(Default);
        await Until(() => !refused.Sent.IsEmpty);
        Assert.Equal("worker_crashed", refused.Sent.First().Reason);
        await broken.DisposeAsync();
    }

    // ---- service ---------------------------------------------------------------

    private sealed class ListSink : IWebcamEventSink
    {
        public List<WebcamEventItem> Items { get; } = new();
        public void Add(WebcamEventItem item) => Items.Add(item);
        public IEnumerable<WebcamEventItem> Of(string type) => Items.Where(i => i.EventType == type);
    }

    private sealed class Rig
    {
        public readonly WebcamPolicyState Policy = new();
        public readonly FakeSessions Sessions = new();
        public readonly ListSink Sink = new();
        public DateTimeOffset Now = T0;
        public readonly WebcamDetectionService Service;

        public Rig(WebcamConfig? config = null)
        {
            Policy.Apply(Snapshot(config));
            Service = new WebcamDetectionService(Policy, new WebcamSessionGate(Policy, Sessions), Sessions, Sink,
                NullLogger<WebcamDetectionService>.Instance, now: () => Now);
        }

        public void Report(WebcamReport r, double afterSeconds = 0, InteractiveSessionInfo? session = null)
        {
            Now = Now.AddSeconds(afterSeconds);
            Service.OnReport(session ?? Alice, r);
        }
    }

    [Fact]
    public void A_detection_becomes_a_log_only_event_with_provenance_and_attribution()
    {
        var rig = new Rig();
        rig.Report(Started());
        rig.Report(Phone(0.61));
        var started = rig.Sink.Items[0];
        Assert.Equal(("webcam_monitoring_started", "agent"), (started.EventType, started.DetectionSource));
        Assert.Equal(new[] { "phone" }, started.SupportedClasses);

        var e = rig.Sink.Items[1];
        Assert.Equal(("phone_detected", "phone", 0.61, 1, "log_only", "webcam_model"),
            (e.EventType, e.DetectionClass, e.Confidence, e.RecurrenceCount, e.Mode, e.DetectionSource));
        Assert.Equal((@"CORP\alice", "S-1-5-21-1-2-3-1001", 2, "console_session", "camera-0"),
            (e.UserName, e.UserSid, e.WindowsSessionId, e.UserAttribution, e.WebcamDeviceId));
        Assert.Equal((PolicyId, 3, Hash), (e.PolicyId, e.PolicyVersion, e.PolicyContentHash));
        Assert.True(Guid.TryParse(e.PolicyDecisionId, out _) && Guid.TryParse(e.EventId, out _));
        Assert.Equal("2026-12-20T09:00:00.000Z", e.OccurredAt);
    }

    [Fact]
    public void An_unknown_user_is_never_made_up()
    {
        var rig = new Rig();
        var nobody = new InteractiveSessionInfo(2, null);
        rig.Report(Started(), session: nobody);
        Assert.Equal(("unresolved", null, null), (rig.Sink.Items[0].UserAttribution, rig.Sink.Items[0].UserName, rig.Sink.Items[0].UserSid));
        // Windows names a different user now: the name the helper was started for, without that user's SID.
        rig.Report(Started(), session: new(2, @"CORP\carol"));
        var carol = rig.Sink.Items.Last();
        Assert.Equal((@"CORP\carol", null), (carol.UserName, carol.UserSid));
    }

    [Fact]
    public void Repeats_are_counted_and_summarised_and_a_new_sighting_is_sent_at_once()
    {
        var rig = new Rig(new WebcamConfig(ThrottleSeconds: 60));
        rig.Report(Started());
        rig.Report(Phone(0.5));
        for (var i = 0; i < 30; i++) rig.Report(Phone(i == 10 ? 0.9 : 0.5), afterSeconds: 1);
        Assert.Single(rig.Sink.Of("phone_detected"));

        rig.Now = rig.Now.AddSeconds(30);
        rig.Service.FlushDue();
        var summary = rig.Sink.Of("phone_detected").Last();
        Assert.Equal((30, 0.9), (summary.RecurrenceCount, summary.Confidence));
        Assert.Equal("2026-12-20T09:00:01.000Z", summary.FirstSeenAt);
        Assert.Equal("2026-12-20T09:00:30.000Z", summary.LastSeenAt);
        Assert.Equal(summary.LastSeenAt, summary.OccurredAt);

        rig.Now = rig.Now.AddSeconds(61); // quiet for a whole window
        rig.Service.FlushDue();
        Assert.Equal(2, rig.Sink.Of("phone_detected").Count());
        rig.Report(Phone());
        Assert.Equal(3, rig.Sink.Of("phone_detected").Count());
        Assert.Equal(1, rig.Sink.Items.Last().RecurrenceCount);
    }

    [Fact]
    public void Another_class_or_session_is_not_held_back()
    {
        var rig = new Rig();
        rig.Report(Started("camera", "phone"));
        rig.Report(Phone());
        rig.Report(Phone() with { DetectionClass = "camera" });
        Assert.Single(rig.Sink.Of("camera_device_detected"));
        var bob = new InteractiveSessionInfo(3, @"CORP\bob");
        rig.Report(Started(), session: bob);
        rig.Report(Phone(), session: bob);
        Assert.Equal(2, rig.Sink.Of("phone_detected").Count());
    }

    [Fact]
    public void Detections_that_do_not_qualify_are_ignored()
    {
        var rig = new Rig(new WebcamConfig(ConfidenceThreshold: 0.5));
        rig.Report(Phone()); // not monitoring yet
        rig.Report(Started());
        rig.Report(Phone(0.4)); // below the policy's threshold
        rig.Report(Phone() with { DetectionClass = "camera" }); // the loaded model cannot see cameras
        rig.Policy.Apply(WebcamPolicySnapshot.Off);
        rig.Report(Phone()); // policy off
        Assert.Equal("webcam_monitoring_started", Assert.Single(rig.Sink.Items).EventType);
    }

    [Theory]
    [InlineData("policy", "policy_disabled")]
    [InlineData("lock", "session_locked")]
    [InlineData("remote", "session_not_eligible")]
    [InlineData("settings", "settings_changed")]
    public void Stopping_says_why_and_loses_no_count(string how, string reason)
    {
        var rig = new Rig();
        rig.Report(Started());
        rig.Report(Phone());
        rig.Report(Phone(), afterSeconds: 2);
        if (how == "policy") rig.Policy.Apply(WebcamPolicySnapshot.Off);
        if (how == "lock") rig.Sessions.Current[0] = Session(2, @"CORP\alice", locked: true);
        if (how == "remote") rig.Sessions.Current[0] = Session(2, @"CORP\alice", kind: "remote");
        rig.Report(new WebcamReport("stopped", CameraId: 0), afterSeconds: 1);

        Assert.Equal(new[] { "webcam_monitoring_started", "phone_detected", "phone_detected", "webcam_monitoring_stopped" }, rig.Sink.Items.Select(i => i.EventType));
        var stopped = rig.Sink.Items.Last();
        Assert.Equal(reason, stopped.StatusReason);
        Assert.Equal((PolicyId, 3), (stopped.PolicyId, stopped.PolicyVersion)); // the policy it ran under
        rig.Service.OnHelperDisconnected(Alice);
        rig.Service.StopAll();
        Assert.Equal(4, rig.Sink.Items.Count); // reported once
    }

    [Fact]
    public void Trouble_is_reported_and_logoff_and_agent_stop_end_monitoring()
    {
        var rig = new Rig();
        rig.Report(Started());
        rig.Report(new WebcamReport("unavailable", Reason: "camera_disconnected", CameraId: 0));
        rig.Report(Started());
        rig.Report(new WebcamReport("error", Reason: "worker_crashed"));
        Assert.Equal(new[] { null, "camera_disconnected", null, "worker_crashed" }, rig.Sink.Items.Select(i => i.StatusReason));
        rig.Report(Started());
        rig.Service.OnHelperDisconnected(Alice);
        Assert.Equal("helper_ended", rig.Sink.Items.Last().StatusReason);
        rig.Report(Started());
        rig.Service.StopAll();
        Assert.Equal("agent_stopping", rig.Sink.Items.Last().StatusReason);
    }

    [Fact]
    public void A_flapping_helper_cannot_flood_the_queue()
    {
        var rig = new Rig();
        for (var i = 0; i < 500; i++)
        {
            rig.Report(Started());
            rig.Service.OnHelperDisconnected(Alice); // a new session state each time
        }
        Assert.Equal(WebcamDetectionService.MaxStatusEventsPerHour, rig.Sink.Items.Count);
        rig.Report(Started(), afterSeconds: 3600);
        Assert.Equal(WebcamDetectionService.MaxStatusEventsPerHour + 1, rig.Sink.Items.Count);
    }

    // ---- delivery --------------------------------------------------------------

    private sealed class MemoryStore : ISecureFileStore
    {
        public readonly List<byte[]> Lines = new();
        public void WriteEncrypted(string path, byte[] data) => throw new NotSupportedException();
        public byte[]? ReadDecrypted(string path) => throw new NotSupportedException();
        public bool IsEncrypted(string path) => true;
        public bool MigratePlaintextFile(string path) => false;
        public void AppendEncryptedLine(string path, byte[] lineData) => Lines.Add(lineData);
        public List<byte[]> ReadDecryptedLines(string path, int maxLines = int.MaxValue) => Lines.Take(maxLines).ToList();
        public void RemoveLines(string path, int count) => Lines.RemoveRange(0, Math.Min(count, Lines.Count));
        public int CountLines(string path) => Lines.Count;
        public bool IsLineFileEncrypted(string path) => true;
        public int MigratePlaintextLinesFile(string path) => 0;
    }

    private sealed class FakeManager : HttpMessageHandler
    {
        public Func<string, HttpStatusCode> Answer = _ => HttpStatusCode.OK;
        public List<(string Path, string? Token, string Body)> Requests { get; } = new();
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = await request.Content!.ReadAsStringAsync(ct);
            Requests.Add((request.RequestUri!.AbsolutePath, request.Headers.Authorization?.ToString(), body));
            return new HttpResponseMessage(Answer(body)) { Content = new StringContent("""{"ok":true,"inserted":1}""", Encoding.UTF8, "application/json") };
        }
    }

    private static (WebcamEventQueue Queue, FakeManager Manager, WebcamEventUploader Uploader) Delivery()
    {
        var queue = new WebcamEventQueue("unused", new MemoryStore());
        var manager = new FakeManager();
        var options = new TestOptionsMonitor<AgentOptions>(new AgentOptions { ManagerBaseUrl = "http://manager.test" });
        return (queue, manager, new WebcamEventUploader(NullLogger<WebcamEventUploader>.Instance, queue, new ManagerApiClient(new HttpClient(manager), options),
            new ConfigStore("unused"), options));
    }

    private static WebcamEventItem Event(string id) => new()
    {
        EventId = id, EventType = "phone_detected", OccurredAt = "2026-12-20T09:00:00.000Z", UserAttribution = "unresolved", DetectionSource = "webcam_model",
        DetectionClass = "phone", Confidence = 0.5, RecurrenceCount = 1,
    };

    [Fact]
    public async Task Events_stay_queued_until_the_manager_has_them()
    {
        var (queue, manager, uploader) = Delivery();
        queue.Add(Event("a"));
        queue.Add(Event("b"));
        manager.Answer = _ => HttpStatusCode.ServiceUnavailable;
        await Assert.ThrowsAsync<HttpRequestException>(() => uploader.FlushAsync("token", default));
        Assert.Equal(2, queue.Count());

        manager.Answer = _ => HttpStatusCode.OK;
        await uploader.FlushAsync("token", default);
        Assert.Equal(0, queue.Count());
        var sent = manager.Requests.Last();
        Assert.Equal(("/api/agents/webcam-events", "Bearer token"), (sent.Path, sent.Token));
        Assert.Equal(2, JsonDocument.Parse(sent.Body).RootElement.GetProperty("events").GetArrayLength());
    }

    [Fact]
    public async Task One_refused_event_does_not_block_the_queue()
    {
        var (queue, manager, uploader) = Delivery();
        foreach (var id in new[] { "good-1", "poison", "good-2" }) queue.Add(Event(id));
        manager.Answer = body => body.Contains("poison") ? HttpStatusCode.BadRequest : HttpStatusCode.OK;
        await uploader.FlushAsync("token", default);
        Assert.Equal(0, queue.Count());
        Assert.Equal(4, manager.Requests.Count); // the batch, then each on its own
    }

    // ---- boundaries ------------------------------------------------------------

    [Fact]
    public void The_uploaded_event_is_exactly_the_documented_contract_and_has_nowhere_to_put_an_image()
    {
        var names = JsonSerializer.SerializeToElement(Event("a")).EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal);
        Assert.Equal(new[]
        {
            "confidence", "detection_class", "detection_source", "event_id", "event_type", "first_seen_at", "last_seen_at", "mode", "model_name",
            "model_version", "occurred_at", "policy_content_hash", "policy_decision_id", "policy_id", "policy_version", "recurrence_count", "schema_version",
            "status_reason", "supported_classes", "user_attribution", "user_name", "user_sid", "webcam_device_id", "windows_session_id",
        }, names);
        var types = typeof(WebcamEventItem).GetProperties().Concat(typeof(WebcamReport).GetProperties()).Select(p => p.PropertyType);
        Assert.DoesNotContain(typeof(byte[]), types);
    }

    // The overlay ships with the agent (blackout mode), but nothing turns it on
    // unless the policy's mode says blackout: log_only and an absent mode stay
    // report-only, and the helper policy omits the flag entirely then.
    [Fact]
    public void The_blackout_overlay_is_used_only_in_blackout_mode()
    {
        Assert.False(Snapshot().Settings.Blackout);
        Assert.False(Snapshot(new WebcamConfig(Mode: "log_only")).ToHelperPolicy().Blackout);
        Assert.False(Default.Blackout);
        Assert.DoesNotContain("\"blackout\"", System.Text.Json.JsonSerializer.Serialize(Snapshot().ToHelperPolicy(), SessionHelperProtocol.JsonOptions));
        Assert.True(Snapshot(new WebcamConfig(Mode: "blackout")).ToHelperPolicy().Blackout);
    }
}
