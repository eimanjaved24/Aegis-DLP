using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.Enforcement;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Central Enforcement Engine (agent/Services/Enforcement). Unit tests with
// fake adapters, plus real-Windows tests of the quarantine and process
// adapters against synthetic files and disposable processes only.

internal sealed class FakeAdapter : IEnforcementAdapter
{
    public Func<EnforcementRequest, CancellationToken, Task<AdapterOutcome>> Run =
        (_, _) => Task.FromResult(AdapterOutcome.Success("done", "done", verified: true));
    public int Calls;
    public FakeAdapter(string action = EnforcementActions.Block, string target = EnforcementTargetTypes.PrintJob, bool verification = true)
    {
        Descriptor = new("fake", "9", new HashSet<string> { action }, new HashSet<string> { target }, "none", "none", true, verification, "x", "y");
    }
    public EnforcementAdapterDescriptor Descriptor { get; }
    public Task<AdapterOutcome> ExecuteAsync(EnforcementRequest request, CancellationToken ct)
    {
        Interlocked.Increment(ref Calls);
        return Run(request, ct);
    }
}

internal sealed class ResultListSink : IEnforcementResultSink
{
    public readonly List<EnforcementResult> Results = new();
    public void Record(EnforcementResult result) { lock (Results) Results.Add(result); }
}

public sealed class EnforcementEngineTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-15T10:00:00Z");

    internal static EnforcementRequest Req(string action = EnforcementActions.Block, string target = EnforcementTargetTypes.PrintJob,
        string origin = EnforcementOrigins.LocalPolicy, string? key = null, DateTimeOffset? expires = null) => new()
    {
        RequestId = Guid.NewGuid().ToString(),
        Origin = origin,
        SourceModule = "print",
        Action = action,
        TargetType = target,
        TargetId = "printer|7",
        Policy = new EnforcementPolicyRef("dec-1", "pol-1", 3, new string('a', 64), "sensitive_content"),
        Authorization = origin == EnforcementOrigins.RemoteCommand ? new EnforcementAuthorization("cmd-1", "admin-1", "admin_command") : null,
        RequestedAt = Now,
        ExpiresAt = expires,
        IdempotencyKey = key,
    };

    private static (EnforcementEngine Engine, FakeAdapter Adapter, ResultListSink Sink) Setup(TimeSpan? timeout = null)
    {
        var engine = new EnforcementEngine(clock: () => Now, adapterTimeout: timeout);
        var adapter = new FakeAdapter();
        var sink = new ResultListSink();
        engine.Register(adapter);
        engine.AddSink(sink);
        return (engine, adapter, sink);
    }

    [Fact]
    public void ValidRequest_IsDispatchedOnce_AndRecordedWithProvenance()
    {
        var (engine, adapter, sink) = Setup();
        var r = engine.Execute(Req());
        Assert.Equal(EnforcementStatuses.Succeeded, r.Status);
        Assert.True(r.Attempted);
        Assert.True(r.Verified);
        Assert.Equal(1, adapter.Calls);
        Assert.Equal("dec-1", r.Policy.DecisionId);
        Assert.Equal(3, r.Policy.PolicyVersion);
        Assert.Equal("fake", r.AdapterName);
        Assert.Equal("9", r.AdapterVersion);
        Assert.Single(sink.Results);
        var item = EnforcementResultItem.From(sink.Results[0]);
        Assert.Equal("dec-1", item.DecisionId);
        Assert.Equal(new string('a', 64), item.PolicyContentHash);
    }

    [Theory]
    [InlineData("nope", EnforcementTargetTypes.PrintJob, "invalid_action")]
    [InlineData(EnforcementActions.Block, "nope", "invalid_target_type")]
    public void InvalidRequest_IsRejected_WithoutCallingAnAdapter(string action, string target, string code)
    {
        var (engine, adapter, sink) = Setup();
        var r = engine.Execute(Req(action, target));
        Assert.Equal(EnforcementStatuses.Rejected, r.Status);
        Assert.Equal(code, r.ResultCode);
        Assert.False(r.Attempted);
        Assert.Equal(0, adapter.Calls);
        Assert.Single(sink.Results); // rejections are recorded too
    }

    [Fact]
    public void MissingTarget_IsRejected()
    {
        var (engine, adapter, _) = Setup();
        var r = engine.Execute(Req() with { TargetId = " " });
        Assert.Equal("missing_target", r.ResultCode);
        Assert.Equal(0, adapter.Calls);
    }

    [Fact]
    public void RemoteRequest_WithoutAuthorizingCommand_IsRejected()
    {
        var (engine, adapter, _) = Setup();
        var r = engine.Execute(Req(origin: EnforcementOrigins.RemoteCommand) with { Authorization = null });
        Assert.Equal("missing_authorization", r.ResultCode);
        Assert.Equal(0, adapter.Calls);
    }

    [Fact]
    public void PolicyRequest_WithoutDecisionId_IsRejected()
    {
        var (engine, _, _) = Setup();
        var r = engine.Execute(Req() with { Policy = new EnforcementPolicyRef() });
        Assert.Equal("missing_decision", r.ResultCode);
    }

    [Fact]
    public void UnsupportedAction_IsReportedHonestly_NotAsSuccess()
    {
        var (engine, _, _) = Setup();
        var r = engine.Execute(Req(EnforcementActions.KillProcess, EnforcementTargetTypes.Process));
        Assert.Equal(EnforcementStatuses.Unsupported, r.Status);
        Assert.Equal("no_adapter", r.ResultCode);
        Assert.False(r.Attempted);
    }

    [Fact]
    public void DuplicateIdempotencyKey_ExecutesOnce_AndReturnsTheRecordedResult()
    {
        var (engine, adapter, sink) = Setup();
        var first = engine.Execute(Req(key: "k1"));
        var second = engine.Execute(Req(key: "k1"));
        Assert.Equal(1, adapter.Calls);
        Assert.True(second.Duplicate);
        Assert.Equal(first.ResultId, second.ResultId);
        Assert.Single(sink.Results);
    }

    [Fact]
    public void ExpiredRequest_IsNotExecuted()
    {
        var (engine, adapter, _) = Setup();
        var r = engine.Execute(Req(expires: Now.AddSeconds(-1)));
        Assert.Equal(EnforcementStatuses.Expired, r.Status);
        Assert.Equal(0, adapter.Calls);
    }

    [Fact]
    public void AdapterException_IsRecordedAsFailed_Attempted()
    {
        var (engine, adapter, _) = Setup();
        adapter.Run = (_, _) => throw new InvalidOperationException("boom");
        var r = engine.Execute(Req());
        Assert.Equal(EnforcementStatuses.Failed, r.Status);
        Assert.Equal("adapter_exception", r.ResultCode);
        Assert.True(r.Attempted);
        Assert.False(r.Verified);
    }

    [Fact]
    public async Task AdapterTimeout_IsFailed_EffectUnknown()
    {
        var (engine, adapter, _) = Setup(TimeSpan.FromMilliseconds(100));
        adapter.Run = async (_, ct) => { await Task.Delay(5000, ct); return AdapterOutcome.Success("x", "x", true); };
        var r = await engine.ExecuteAsync(Req());
        Assert.Equal("adapter_timeout", r.ResultCode);
        Assert.Equal(EnforcementStatuses.Failed, r.Status);
        Assert.True(r.Attempted);
    }

    [Fact]
    public void FailedExecution_IsFailed()
    {
        var (engine, adapter, _) = Setup();
        adapter.Run = (_, _) => Task.FromResult(AdapterOutcome.Fail("delete_failed", "SetJob failed", attempted: true));
        var r = engine.Execute(Req());
        Assert.Equal(EnforcementStatuses.Failed, r.Status);
        Assert.Equal("delete_failed", r.FailureReason);
    }

    [Fact]
    public void UnverifiedSuccess_StaysUnverified()
    {
        var (engine, adapter, _) = Setup();
        adapter.Run = (_, _) => Task.FromResult(AdapterOutcome.Success("delete_unconfirmed", "still queued", verified: false));
        var r = engine.Execute(Req());
        Assert.Equal(EnforcementStatuses.Succeeded, r.Status);
        Assert.False(r.Verified);
    }

    [Fact]
    public void AdapterCannotClaimVerification_ItDoesNotOffer()
    {
        var engine = new EnforcementEngine(clock: () => Now);
        engine.Register(new FakeAdapter(verification: false));
        Assert.False(engine.Execute(Req()).Verified);
    }

    [Fact]
    public void AdapterCannotClaimVerification_WithoutAttempting()
    {
        var (engine, adapter, _) = Setup();
        adapter.Run = (_, _) => Task.FromResult(new AdapterOutcome(EnforcementStatuses.Succeeded, false, true, "x", "x"));
        Assert.False(engine.Execute(Req()).Verified);
    }

    [Fact]
    public void EndpointMismatch_IsRejected()
    {
        var engine = new EnforcementEngine(clock: () => Now, endpointId: "ep-a");
        var adapter = new FakeAdapter();
        engine.Register(adapter);
        var r = engine.Execute(Req() with { EndpointId = "ep-b" });
        Assert.Equal("endpoint_mismatch", r.ResultCode);
        Assert.Equal(0, adapter.Calls);
    }

    [Fact]
    public void TwoAdaptersForTheSameActionAndTarget_AreRefused()
    {
        var engine = new EnforcementEngine();
        engine.Register(new FakeAdapter());
        Assert.Throws<InvalidOperationException>(() => engine.Register(new FakeAdapter()));
    }

    [Fact]
    public void ModuleReportedOutcome_IsRecorded_NotExecuted()
    {
        var (engine, adapter, sink) = Setup();
        var r = engine.RecordModuleOutcome(Req(origin: EnforcementOrigins.ModuleReported),
            AdapterOutcome.Fail("upload_not_prevented", "extension did not cancel", attempted: true), adapterName: "browser-extension");
        Assert.Equal(0, adapter.Calls);
        Assert.Equal(EnforcementStatuses.Failed, r.Status);
        Assert.Equal("browser-extension", r.AdapterName);
        Assert.Single(sink.Results);
    }

    [Fact]
    public void ModuleOutcome_WithAnotherOrigin_IsRejected()
    {
        var (engine, _, _) = Setup();
        var r = engine.RecordModuleOutcome(Req(), AdapterOutcome.Success("x", "x", true));
        Assert.Equal("origin_mismatch", r.ResultCode);
    }

    [Fact]
    public void AllowAdapter_RecordsNoActionRequired()
    {
        var engine = new EnforcementEngine(clock: () => Now);
        engine.Register(new AllowAdapter());
        var r = engine.Execute(Req(EnforcementActions.Allow));
        Assert.Equal(EnforcementStatuses.Succeeded, r.Status);
        Assert.Equal("allowed", r.ResultCode);
        Assert.False(r.Attempted);
        Assert.False(r.Verified);
    }

    [Fact]
    public void SinkFailure_DoesNotChangeTheResult()
    {
        var (engine, _, _) = Setup();
        engine.AddSink(new ThrowingSink());
        Assert.Equal(EnforcementStatuses.Succeeded, engine.Execute(Req()).Status);
    }

    private sealed class ThrowingSink : IEnforcementResultSink
    {
        public void Record(EnforcementResult result) => throw new IOException("disk full");
    }

    [Fact]
    public void DeviceNodeAdapter_DistinguishesConfirmedFromUnconfirmed()
    {
        var disabled = false;
        var confirm = true;
        var adapter = new DeviceNodeAdapter("usb-device-node", EnforcementTargetTypes.UsbDeviceNode,
            _ => { disabled = confirm; return (true, "ok"); }, _ => (true, "ok"), _ => (true, disabled));
        var engine = new EnforcementEngine();
        engine.Register(adapter);
        EnforcementRequest R() => Req(EnforcementActions.DisableDevice, EnforcementTargetTypes.UsbDeviceNode) with { TargetId = "USB\\VID_1&PID_2\\3" };
        var ok = engine.Execute(R());
        Assert.True(ok.Verified);
        Assert.Equal("disabled_confirmed", ok.ResultCode);
        confirm = false;
        var unconfirmed = engine.Execute(R());
        Assert.Equal(EnforcementStatuses.Succeeded, unconfirmed.Status);
        Assert.False(unconfirmed.Verified);
    }

    [Fact]
    public void PrintJobAdapter_JobThatAlreadyPrinted_IsPartial_NotBlocked()
    {
        var engine = new EnforcementEngine();
        engine.Register(new PrintJobAdapter(_ => (PrintEnforcementResults.TooLate, "deleted, but the job had already started printing", true)));
        var r = engine.Execute(Req() with { LocalOperand = new object() });
        Assert.Equal(EnforcementStatuses.PartiallySucceeded, r.Status);
        Assert.Equal("true", r.Data[PrintJobAdapter.LeakageKey]);
    }
}

// ---------------------------------------------------------------------------

public sealed class UserNotificationServiceTests
{
    private sealed class Helper(int session, Func<UserNotification, UserNotificationResult?> reply) : IHelperInstance
    {
        public readonly List<UserNotification> Sent = new();
        public InteractiveSessionInfo Session { get; } = new(session, "DOMAIN\\user");
        public Task Completion => Task.Delay(Timeout.Infinite);
        public HelperPolicy Policy => HelperPolicy.AllOff;
        public bool SessionEndingReported => false;
        public Task UpdatePolicyAsync(HelperPolicy policy, CancellationToken ct) => Task.CompletedTask;
        public Task StopAsync(CancellationToken ct) => Task.CompletedTask;
        public Task<UserNotificationResult?> NotifyAsync(UserNotification n, TimeSpan timeout, CancellationToken ct)
        {
            Sent.Add(n);
            return Task.FromResult(reply(n));
        }
    }

    private sealed class Targets : IUserNotificationTargets
    {
        public List<IHelperInstance> Helpers = new();
        public HashSet<int> Locked = new();
        public IReadOnlyList<IHelperInstance> RunningHelpers => Helpers;
        public bool? IsLocked(int sessionId) => Locked.Contains(sessionId);
    }

    private static readonly Func<UserNotification, UserNotificationResult?> Shown = n => new(n.NotificationId, true, null);
    private static UserNotificationRequest R(string key = "k") => new("USB device blocked", "A USB storage device was blocked by policy.", "warning", key);

    [Fact]
    public async Task CorrectSession_IsShown_AndReportedDisplayed()
    {
        var t = new Targets();
        var h1 = new Helper(1, Shown);
        var h2 = new Helper(2, Shown);
        t.Helpers.AddRange(new[] { h1, h2 });
        var d = await new UserNotificationService(t).NotifyAsync(R() with { SessionId = 2 }, CancellationToken.None);
        Assert.Equal(UserNotificationOutcomes.Displayed, d.Outcome);
        Assert.Empty(h1.Sent);
        Assert.Single(h2.Sent);
    }

    [Fact]
    public async Task LockedSession_IsNotShown()
    {
        var t = new Targets();
        var h = new Helper(1, Shown);
        t.Helpers.Add(h);
        t.Locked.Add(1);
        var d = await new UserNotificationService(t).NotifyAsync(R(), CancellationToken.None);
        Assert.Equal("session_locked", d.Code);
        Assert.Empty(h.Sent);
    }

    [Fact]
    public async Task NoInteractiveSession_IsUnavailable()
    {
        var d = await new UserNotificationService(new Targets()).NotifyAsync(R(), CancellationToken.None);
        Assert.Equal(UserNotificationOutcomes.Unavailable, d.Outcome);
        Assert.Equal("no_interactive_session", d.Code);
    }

    [Fact]
    public async Task Duplicate_IsSuppressed()
    {
        var t = new Targets();
        var h = new Helper(1, Shown);
        t.Helpers.Add(h);
        var svc = new UserNotificationService(t);
        await svc.NotifyAsync(R("same"), CancellationToken.None);
        var d = await svc.NotifyAsync(R("same"), CancellationToken.None);
        Assert.Equal("duplicate_suppressed", d.Code);
        Assert.Single(h.Sent);
    }

    [Fact]
    public async Task RateLimit_StopsSpam()
    {
        var t = new Targets();
        t.Helpers.Add(new Helper(1, Shown));
        var svc = new UserNotificationService(t);
        for (var i = 0; i < UserNotificationService.MaxPerMinute; i++)
            Assert.Equal(UserNotificationOutcomes.Displayed, (await svc.NotifyAsync(R("k" + i), CancellationToken.None)).Outcome);
        Assert.Equal("rate_limited", (await svc.NotifyAsync(R("one-more"), CancellationToken.None)).Code);
    }

    [Fact]
    public async Task DeliveryFailure_IsNeverReportedAsShown_AndMayBeRetried()
    {
        var t = new Targets();
        t.Helpers.Add(new Helper(1, n => new(n.NotificationId, false, UserNotificationFailures.WindowNotShown)));
        var svc = new UserNotificationService(t);
        var d = await svc.NotifyAsync(R("x"), CancellationToken.None);
        Assert.Equal(UserNotificationOutcomes.Unavailable, d.Outcome);
        Assert.Equal("window_not_shown", d.Code);
        t.Helpers[0] = new Helper(1, Shown);
        Assert.Equal(UserNotificationOutcomes.Displayed, (await svc.NotifyAsync(R("x"), CancellationToken.None)).Outcome);
    }

    [Fact]
    public async Task NoReply_IsUnavailable()
    {
        var t = new Targets();
        t.Helpers.Add(new Helper(1, _ => null));
        var d = await new UserNotificationService(t).NotifyAsync(R(), CancellationToken.None);
        Assert.Equal("no_reply", d.Code);
    }

    [Fact]
    public async Task Adapter_RecordsDisplayedAsVerified_AndSuppressedAsCancelled()
    {
        var t = new Targets();
        t.Helpers.Add(new Helper(1, Shown));
        var engine = new EnforcementEngine();
        engine.Register(new UserNotificationAdapter(new UserNotificationService(t)));
        EnforcementRequest Req() => EnforcementEngineTests.Req(EnforcementActions.WarnUser, EnforcementTargetTypes.UserSession) with
        {
            TargetId = "all",
            Parameters = new Dictionary<string, string> { ["title"] = "Blocked", ["message"] = "Blocked by policy.", ["dedupe_key"] = "d" },
        };
        var first = await engine.ExecuteAsync(Req());
        Assert.Equal(EnforcementStatuses.Succeeded, first.Status);
        Assert.True(first.Verified);
        var second = await engine.ExecuteAsync(Req());
        Assert.Equal(EnforcementStatuses.Cancelled, second.Status);
        Assert.Equal("duplicate_suppressed", second.ResultCode);
    }

    [Fact]
    public void Sanitize_RemovesControlCharacters_AndBoundsLength()
    {
        Assert.Equal("a b", UserNotificationService.Sanitize("a\u0007b", 10));
        Assert.Equal(10, UserNotificationService.Sanitize(new string('x', 50), 10).Length);
    }

    [Fact]
    public void Protocol_RoundTripsNotificationMessages_AndRejectsBadOnes()
    {
        var n = new UserNotification("abc-123", "Title", "Line one\nLine two", UserNotificationSeverities.Warning);
        var frame = SessionHelperProtocol.Encode(n);
        var decoded = SessionHelperProtocol.Decode(frame.AsSpan(4), SessionHelperProtocol.Direction.ServiceToHelper);
        Assert.Equal(n, decoded);
        var reply = SessionHelperProtocol.Encode(new UserNotificationResult("abc-123", false, UserNotificationFailures.Busy));
        Assert.IsType<UserNotificationResult>(SessionHelperProtocol.Decode(reply.AsSpan(4), SessionHelperProtocol.Direction.HelperToService));
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Encode(n with { Severity = "loud" }));
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Encode(n with { NotificationId = "../x" }));
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Encode(new UserNotificationResult("a", true, "busy")));
        // A helper cannot send a notification, and the service cannot send a result.
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Decode(frame.AsSpan(4), SessionHelperProtocol.Direction.HelperToService));
    }
}

// ---------------------------------------------------------------------------
// Real Windows file system: synthetic files in a disposable directory only.

public sealed class FileQuarantineTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-q-" + Guid.NewGuid().ToString("N"));
    private readonly FileQuarantineService _svc;

    public FileQuarantineTests()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "data"));
        _svc = new FileQuarantineService(root: Path.Combine(_dir, "store"), restrictAcl: false);
    }

    public void Dispose()
    {
        try
        {
            foreach (var f in Directory.EnumerateFiles(_dir, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
            Directory.Delete(_dir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private string Make(string name = "report.txt", string content = "synthetic test content 12345")
    {
        var p = Path.Combine(_dir, "data", name);
        File.WriteAllText(p, content);
        return p;
    }

    private static string Sha(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();

    [Fact]
    public void Quarantine_MovesTheFile_PreservesHashAndMetadata_AndRestoreBringsItBack()
    {
        var p = Make();
        var hash = Sha(p);
        var written = File.GetLastWriteTimeUtc(p);
        var q = _svc.Quarantine(p, EnforcementEngineTests.Req(EnforcementActions.QuarantineFile, EnforcementTargetTypes.File));
        Assert.True(q.Ok, q.Explanation);
        Assert.True(q.Verified);
        Assert.False(File.Exists(p));
        Assert.Equal(hash, q.Record!.Sha256);
        Assert.Equal(p, q.Record.OriginalPath);
        Assert.Equal("dec-1", q.Record.DecisionId);
        Assert.Equal(QuarantineStates.Quarantined, _svc.Get(q.Record.Id)!.State);
        // Recovery metadata lives apart from the content.
        Assert.True(File.Exists(Path.Combine(_svc.Root, "meta", q.Record.Id + ".json")));
        Assert.True(File.Exists(Path.Combine(_svc.Root, "items", q.Record.Id + ".bin")));

        var r = _svc.Restore(q.Record.Id);
        Assert.True(r.Ok, r.Explanation);
        Assert.Equal(hash, Sha(p));
        Assert.Equal(written, File.GetLastWriteTimeUtc(p));
        Assert.False(File.Exists(Path.Combine(_svc.Root, "items", q.Record.Id + ".bin")));
        Assert.Equal(QuarantineStates.Restored, _svc.Get(q.Record.Id)!.State);
    }

    [Fact]
    public void Restore_NeverOverwritesAnExistingFile()
    {
        var p = Make();
        var q = _svc.Quarantine(p);
        File.WriteAllText(p, "a new unrelated file");
        var r = _svc.Restore(q.Record!.Id);
        Assert.False(r.Ok);
        Assert.Equal("destination_exists", r.Code);
        Assert.Equal("a new unrelated file", File.ReadAllText(p));
        Assert.Equal(QuarantineStates.Quarantined, _svc.Get(q.Record.Id)!.State);
    }

    [Fact]
    public void LockedFile_IsLeftInPlace()
    {
        var p = Make();
        using (new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var q = _svc.Quarantine(p);
            Assert.False(q.Ok);
            Assert.Equal("file_locked", q.Code);
        }
        Assert.True(File.Exists(p));
        Assert.Empty(Directory.EnumerateFiles(Path.Combine(_svc.Root, "items")));
    }

    [Fact]
    public void PermissionDenied_IsReported_AndTheFileIsUnchanged()
    {
        var p = Make();
        var me = WindowsIdentity.GetCurrent().User!;
        var info = new FileInfo(p);
        var sec = info.GetAccessControl();
        var deny = new FileSystemAccessRule(me, FileSystemRights.ReadData, AccessControlType.Deny);
        sec.AddAccessRule(deny);
        info.SetAccessControl(sec);
        try
        {
            var q = _svc.Quarantine(p);
            Assert.False(q.Ok);
            Assert.Equal("access_denied", q.Code);
            Assert.True(File.Exists(p));
        }
        finally
        {
            sec.RemoveAccessRule(deny);
            info.SetAccessControl(sec);
        }
    }

    [Theory]
    [InlineData("relative\\file.txt", "path_not_absolute")]
    [InlineData("\\\\server\\share\\file.txt", "path_not_local")]
    public void InvalidPaths_AreRejected(string path, string code) => Assert.Equal(code, _svc.Quarantine(path).Code);

    [Fact]
    public void TraversalAndStreams_AreRejected()
    {
        Assert.Equal("path_traversal", _svc.Quarantine(Path.Combine(_dir, "data", "..", "data", "x.txt")).Code);
        Assert.Equal("invalid_path", _svc.Quarantine(Make() + ":hidden").Code);
    }

    [Fact]
    public void ProtectedLocations_AreRejected_WithoutTouchingThem()
    {
        var notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "notepad.exe");
        Assert.Equal("protected_location", _svc.Quarantine(notepad).Code);
        Assert.Equal("protected_location", _svc.Quarantine(Path.Combine(AppContext.BaseDirectory, "EndpointDlp.Agent.dll")).Code);
        Assert.Equal("protected_location", _svc.Quarantine(Path.Combine(_svc.Root, "items", "x.bin")).Code);
    }

    [Fact]
    public void JunctionedParent_IsRefused()
    {
        var real = Path.Combine(_dir, "real");
        Directory.CreateDirectory(real);
        File.WriteAllText(Path.Combine(real, "f.txt"), "x");
        var link = Path.Combine(_dir, "link");
        using (var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{real}\"") { CreateNoWindow = true, UseShellExecute = false })!)
            p.WaitForExit(10_000);
        Assert.True(Directory.Exists(link), "junction could not be created on this machine");
        var q = _svc.Quarantine(Path.Combine(link, "f.txt"));
        Assert.Equal("reparse_point", q.Code);
        Assert.True(File.Exists(Path.Combine(real, "f.txt")));
        Directory.Delete(link); // removes the junction only
    }

    [Fact]
    public void DryRun_ChangesNothing()
    {
        var p = Make();
        var q = _svc.Quarantine(p, dryRun: true);
        Assert.True(q.Ok);
        Assert.Equal("dry_run_ok", q.Code);
        Assert.True(File.Exists(p));
        Assert.False(Directory.Exists(_svc.Root));
    }

    [Fact]
    public void RecoverInterrupted_RollsBackWhenTheOriginalStillExists_AndCompletesWhenItIsGone()
    {
        var a = Make("a.txt", "alpha");
        var b = Make("b.txt", "beta");
        var qa = _svc.Quarantine(a);
        var qb = _svc.Quarantine(b);
        // Simulate crashes: (a) after copying but before removing the original;
        // (b) after removing the original but before the final state was saved.
        File.WriteAllText(a, "alpha");
        Rewrite(qa.Record!.Id, QuarantineStates.Copied);
        Rewrite(qb.Record!.Id, QuarantineStates.Copied);
        Assert.Equal(2, _svc.RecoverInterrupted());
        Assert.Equal(QuarantineStates.RolledBack, _svc.Get(qa.Record.Id)!.State);
        Assert.False(File.Exists(Path.Combine(_svc.Root, "items", qa.Record.Id + ".bin")));
        Assert.True(File.Exists(a));
        Assert.Equal(QuarantineStates.Quarantined, _svc.Get(qb.Record.Id)!.State);
    }

    private void Rewrite(string id, string state)
    {
        var path = Path.Combine(_svc.Root, "meta", id + ".json");
        var text = File.ReadAllText(path).Replace("\"state\": \"quarantined\"", $"\"state\": \"{state}\"");
        File.WriteAllText(path, text);
    }

    [Fact]
    public void RestrictedSecurity_GrantsOnlySystemAndAdministrators_WithoutInheritance()
    {
        var sec = FileQuarantineService.RestrictedSecurity();
        Assert.True(sec.AreAccessRulesProtected);
        var sids = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Select(r => ((SecurityIdentifier)r.IdentityReference).Value).OrderBy(s => s).ToArray();
        Assert.Equal(new[] { "S-1-5-18", "S-1-5-32-544" }, sids);
    }

    [Fact]
    public void Adapter_ReportsProtectedPathsAsRejected()
    {
        var engine = new EnforcementEngine();
        engine.Register(new FileQuarantineAdapter(_svc));
        var r = engine.Execute(EnforcementEngineTests.Req(EnforcementActions.QuarantineFile, EnforcementTargetTypes.File) with
        {
            TargetId = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "win.ini"),
        });
        Assert.Equal(EnforcementStatuses.Rejected, r.Status);
        Assert.False(r.Attempted);
    }
}

// ---------------------------------------------------------------------------
// Real Windows processes: a COPY of ping.exe in a temp folder is the only
// thing ever terminated. Windows and agent processes are only checked, never killed.

public sealed class ProcessEnforcementTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-p-" + Guid.NewGuid().ToString("N"));
    private readonly string _exe;
    private readonly List<Process> _started = new();
    private readonly ProcessEnforcementService _svc = new() { AllowSessionZeroForTests = true };

    public ProcessEnforcementTests()
    {
        Directory.CreateDirectory(_dir);
        _exe = Path.Combine(_dir, "aegis-test-target.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), _exe);
    }

    private Process StartDisposable()
    {
        var p = Process.Start(new ProcessStartInfo(_exe, "-n 120 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
        _started.Add(p);
        return p;
    }

    public void Dispose()
    {
        foreach (var p in _started)
        {
            try { if (!p.HasExited) p.Kill(); p.WaitForExit(5000); } catch (InvalidOperationException) { }
            p.Dispose();
        }
        try { Directory.Delete(_dir, true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    [Fact]
    public void MatchingTarget_IsTerminated_AndVerified()
    {
        var p = StartDisposable();
        var o = _svc.Terminate(new ProcessTarget(p.Id, _exe, p.StartTime.ToUniversalTime()));
        Assert.Equal(EnforcementStatuses.Succeeded, o.Status);
        Assert.Equal("terminated", o.Code);
        Assert.True(o.Verified);
        Assert.True(p.WaitForExit(5000));
    }

    [Fact]
    public void WrongExecutablePath_IsRejected_PidReuseProtection()
    {
        var p = StartDisposable();
        var o = _svc.Terminate(new ProcessTarget(p.Id, Path.Combine(_dir, "something-else.exe")));
        Assert.Equal("identity_mismatch", o.Code);
        Assert.False(p.HasExited);
    }

    [Fact]
    public void WrongStartTime_IsRejected()
    {
        var p = StartDisposable();
        var o = _svc.Terminate(new ProcessTarget(p.Id, _exe, p.StartTime.ToUniversalTime().AddMinutes(-5)));
        Assert.Equal("identity_mismatch", o.Code);
        Assert.False(p.HasExited);
    }

    [Fact]
    public void PidWithoutPath_IsAmbiguous()
    {
        var p = StartDisposable();
        Assert.Equal("ambiguous_target", _svc.Terminate(new ProcessTarget(p.Id, "")).Code);
        Assert.Equal("ambiguous_target", _svc.Terminate(new ProcessTarget(p.Id, "aegis-test-target.exe")).Code);
        Assert.False(p.HasExited);
    }

    [Fact]
    public void ExitedProcess_IsReported_NotTerminated()
    {
        var p = StartDisposable();
        var pid = p.Id;
        p.Kill();
        p.WaitForExit(5000);
        var o = _svc.Terminate(new ProcessTarget(pid, _exe));
        Assert.Contains(o.Code, new[] { "process_not_found", "already_exited", "identity_mismatch" });
        Assert.NotEqual(EnforcementStatuses.Succeeded, o.Status);
    }

    [Fact]
    public void TheAgentItself_IsProtected()
    {
        var self = Process.GetCurrentProcess();
        var o = _svc.Terminate(new ProcessTarget(self.Id, self.MainModule!.FileName));
        Assert.Equal(EnforcementStatuses.Rejected, o.Status);
        Assert.Contains(o.Code, new[] { "protected_agent_process", "protected_location" });
    }

    [Fact]
    public void WindowsBinaries_AreProtected_CheckedButNeverKilled()
    {
        // A real Windows ping: refused by the protected-location rule before any termination call.
        var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "PING.EXE"), "-n 30 127.0.0.1")
            { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
        _started.Add(p);
        var o = _svc.Terminate(new ProcessTarget(p.Id, Path.Combine(Environment.SystemDirectory, "PING.EXE")));
        Assert.Equal("protected_location", o.Code);
        Assert.False(p.HasExited);
    }

    [Theory]
    [InlineData(0, "protected_system_process")]
    [InlineData(4, "protected_system_process")]
    public void SystemPids_AreProtectedByPolicy(int pid, string code) =>
        Assert.Equal(code, ProcessProtection.Check(pid, "C:\\x\\y.exe", 1, false, 999, Array.Empty<string>()));

    [Fact]
    public void ProtectionPolicy_CoversCriticalServiceAndSecuritySoftware()
    {
        var roots = ProcessProtection.DefaultProtectedRoots("C:\\Program Files\\Aegis").ToList();
        Assert.Equal("protected_critical_process", ProcessProtection.Check(500, "C:\\Users\\a\\x.exe", 1, true, 1, roots));
        Assert.Equal("protected_service_process", ProcessProtection.Check(500, "C:\\Users\\a\\x.exe", 0, false, 1, roots));
        Assert.Equal("protected_location", ProcessProtection.Check(500, "C:\\Program Files\\Aegis\\agent.exe", 1, false, 1, roots));
        var defender = Path.Combine(ProcessProtection.SecuritySoftwareRoots().First(), "MsMpEng.exe");
        Assert.Equal("protected_location", ProcessProtection.Check(500, defender, 1, false, 1, roots));
        Assert.Null(ProcessProtection.Check(500, "C:\\Users\\a\\tool.exe", 1, false, 1, roots));
    }

    [Fact]
    public void DryRun_ChangesNothing()
    {
        var p = StartDisposable();
        var o = _svc.Terminate(new ProcessTarget(p.Id, _exe), dryRun: true);
        Assert.Equal("dry_run_ok", o.Code);
        Assert.False(p.HasExited);
    }

    [Fact]
    public void Adapter_RequiresANumericPid()
    {
        var engine = new EnforcementEngine();
        engine.Register(new ProcessEnforcementAdapter(_svc));
        var r = engine.Execute(EnforcementEngineTests.Req(EnforcementActions.KillProcess, EnforcementTargetTypes.Process) with { TargetId = "notepad.exe" });
        Assert.Equal("invalid_pid", r.ResultCode);
    }
}
