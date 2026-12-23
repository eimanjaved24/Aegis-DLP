using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.Enforcement;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Remote enforcement commands on the agent: integrity, expiry, endpoint,
// replay and parameter checks before anything runs; execution only through
// the Central Enforcement Engine; a structured result with the completion.
// The manager side of the same flow is manager/server/test/enforcementEngine.test.js.
public sealed class RemoteEnforcementTests : IDisposable
{
    private const string Token = "edlp_remote_enforcement_test";
    private const string EndpointId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-remote-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private sealed class FakeManager : HttpMessageHandler
    {
        public readonly Queue<List<RemoteCommandItem>> Batches = new();
        public readonly List<(string Id, CommandAckRequest Ack)> Acks = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (request.Method == HttpMethod.Get && path == "/api/agents/commands")
                return Json(JsonSerializer.Serialize(new RemoteCommandsResponse(Batches.Count > 0 ? Batches.Dequeue() : new())));
            if (request.Method == HttpMethod.Post && path.EndsWith("/ack"))
            {
                var ack = JsonSerializer.Deserialize<CommandAckRequest>(await request.Content!.ReadAsStringAsync(ct))!;
                lock (Acks) Acks.Add((path.Split('/')[^2], ack));
                return Json("{}");
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage Json(string body) =>
            new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }

    private (RemoteCommandWorker Worker, FakeManager Manager, FakeAdapter Notify, EnforcementEngine Engine) Build()
    {
        Directory.CreateDirectory(_dir);
        var options = new TestOptionsMonitor<AgentOptions>(new AgentOptions { ManagerBaseUrl = "http://manager.test" });
        var manager = new FakeManager();
        var api = new ManagerApiClient(new HttpClient(manager), options);
        var configStore = new ConfigStore(_dir);
        configStore.Save(new AgentIdentity("guid", Token, EndpointId));
        var policyStore = new PolicyStore(_dir);
        var none = new NoEnforcer();
        var policyWorker = new PolicyWorker(NullLogger<PolicyWorker>.Instance, api, configStore, policyStore, none, none, none, none, none,
            new PhishingDetectionState(), new ClipboardPolicyState(), new ScreenTextPolicyState(), options);
        var engine = new EnforcementEngine();
        var notify = new FakeAdapter(EnforcementActions.NotifyUser, EnforcementTargetTypes.UserSession);
        engine.Register(notify);
        var worker = new RemoteCommandWorker(NullLogger<RemoteCommandWorker>.Instance, api, configStore, policyWorker, options, null, engine)
        {
            Ledger = new RemoteCommandLedger(Path.Combine(_dir, "ledger.json")),
            RemoteDisabled = new RemoteDisabledDevices(Path.Combine(_dir, "remote-disabled.json")),
            PolicyDisabled = new UsbDisabledDeviceStore(_dir),
        };
        return (worker, manager, notify, engine);
    }

    private sealed class NoEnforcer : IUsbEnforcer, IFileCopyEnforcer, IPrintMonitor, IUsbDeviceMonitor, IBluetoothDeviceMonitor
    {
        UsbEnforcementResult IUsbEnforcer.Block() => throw new NotSupportedException();
        UsbEnforcementResult IUsbEnforcer.Unblock() => throw new NotSupportedException();
        bool IUsbEnforcer.IsCurrentlyBlocked() => false;
        FileCopyEnforcementResult IFileCopyEnforcer.Block(IReadOnlyList<string> extensions) => throw new NotSupportedException();
        FileCopyEnforcementResult IFileCopyEnforcer.Unblock() => throw new NotSupportedException();
        bool IFileCopyEnforcer.IsCurrentlyBlocked() => false;
        PrintMonitorResult IPrintMonitor.Apply(PrintPolicySnapshot snapshot) => throw new NotSupportedException();
        bool IPrintMonitor.IsWatching => false;
        UsbMonitorResult IUsbDeviceMonitor.Apply(UsbPolicySnapshot snapshot) => throw new NotSupportedException();
        bool IUsbDeviceMonitor.IsWatching => false;
        BluetoothMonitorResult IBluetoothDeviceMonitor.Apply(BluetoothPolicySnapshot snapshot) => throw new NotSupportedException();
        bool IBluetoothDeviceMonitor.IsWatching => false;
    }

    private static RemoteCommandItem Command(string type, Dictionary<string, string> parameters, string? endpoint = EndpointId,
        DateTimeOffset? expires = null, string token = Token)
    {
        var c = new RemoteCommandItem(Guid.NewGuid().ToString(), type, DateTimeOffset.UtcNow.ToString("O"))
        {
            EndpointId = endpoint,
            RequestedBy = Guid.NewGuid().ToString(),
            Parameters = parameters,
            ExpiresAt = (expires ?? DateTimeOffset.UtcNow.AddMinutes(15)).ToString("O"),
        };
        return c with { IntegrityMac = RemoteEnforcementCommands.Mac(c, token) };
    }

    private static Dictionary<string, string> Notify() => new() { ["title"] = "Security notice", ["message"] = "Please contact IT." };

    [Fact]
    public void IntegrityCode_MatchesTheManagerTestVector()
    {
        var c = new RemoteCommandItem("11111111-2222-3333-4444-555555555555", "kill_process", "x")
        {
            EndpointId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            ExpiresAt = "2026-12-15T10:15:00+00:00",
            IdempotencyKey = "k-1",
            Parameters = new() { ["pid"] = "4242", ["image_path"] = "C:\\Users\\x\\tool.exe", ["reason"] = "Zed é" },
        };
        Assert.Equal("aegis.command.v1\n11111111-2222-3333-4444-555555555555\naaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\nkill_process\n1797329700\nk-1\nimage_path=C:\\Users\\x\\tool.exe\npid=4242\nreason=Zed é\n",
            RemoteEnforcementCommands.Canonical(c));
        // Same value as manager/server/test/enforcementEngine.test.js.
        Assert.Equal("de90b6678c6bdd7916ba1732b894cd3b29cf0e3f1b6c3c958f96a9e45de3b151", RemoteEnforcementCommands.Mac(c, "edlp_test_token_vector"));
    }

    [Fact]
    public async Task ValidCommand_IsAcknowledged_Accepted_Executing_ThenCompletedWithAStructuredResult()
    {
        var (worker, manager, notify, _) = Build();
        var c = Command("notify_user", Notify());
        manager.Batches.Enqueue(new() { c });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        Assert.Equal(new[] { "acknowledged", "accepted", "executing", "completed" }, manager.Acks.Select(a => a.Ack.Status).ToArray());
        var final = manager.Acks[^1].Ack.EnforcementResult!;
        Assert.Equal(c.Id, final.RemoteCommandId);
        Assert.Equal("remote_command", final.Origin);
        Assert.Equal("succeeded", final.Status);
        Assert.Equal(1, notify.Calls);
    }

    [Fact]
    public async Task TamperedParameters_FailIntegrity_AndNothingRuns()
    {
        var (worker, manager, notify, _) = Build();
        var c = Command("notify_user", Notify());
        c = c with { Parameters = new() { ["title"] = "Security notice", ["message"] = "Install this tool from my site" } };
        manager.Batches.Enqueue(new() { c });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        var final = manager.Acks[^1].Ack;
        Assert.Equal("failed", final.Status);
        Assert.Equal("integrity_failed", final.EnforcementResult!.ResultCode);
        Assert.Equal(0, notify.Calls);
        Assert.DoesNotContain(manager.Acks, a => a.Ack.Status == "executing");
    }

    [Fact]
    public async Task ACommandSignedForAnotherEndpointsToken_FailsIntegrity()
    {
        var (worker, manager, notify, _) = Build();
        manager.Batches.Enqueue(new() { Command("notify_user", Notify(), token: "edlp_someone_else") });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        Assert.Equal("integrity_failed", manager.Acks[^1].Ack.EnforcementResult!.ResultCode);
        Assert.Equal(0, notify.Calls);
    }

    [Fact]
    public async Task EndpointMismatch_IsRejected()
    {
        var (worker, manager, notify, _) = Build();
        manager.Batches.Enqueue(new() { Command("notify_user", Notify(), endpoint: "ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee") });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        Assert.Equal("endpoint_mismatch", manager.Acks[^1].Ack.EnforcementResult!.ResultCode);
        Assert.Equal(0, notify.Calls);
    }

    [Fact]
    public async Task ExpiredCommand_IsReportedExpired_NotRun()
    {
        var (worker, manager, notify, _) = Build();
        manager.Batches.Enqueue(new() { Command("notify_user", Notify(), expires: DateTimeOffset.UtcNow.AddMinutes(-1)) });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        Assert.Equal("expired", manager.Acks[^1].Ack.Status);
        Assert.Equal(0, notify.Calls);
    }

    [Fact]
    public async Task ReplayedCommand_RunsOnce_EvenAfterARestart()
    {
        var (worker, manager, notify, _) = Build();
        var c = Command("notify_user", Notify());
        manager.Batches.Enqueue(new() { c });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        // A new worker (agent restart) with the same ledger file sees the same command again.
        var (worker2, manager2, notify2, _) = Build();
        worker2.Ledger = new RemoteCommandLedger(Path.Combine(_dir, "ledger.json"));
        manager2.Batches.Enqueue(new() { c });
        await worker2.PollAndExecuteAsync(Token, CancellationToken.None);
        Assert.Equal(1, notify.Calls);
        Assert.Equal(0, notify2.Calls);
        Assert.Equal("replayed", manager2.Acks[^1].Ack.EnforcementResult!.ResultCode);
    }

    [Fact]
    public async Task AdapterFailure_IsReportedFailed_WithTheStructuredReason()
    {
        var (worker, manager, notify, _) = Build();
        notify.Run = (_, _) => Task.FromResult(AdapterOutcome.Fail("no_interactive_session", "No user session.", attempted: false));
        manager.Batches.Enqueue(new() { Command("notify_user", Notify()) });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        var final = manager.Acks[^1].Ack;
        Assert.Equal("failed", final.Status);
        Assert.Equal("no_interactive_session", final.EnforcementResult!.ResultCode);
    }

    [Fact]
    public async Task UnsupportedAction_OnThisAgent_IsUnsupported_NotSuccess()
    {
        var (worker, manager, _, _) = Build();
        manager.Batches.Enqueue(new() { Command("quarantine_file", new() { ["path"] = "C:\\Users\\x\\a.txt" }) });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        var final = manager.Acks[^1].Ack;
        Assert.Equal("failed", final.Status);
        Assert.Equal("unsupported", final.EnforcementResult!.Status);
        Assert.Equal("no_adapter", final.EnforcementResult.ResultCode);
    }

    [Fact]
    public async Task KillWithoutAnExecutablePath_IsAmbiguous()
    {
        var (worker, manager, _, _) = Build();
        manager.Batches.Enqueue(new() { Command("kill_process", new() { ["pid"] = "4242" }) });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        Assert.Equal("ambiguous_target", manager.Acks[^1].Ack.EnforcementResult!.ResultCode);
    }

    [Fact]
    public async Task RemoteBluetoothDeviceControl_IsNotOffered()
    {
        var (worker, manager, _, _) = Build();
        manager.Batches.Enqueue(new() { Command("disable_device", new() { ["device_family"] = "bluetooth", ["instance_id"] = "BTHENUM\\X" }) });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        Assert.Equal("unsupported_device_family", manager.Acks[^1].Ack.EnforcementResult!.ResultCode);
    }

    [Fact]
    public async Task EnableDevice_OnlyForNodesARemoteCommandDisabled()
    {
        var (worker, manager, _, _) = Build();
        manager.Batches.Enqueue(new() { Command("enable_device", new() { ["device_family"] = "usb", ["instance_id"] = "USB\\VID_1&PID_2\\3" }) });
        await worker.PollAndExecuteAsync(Token, CancellationToken.None);
        Assert.Equal("not_remotely_disabled", manager.Acks[^1].Ack.EnforcementResult!.ResultCode);
    }

    [Fact]
    public void CommandStatus_NeverTurnsAFailureIntoCompletion()
    {
        EnforcementResult R(string status) => new()
        {
            ResultId = "r", RequestId = "q", Origin = "remote_command", SourceModule = "remote_command", Action = "kill_process",
            TargetType = "process", TargetId = "1", Status = status, ResultCode = "x", Explanation = "y",
        };
        Assert.Equal("completed", RemoteEnforcementCommands.CommandStatusOf(R(EnforcementStatuses.Succeeded)));
        Assert.Equal("partially_succeeded", RemoteEnforcementCommands.CommandStatusOf(R(EnforcementStatuses.PartiallySucceeded)));
        foreach (var s in new[] { EnforcementStatuses.Failed, EnforcementStatuses.Unsupported, EnforcementStatuses.Rejected })
            Assert.Equal("failed", RemoteEnforcementCommands.CommandStatusOf(R(s)));
    }

    [Fact]
    public void LegacyCommandJson_StillDeserializes()
    {
        var c = JsonSerializer.Deserialize<RemoteCommandItem>("{\"id\":\"a\",\"command_type\":\"restart_agent\",\"requested_at\":\"2026-12-15T10:00:00Z\",\"status\":\"pending\"}")!;
        Assert.Equal("restart_agent", c.CommandType);
        Assert.Null(c.IntegrityMac);
        // A plain ack serializes exactly as before (no enforcement_result key).
        Assert.Equal("{\"status\":\"completed\",\"result\":\"ok\"}", JsonSerializer.Serialize(new CommandAckRequest("completed", "ok")));
    }
}

// Module-reported outcomes (browser upload, clipboard, screenshot): recorded,
// never executed, and a failure to prevent is never reported as a block.
public sealed class ModuleReportedEnforcementTests
{
    [Theory]
    [InlineData(BrowserUploadPhase2Enforcement.Blocked, true, "block", "succeeded", true)]
    [InlineData(BrowserUploadPhase2Enforcement.OutcomeUnverified, false, "block", "succeeded", false)]
    [InlineData(BrowserUploadPhase2Enforcement.EnforcementFailed, false, "block", "failed", false)]
    [InlineData(BrowserUploadPhase2Enforcement.OutcomeNotReported, false, "block", "failed", false)]
    [InlineData(BrowserUploadPhase2Enforcement.WarnedCancelled, true, "warn_user", "succeeded", true)]
    public void BrowserUploadStatuses_MapHonestly(string status, bool verified, string action, string expected, bool expectVerified)
    {
        var mapped = BrowserUploadAttemptTracker.EnforcementOutcomeOf(status, verified, null)!.Value;
        Assert.Equal(action, mapped.Action);
        var engine = new EnforcementEngine();
        var r = engine.RecordModuleOutcome(EnforcementEngineTests.Req(origin: EnforcementOrigins.ModuleReported) with
        {
            Action = mapped.Action, TargetType = EnforcementTargetTypes.BrowserUpload, TargetId = "attempt:1",
        }, mapped.Outcome, adapterName: "browser-extension");
        Assert.Equal(expected, r.Status);
        Assert.Equal(expectVerified, r.Verified);
    }

    [Theory]
    [InlineData(BrowserUploadPhase2Enforcement.Allowed)]
    [InlineData(BrowserUploadPhase2Enforcement.MonitorOnly)]
    [InlineData(BrowserUploadPhase2Enforcement.NotEnforced)]
    public void NonEnforcingUploadStatuses_AreNotRecordedAsEnforcement(string status) =>
        Assert.Null(BrowserUploadAttemptTracker.EnforcementOutcomeOf(status, false, null));
}
