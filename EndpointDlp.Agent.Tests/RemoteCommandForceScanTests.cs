using System.Net;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// force_scan (remote command) -> OnDemandFileScanner: acknowledged at once,
// run in the background, final status reported by the run itself (not the
// placeholder "no scan was performed" it used to return), and a second
// request while one runs is refused rather than queued or run twice.
public class RemoteCommandForceScanTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpForceScan_" + Guid.NewGuid());

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup */ }
    }

    // Serves GET /commands from a queue of responses and records every ack.
    private sealed class FakeManager : HttpMessageHandler
    {
        public Queue<string[]> CommandBatches { get; } = new();
        public List<(string Id, string Status, string? Result)> Acks { get; } = new();
        public SemaphoreSlim AckReceived { get; } = new(0);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (request.Method == HttpMethod.Get && path == "/api/agents/commands")
            {
                var ids = CommandBatches.Count > 0 ? CommandBatches.Dequeue() : Array.Empty<string>();
                var body = JsonSerializer.Serialize(new RemoteCommandsResponse(
                    ids.Select(id => new RemoteCommandItem(id, "force_scan", DateTimeOffset.UtcNow.ToString("O"))).ToList()));
                return Json(body);
            }
            if (request.Method == HttpMethod.Post && path.EndsWith("/ack"))
            {
                var ack = JsonSerializer.Deserialize<CommandAckRequest>(await request.Content!.ReadAsStringAsync(ct))!;
                lock (Acks)
                {
                    Acks.Add((path.Split('/')[^2], ack.Status, ack.Result));
                }
                AckReceived.Release();
                return Json("{}");
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage Json(string body) =>
            new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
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

    private (RemoteCommandWorker Worker, FileActivityWatcher Watcher, FakeManager Manager) Build()
    {
        Directory.CreateDirectory(_tempDir);
        var options = new TestOptionsMonitor<AgentOptions>(new AgentOptions { ManagerBaseUrl = "http://manager.test" });
        var manager = new FakeManager();
        var api = new ManagerApiClient(new HttpClient(manager), options);
        var configStore = new ConfigStore(_tempDir);
        var policyStore = new PolicyStore(_tempDir);
        var watcher = new FileActivityWatcher(
            NullLogger<FileActivityWatcher>.Instance, api, configStore, new FileEventQueue(_tempDir), policyStore,
            new PiiScanEventQueue(_tempDir), options, new FileClassificationQueue(_tempDir));
        var noEnforcer = new NoEnforcer();
        var policyWorker = new PolicyWorker(
            NullLogger<PolicyWorker>.Instance, api, configStore, policyStore, noEnforcer, noEnforcer, noEnforcer, noEnforcer, noEnforcer,
            new PhishingDetectionState(), new ClipboardPolicyState(), new ScreenTextPolicyState(), options);
        var worker = new RemoteCommandWorker(NullLogger<RemoteCommandWorker>.Instance, api, configStore, policyWorker, options, watcher);
        return (worker, watcher, manager);
    }

    private static async Task WaitForAcks(FakeManager manager, int count)
    {
        while (true)
        {
            lock (manager.Acks)
            {
                if (manager.Acks.Count >= count) return;
            }
            Assert.True(await manager.AckReceived.WaitAsync(TimeSpan.FromSeconds(30)), $"expected {count} acks");
        }
    }

    [Fact]
    public async Task ForceScan_IsAcknowledged_ThenReportsTheRealScanResult()
    {
        var (worker, watcher, manager) = Build();
        manager.CommandBatches.Enqueue(new[] { "cmd-1" });

        await worker.PollAndExecuteAsync("edlp_test", CancellationToken.None);
        await WaitForAcks(manager, 2);

        Assert.Equal(("cmd-1", "acknowledged"), (manager.Acks[0].Id, manager.Acks[0].Status));
        // No policy on this endpoint: the scan honestly reports it scanned nothing.
        Assert.Equal(("cmd-1", "failed"), (manager.Acks[1].Id, manager.Acks[1].Status));
        Assert.Contains("No active pii_discovery policy", manager.Acks[1].Result);
        Assert.DoesNotContain("placeholder", manager.Acks[1].Result);
        Assert.False(watcher.OnDemandScanner.IsRunning);
        watcher.Dispose();
    }

    [Fact]
    public async Task SecondForceScan_WhileOneRuns_IsRefused_AndTheFirstStillReports()
    {
        var (worker, watcher, manager) = Build();
        var docs = Directory.CreateDirectory(Path.Combine(_tempDir, "Documents")).FullName;
        File.WriteAllText(Path.Combine(docs, "a.txt"), "x");
        var inScan = new ManualResetEventSlim();
        var release = new ManualResetEventSlim();
        worker.OnDemandScanner = new OnDemandFileScanner(
            NullLogger.Instance,
            () => new[] { new WatchedRoot(docs, "documents") },
            () => new[] { "documents" },
            (_, _) => { inScan.Set(); release.Wait(); return PiiScanOutcome.Clean; },
            () => new AgentOptions { OnDemandScanFileDelayMilliseconds = 0 });

        manager.CommandBatches.Enqueue(new[] { "first" });
        await worker.PollAndExecuteAsync("edlp_test", CancellationToken.None);
        Assert.True(inScan.Wait(TimeSpan.FromSeconds(30)));      // first run is mid-scan

        manager.CommandBatches.Enqueue(new[] { "second" });
        await worker.PollAndExecuteAsync("edlp_test", CancellationToken.None);
        await WaitForAcks(manager, 3);
        lock (manager.Acks)
        {
            Assert.Equal(new[] { ("first", "acknowledged"), ("second", "acknowledged"), ("second", "failed") },
                manager.Acks.Select(a => (a.Id, a.Status)));
            Assert.Contains("already running", manager.Acks[2].Result);
        }

        release.Set();
        await WaitForAcks(manager, 4);
        Assert.Equal(("first", "completed"), (manager.Acks[3].Id, manager.Acks[3].Status));
        Assert.Contains("1 file(s) scanned", manager.Acks[3].Result);
        watcher.Dispose();
    }
}
