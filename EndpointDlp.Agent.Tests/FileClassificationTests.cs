using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Sensitive file classification (manager migration 0033) and the on-demand
// scan (force_scan): levels come from the existing detector's own findings,
// one summary per completed scan (clean files included), every on_change
// gate still applies to on_demand, and an on-demand run stays inside the
// watched, policy-scoped roots and its bounds.
public class FileClassificationTests : IDisposable
{
    // Published test values (see PiiDiscoveryDetectorTests): a Luhn-valid
    // test card number and a pattern-only phone number.
    private const string ValidCard = "Card on file: 4111 1111 1111 1111";
    private const string Phone = "Call me at 03001234567 after 5pm.";

    private readonly string _tempDir;
    private readonly string _docs;
    private readonly string _desktop;
    private readonly AgentOptions _options = new()
    {
        ManagerBaseUrl = "http://manager.test",
        PiiScanAllowedExtensions = new[] { "txt", "csv" },
        OnDemandScanFileDelayMilliseconds = 0,
    };
    private readonly PolicyStore _policyStore;
    private readonly PiiScanEventQueue _piiQueue;
    private readonly FileClassificationQueue _classificationQueue;
    private readonly FileActivityWatcher _watcher;

    public FileClassificationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpClassify_" + Guid.NewGuid());
        _docs = Directory.CreateDirectory(Path.Combine(_tempDir, "Documents")).FullName;
        _desktop = Directory.CreateDirectory(Path.Combine(_tempDir, "Desktop")).FullName;
        _policyStore = new PolicyStore(_tempDir);
        _piiQueue = new PiiScanEventQueue(_tempDir);
        _classificationQueue = new FileClassificationQueue(_tempDir);
        var optionsMonitor = new TestOptionsMonitor<AgentOptions>(_options);
        _watcher = new FileActivityWatcher(
            NullLogger<FileActivityWatcher>.Instance,
            new ManagerApiClient(new HttpClient(), optionsMonitor),
            new ConfigStore(_tempDir),
            new FileEventQueue(_tempDir),
            _policyStore,
            _piiQueue,
            optionsMonitor,
            _classificationQueue);
    }

    public void Dispose()
    {
        _watcher.Dispose();
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup */ }
    }

    private void SavePolicy(string[]? locations = null, string? unmatched = null, bool enabled = true) =>
        _policyStore.Save(new PolicyResponse(
            new List<PolicyItem>
            {
                new("policy-1", "pii_discovery", enabled, DateTimeOffset.UtcNow.ToString("O"), null,
                    new DiscoveryConfig(
                        (locations ?? new[] { "documents" }).ToList(),
                        new List<string> { "card_number", "phone" },
                        new List<CustomRegexRuleConfig>(),
                        new List<CustomKeywordRuleConfig>(),
                        "on_change",
                        unmatched)),
            },
            "hash-" + Guid.NewGuid(),
            60));

    private string Write(string dir, string name, string content)
    {
        var path = Path.Combine(dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    private List<FileClassificationItem> Classified() => _classificationQueue.PeekBatch(1000);

    // --- levels ---------------------------------------------------------------

    [Fact]
    public void CleanFile_IsInternalByDefault_WithNoFindings()
    {
        SavePolicy();
        var path = Write(_docs, "notes.txt", "Meeting moved to Thursday.");

        Assert.Equal(PiiScanOutcome.Clean, _watcher.ScanFileForPii(path, "documents", ScanTriggers.OnChange));

        var c = Assert.Single(Classified());
        Assert.Equal(("internal", 0, (int?)null, false), (c.Classification, c.FindingCount, c.MaxRiskScore, c.Bulk));
        Assert.Equal(("on_change", "text", "policy-1"), (c.ScanTrigger, c.ContentSource, c.PolicyId));
        Assert.Equal(path, c.FilePath);
        Assert.Empty(_piiQueue.PeekBatch(10)); // no findings, no PII events
    }

    [Fact]
    public void CleanFile_UsesThePolicysUnmatchedClassification()
    {
        SavePolicy(unmatched: "public");
        _watcher.ScanFileForPii(Write(_docs, "menu.txt", "Lunch: soup."), "documents", ScanTriggers.OnChange);
        Assert.Equal("public", Assert.Single(Classified()).Classification);
    }

    [Theory]
    [InlineData("confidential")]
    [InlineData("restricted")]
    [InlineData("bogus")]
    public void UnmatchedClassification_CanNeverMakeACleanFileSensitive(string configured)
    {
        SavePolicy(unmatched: configured);
        _watcher.ScanFileForPii(Write(_docs, "menu.txt", "Lunch: soup."), "documents", ScanTriggers.OnChange);
        Assert.Equal("internal", Assert.Single(Classified()).Classification);
    }

    [Fact]
    public void PatternOnlyFinding_IsConfidential()
    {
        SavePolicy();
        Assert.Equal(PiiScanOutcome.Findings, _watcher.ScanFileForPii(Write(_docs, "contact.txt", Phone), "documents", ScanTriggers.OnChange));

        var c = Assert.Single(Classified());
        // 0.65 shape-only + 0.15 for "Call" context = 80: confidential, and
        // below the restricted band only a checksum can reach.
        Assert.Equal(("confidential", 1, (int?)80, false), (c.Classification, c.FindingCount, c.MaxRiskScore, c.Bulk));
    }

    [Fact]
    public void ChecksumValidFinding_IsRestricted()
    {
        SavePolicy();
        _watcher.ScanFileForPii(Write(_docs, "billing.txt", ValidCard), "documents", ScanTriggers.OnChange);

        var c = Assert.Single(Classified());
        Assert.Equal("restricted", c.Classification);
        Assert.True(c.MaxRiskScore >= FileClassifier.RestrictedRiskScore);
    }

    [Fact]
    public void BulkPatternFindings_AreRestricted_AndCountEveryInstance()
    {
        SavePolicy();
        var lines = Enumerable.Range(0, PiiDiscoveryDetector.BulkInstanceThreshold)
            .Select(i => $"Row {i}: call 0300{1234560 + i} after 5pm.");
        _watcher.ScanFileForPii(Write(_docs, "export.csv", string.Join("\n", lines)), "documents", ScanTriggers.OnChange);

        var c = Assert.Single(Classified());
        Assert.Equal(("restricted", PiiDiscoveryDetector.BulkInstanceThreshold, true), (c.Classification, c.FindingCount, c.Bulk));
        Assert.Single(_piiQueue.PeekBatch(100)); // reporting is still bulk-collapsed, as before
    }

    [Fact]
    public void NotScanned_RecordsNoClassification()
    {
        SavePolicy(locations: new[] { "desktop" });
        var path = Write(_docs, "contact.txt", Phone);

        Assert.Equal(PiiScanOutcome.NotScanned, _watcher.ScanFileForPii(path, "documents", ScanTriggers.OnChange)); // out of scope
        _policyStore.Save(new PolicyResponse(new List<PolicyItem>(), "none", 60));
        Assert.Equal(PiiScanOutcome.NotScanned, _watcher.ScanFileForPii(path, "desktop", ScanTriggers.OnChange)); // no policy

        Assert.Empty(Classified());
    }

    [Fact]
    public void OnDemandScan_MarksBothThePiiEventsAndTheClassification()
    {
        SavePolicy();
        _watcher.ScanFileForPii(Write(_docs, "billing.txt", ValidCard), "documents", ScanTriggers.OnDemand);

        Assert.Equal("on_demand", Assert.Single(Classified()).ScanTrigger);
        Assert.All(_piiQueue.PeekBatch(10), e => Assert.Equal("on_demand", e.ScanTrigger));
    }

    [Fact]
    public void Classification_IsEncryptedAtRest_AndUsesTheManagersWireNames()
    {
        SavePolicy();
        _watcher.ScanFileForPii(Write(_docs, "secret-plans.txt", Phone), "documents", ScanTriggers.OnChange);

        var raw = File.ReadAllText(Path.Combine(_tempDir, FileClassificationQueue.FileName));
        Assert.DoesNotContain("secret-plans", raw);

        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(new FileClassificationBatchRequest(Classified())));
        var item = doc.RootElement.GetProperty("classifications")[0];
        foreach (var name in new[] { "file_path", "classification", "finding_count", "max_risk_score", "bulk", "scan_trigger", "classified_at" })
        {
            Assert.True(item.TryGetProperty(name, out _), name);
        }
    }

    [Fact]
    public void PolicyFromAnOlderManager_WithoutTheSetting_StillDeserializes()
    {
        var json = "{\"location_types\":[\"documents\"],\"detectors\":[\"phone\"],\"custom_regex_rules\":[],\"custom_keyword_rules\":[],\"trigger\":\"on_change\"}";
        var config = JsonSerializer.Deserialize<DiscoveryConfig>(json)!;
        Assert.Null(config.UnmatchedClassification);
        Assert.Equal("internal", FileClassifier.NormalizeUnmatched(config.UnmatchedClassification));
    }

    // --- on-demand scan ---------------------------------------------------------

    private OnDemandFileScanner Scanner(IReadOnlyList<WatchedRoot> roots, Func<string, string, PiiScanOutcome>? scan = null) =>
        new(NullLogger.Instance,
            () => roots,
            () => _policyStore.Load()?.Policies.FirstOrDefault(p => p.Type == "pii_discovery" && p.Enabled)?.DiscoveryConfig?.LocationTypes,
            scan ?? ((path, location) => _watcher.ScanFileForPii(path, location, ScanTriggers.OnDemand)),
            () => _options);

    [Fact]
    public async Task OnDemand_ScansExistingFilesInScopedRoots_ThroughTheSamePipeline()
    {
        SavePolicy(locations: new[] { "documents" });
        Write(_docs, "billing.txt", ValidCard);
        Directory.CreateDirectory(Path.Combine(_docs, "sub"));
        Write(Path.Combine(_docs, "sub"), "notes.txt", "Nothing here.");
        Write(_docs, "image.png", ValidCard);       // not a scanned extension
        Write(_desktop, "desk.txt", ValidCard);     // watched, but not in the policy's scope

        var summary = await Scanner(new[] { new WatchedRoot(_docs, "documents"), new WatchedRoot(_desktop, "desktop") })
            .RunAsync(CancellationToken.None);

        Assert.True(summary.Ok);
        Assert.Equal((2, 2, 1, 0, false), (summary.Candidates, summary.Scanned, summary.WithFindings, summary.NotScanned, summary.HitFileCap));
        var levels = Classified().ToDictionary(c => Path.GetFileName(c.FilePath), c => (c.Classification, c.ScanTrigger));
        Assert.Equal(("restricted", "on_demand"), levels["billing.txt"]);
        Assert.Equal(("internal", "on_demand"), levels["notes.txt"]);
        Assert.False(levels.ContainsKey("desk.txt"));
        Assert.False(levels.ContainsKey("image.png"));
    }

    [Fact]
    public async Task OnDemand_ExistingSizeCapStillApplies()
    {
        _options.PiiScanMaxFileSizeBytes = 10;
        SavePolicy();
        Write(_docs, "big.txt", ValidCard);

        var summary = await Scanner(new[] { new WatchedRoot(_docs, "documents") }).RunAsync(CancellationToken.None);

        Assert.Equal((1, 0, 1), (summary.Candidates, summary.Scanned, summary.NotScanned));
        Assert.Empty(Classified());
    }

    [Fact]
    public async Task OnDemand_WithoutAnActivePolicy_ScansNothing()
    {
        SavePolicy(enabled: false);
        Write(_docs, "billing.txt", ValidCard);
        var calls = 0;

        var summary = await Scanner(new[] { new WatchedRoot(_docs, "documents") }, (_, _) => { calls++; return PiiScanOutcome.Clean; })
            .RunAsync(CancellationToken.None);

        Assert.False(summary.Ok);
        Assert.Contains("No active pii_discovery policy", summary.Message);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task OnDemand_StopsAtTheFileCap_AndSaysSo()
    {
        _options.OnDemandScanMaxFiles = 3;
        SavePolicy();
        for (var i = 0; i < 5; i++) Write(_docs, $"f{i}.txt", "x");
        var calls = 0;

        var summary = await Scanner(new[] { new WatchedRoot(_docs, "documents") }, (_, _) => { calls++; return PiiScanOutcome.Clean; })
            .RunAsync(CancellationToken.None);

        Assert.Equal(3, calls);
        Assert.True(summary.HitFileCap);
        Assert.Contains("3-file limit", summary.Message);
    }

    [Fact]
    public async Task OnDemand_SkipsSystemAndCloudPlaceholderFiles()
    {
        SavePolicy();
        var system = Write(_docs, "sys.txt", "x");
        File.SetAttributes(system, FileAttributes.System);
        var offline = Write(_docs, "offline.txt", "x");
        File.SetAttributes(offline, FileAttributes.Offline);
        Write(_docs, "plain.txt", "x");
        var seen = new List<string>();

        await Scanner(new[] { new WatchedRoot(_docs, "documents") }, (p, _) => { seen.Add(Path.GetFileName(p)); return PiiScanOutcome.Clean; })
            .RunAsync(CancellationToken.None);

        Assert.Equal(new[] { "plain.txt" }, seen);
        File.SetAttributes(system, FileAttributes.Normal);
        File.SetAttributes(offline, FileAttributes.Normal);
    }

    [Fact]
    public async Task OnDemand_OneRunAtATime_AndReportsCompletionExactlyOnce()
    {
        SavePolicy();
        Write(_docs, "a.txt", "x");
        var release = new TaskCompletionSource();
        var completions = new List<OnDemandScanSummary>();
        var done = new TaskCompletionSource();
        var scanner = Scanner(new[] { new WatchedRoot(_docs, "documents") }, (_, _) =>
        {
            release.Task.Wait();
            return PiiScanOutcome.Clean;
        });

        Assert.True(scanner.TryStart(s => { completions.Add(s); done.SetResult(); return Task.CompletedTask; }, CancellationToken.None));
        Assert.False(scanner.TryStart(_ => Task.CompletedTask, CancellationToken.None)); // already running
        release.SetResult();
        await done.Task.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.True(Assert.Single(completions).Ok);
        Assert.False(scanner.IsRunning);
        Assert.True(scanner.TryStart(_ => Task.CompletedTask, CancellationToken.None)); // free again
    }

    [Fact]
    public async Task OnDemand_CancelledByShutdown_ReportsFailure()
    {
        SavePolicy();
        for (var i = 0; i < 3; i++) Write(_docs, $"f{i}.txt", "x");
        using var cts = new CancellationTokenSource();
        var done = new TaskCompletionSource<OnDemandScanSummary>();
        var scanner = Scanner(new[] { new WatchedRoot(_docs, "documents") }, (_, _) => { cts.Cancel(); return PiiScanOutcome.Clean; });

        scanner.TryStart(s => { done.SetResult(s); return Task.CompletedTask; }, cts.Token);
        var summary = await done.Task.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.False(summary.Ok);
        Assert.Contains("cancelled", summary.Message);
    }

    [Fact]
    public async Task OnDemand_ReadingFilesRaisesNoFileActivity()
    {
        SavePolicy();
        Write(_docs, "billing.txt", ValidCard);
        using var fsw = new FileSystemWatcher(_docs)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
        };
        var raised = 0;
        fsw.Created += (_, _) => Interlocked.Increment(ref raised);
        fsw.Changed += (_, _) => Interlocked.Increment(ref raised);
        fsw.Deleted += (_, _) => Interlocked.Increment(ref raised);
        fsw.Renamed += (_, _) => Interlocked.Increment(ref raised);
        fsw.EnableRaisingEvents = true;

        await Scanner(new[] { new WatchedRoot(_docs, "documents") }).RunAsync(CancellationToken.None);
        await Task.Delay(500);

        Assert.Equal(0, Volatile.Read(ref raised));
    }
}
