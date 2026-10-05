using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// The whole agent-side discovery path for the full detector set, through the
// real FileActivityWatcher.ScanFileForPii: the policy's detector list and
// min_confidence, the encrypted PII queue (what would be uploaded), and the
// file classification produced from the same scan. Synthetic values only.
public class PiiDiscoveryEndToEndTests : IDisposable
{
    private const string Record =
        "Name: Ayesha Khan\n" +
        "Email: ayesha.khan@contoso-corp.com\n" +
        "Mobile: +92 300 1234567\n" +
        "CNIC: 42101-1234567-1\n" +
        "Bank account no: 0012 3456 7890\n" +
        "Customer #: 48213\n" +
        "Order ID: ORD-2026-00123\n" +
        "Date of Birth: 14 August 1991\n" +
        "Address: House 12, Street 4, F-8, Islamabad\n";

    private readonly string _tempDir;
    private readonly string _docs;
    private readonly AgentOptions _options = new()
    {
        ManagerBaseUrl = "http://manager.test",
        PiiScanAllowedExtensions = new[] { "txt", "csv" },
    };
    private readonly PolicyStore _policyStore;
    private readonly PiiScanEventQueue _piiQueue;
    private readonly FileClassificationQueue _classificationQueue;
    private readonly FileActivityWatcher _watcher;

    public PiiDiscoveryEndToEndTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpPiiE2E_" + Guid.NewGuid());
        _docs = Directory.CreateDirectory(Path.Combine(_tempDir, "Documents")).FullName;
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

    private void SavePolicy(IEnumerable<string>? detectors = null, double? minConfidence = null, bool enabled = true) =>
        _policyStore.Save(new PolicyResponse(
            new List<PolicyItem>
            {
                new("policy-1", "pii_discovery", enabled, DateTimeOffset.UtcNow.ToString("O"), null,
                    new DiscoveryConfig(
                        new List<string> { "documents" },
                        (detectors ?? PiiDetectionTypes.BuiltInDetectors).ToList(),
                        new List<CustomRegexRuleConfig>(),
                        new List<CustomKeywordRuleConfig>(),
                        "on_change",
                        null,
                        minConfidence)),
            },
            "hash-" + Guid.NewGuid(),
            60));

    private string Write(string name, string content)
    {
        var path = Path.Combine(_docs, name);
        File.WriteAllText(path, content);
        return path;
    }

    private PiiScanOutcome ScanFile(string path) => _watcher.ScanFileForPii(path, "documents", ScanTriggers.OnChange);

    private List<PiiScanEventItem> Queued() => _piiQueue.PeekBatch(1000);

    private List<FileClassificationItem> Classified() => _classificationQueue.PeekBatch(1000);

    [Fact]
    public void EveryEnabledDetector_ReachesTheQueue_MaskedAndScored()
    {
        SavePolicy();

        Assert.Equal(PiiScanOutcome.Findings, ScanFile(Write("record.txt", Record)));

        var events = Queued();
        Assert.Equal(
            new[] { "address", "bank_account", "customer_id", "date_of_birth", "email", "national_id", "order_id", "phone" },
            events.Select(e => e.DetectionType).OrderBy(t => t));
        Assert.All(events, e =>
        {
            Assert.Equal("policy-1", e.PolicyId);
            Assert.Equal(("record.txt", "txt", "documents", "text", "on_change"), (e.FileName, e.Extension, e.LocationType, e.ContentSource, e.ScanTrigger));
            Assert.InRange(e.Confidence, 0.05, 0.89); // nothing checksum-validated in this record
            Assert.Equal(Math.Round(e.Confidence, 2), e.Confidence);
            Assert.True(Guid.TryParse(e.EventId, out _));
            foreach (var raw in new[] { "ayesha.khan@", "300 1234567", "1234567-1", "0012 3456", "48213", "2026-00123", "14 August", "House 12" })
            {
                Assert.DoesNotContain(raw, e.MaskedValue);
            }
        });
        Assert.Equal(events.Count, events.Select(e => e.EventId).Distinct().Count());

        var c = Assert.Single(Classified());
        Assert.Equal(("confidential", events.Count, false), (c.Classification, c.FindingCount, c.Bulk));
        Assert.Equal(events.Max(e => e.RiskScore), c.MaxRiskScore);
    }

    [Fact]
    public void TheThreshold_KeepsLowConfidenceDetections_OutOfEventsAndClassification()
    {
        SavePolicy(minConfidence: 0.80);

        ScanFile(Write("record.txt", Record));

        var events = Queued();
        Assert.NotEmpty(events);
        Assert.All(events, e => Assert.True(e.Confidence >= 0.80, $"{e.DetectionType} {e.Confidence}"));
        Assert.DoesNotContain(events, e => e.DetectionType == "customer_id"); // "Customer #: 48213" scores 0.60
        Assert.Equal(events.Count, Assert.Single(Classified()).FindingCount);
    }

    [Fact]
    public void AThresholdNothingReaches_LeavesTheFileClean()
    {
        SavePolicy(detectors: new[] { "customer_id" }, minConfidence: 0.9);

        Assert.Equal(PiiScanOutcome.Clean, ScanFile(Write("record.txt", Record)));

        Assert.Empty(Queued());
        Assert.Equal(("internal", 0), (Assert.Single(Classified()).Classification, Classified()[0].FindingCount));
    }

    [Theory]
    [InlineData("email")]
    [InlineData("bank_account")]
    [InlineData("customer_id")]
    [InlineData("order_id")]
    [InlineData("address")]
    [InlineData("date_of_birth")]
    public void ADetectorLeftOutOfThePolicy_ProducesNoEvent(string detector)
    {
        SavePolicy(detectors: PiiDetectionTypes.BuiltInDetectors.Where(d => d != detector));

        ScanFile(Write("record.txt", Record));

        Assert.DoesNotContain(Queued(), e => e.DetectionType == detector);
        Assert.NotEmpty(Queued());
    }

    [Fact]
    public void ADisabledPolicy_ReadsAndReportsNothing()
    {
        SavePolicy(enabled: false);

        Assert.Equal(PiiScanOutcome.NotScanned, ScanFile(Write("record.txt", Record)));
        Assert.Empty(Queued());
        Assert.Empty(Classified());
    }

    [Fact]
    public void NewTypes_InBulk_CollapseToOneEvent_AndMakeTheFileRestricted()
    {
        SavePolicy(detectors: new[] { "email" });
        var rows = string.Join("\n", Enumerable.Range(0, 25).Select(i => $"Email: employee{i}@contoso-corp.com"));

        ScanFile(Write("export.csv", rows));

        var e = Assert.Single(Queued());
        Assert.Equal(("email", 100), (e.DetectionType, e.RiskScore));
        Assert.Contains("+24 more instances of email in this file", e.MaskedValue);
        var c = Assert.Single(Classified());
        Assert.Equal(("restricted", 25, true), (c.Classification, c.FindingCount, c.Bulk));
    }

    [Fact]
    public void SingleNewTypeFinding_IsConfidential_NotRestricted()
    {
        SavePolicy(detectors: new[] { "date_of_birth" });

        ScanFile(Write("hr.txt", "Date of Birth: 14 August 1991"));

        var c = Assert.Single(Classified());
        Assert.Equal(("confidential", 1, (int?)85), (c.Classification, c.FindingCount, c.MaxRiskScore));
    }

    [Fact]
    public void RepeatedScans_OfTheSameContent_AreNotDoubleCounted_ButAChangeIsANewScan()
    {
        SavePolicy(detectors: new[] { "email" });
        var path = Write("contacts.txt", "Email: ayesha.khan@contoso-corp.com");

        Assert.Equal(PiiScanOutcome.Findings, ScanFile(path));
        Assert.Equal(PiiScanOutcome.Duplicate, ScanFile(path)); // same bytes, inside the dedupe window
        Assert.Single(Queued());
        Assert.Single(Classified());

        File.WriteAllText(path, "Nothing sensitive any more.");
        Assert.Equal(PiiScanOutcome.Clean, ScanFile(path));

        // Append-only history: the newer row is the file's current level
        // (the manager's file_classifications_latest view).
        Assert.Equal(new[] { "confidential", "internal" }, Classified().Select(c => c.Classification));
        Assert.Single(Queued()); // a clean rescan adds no detection
    }
}
