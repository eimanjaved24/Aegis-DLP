using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

public class TextFindingModelTests
{
    private static readonly PiiDiscoveryDetector.DetectorConfig AllDetectors = new(true, true, true, true, true);
    private static readonly TextFindingProvenance Prov =
        new(2, "CORP\\alice", "550e8400-e29b-41d4-a716-446655440000", new DateTimeOffset(2026, 9, 30, 10, 0, 0, TimeSpan.Zero));

    private const string RawCard = "4111 1111 1111 1111";

    private static TextFinding CardFinding() =>
        TextFinding.FromPii(Assert.Single(PiiDiscoveryDetector.Scan($"pay with {RawCard} today", AllDetectors)));

    private static TextFinding UrlFinding() =>
        TextFinding.FromPhishing(PhishingHostClassifier.Classify(
            Assert.Single(FreeTextUrlExtractor.Extract("https://paypa1.com/login?session=SECRET").Hosts), _ => false)!);

    // The manager rejects any field outside these sets
    // (manager/server/src/lib/textFindingEvents.js) -- this keeps the two
    // sides in step.
    private static readonly string[] ServerClipboardFields =
    {
        "finding_kind", "detection_type", "rule_name", "masked_value", "confidence", "risk_score",
        "has_checksum", "checksum_valid", "host", "match_type", "blocklist_source", "matched_brand",
        "windows_session_id", "user_name", "policy_id", "occurred_at",
        "event_type", "content_kind", "file_name", "destination_process", "destination_label",
        // Clipboard security events (migration 0037).
        "event_id", "text_type", "sensitivity", "primary_detector", "findings", "risk_band", "risk_reasons", "decision",
        "decision_reason", "destination_category", "paste_method", "policy_hash", "content_meta",
    };

    private static readonly string[] ServerScreenTextFields =
    {
        "finding_kind", "detection_type", "rule_name", "masked_value", "confidence", "risk_score",
        "has_checksum", "checksum_valid", "host", "match_type", "blocklist_source", "matched_brand",
        "windows_session_id", "user_name", "policy_id", "occurred_at", "foreground_process",
    };

    // Serialized exactly as the upload does (JsonContent.Create).
    private static JsonElement AsSent<T>(T item) =>
        JsonDocument.Parse(JsonContent.Create(item).ReadAsStringAsync().Result).RootElement;

    private static string[] Keys(JsonElement e) => e.EnumerateObject().Select(p => p.Name).OrderBy(n => n).ToArray();

    [Fact]
    public void ClipboardItem_FieldsMatchServerAllowList()
    {
        Assert.Equal(ServerClipboardFields.OrderBy(n => n), Keys(AsSent(ClipboardEventItem.Copy(CardFinding(), Prov))));
    }

    [Fact]
    public void ScreenTextItem_FieldsMatchServerAllowList()
    {
        Assert.Equal(ServerScreenTextFields.OrderBy(n => n), Keys(AsSent(ScreenTextEventItem.Create(UrlFinding(), Prov, "outlook.exe"))));
    }

    [Fact]
    public void PiiFinding_CarriesOnlyMaskedValue()
    {
        var json = JsonContent.Create(ClipboardEventItem.Copy(CardFinding(), Prov)).ReadAsStringAsync().Result;
        Assert.DoesNotContain(RawCard, json);
        Assert.DoesNotContain(RawCard.Replace(" ", ""), json);

        var e = AsSent(ClipboardEventItem.Copy(CardFinding(), Prov));
        Assert.Equal("pii", e.GetProperty("finding_kind").GetString());
        Assert.Equal("card_number", e.GetProperty("detection_type").GetString());
        Assert.Contains("*", e.GetProperty("masked_value").GetString());
        Assert.Equal(JsonValueKind.Null, e.GetProperty("host").ValueKind);
        Assert.Equal(JsonValueKind.Null, e.GetProperty("match_type").ValueKind);
        Assert.Equal("copy", e.GetProperty("event_type").GetString());
        Assert.Equal("text", e.GetProperty("content_kind").GetString());
    }

    [Fact]
    public void UrlFinding_CarriesHostOnly()
    {
        var json = JsonContent.Create(ScreenTextEventItem.Create(UrlFinding(), Prov, null)).ReadAsStringAsync().Result;
        Assert.DoesNotContain("SECRET", json);
        Assert.DoesNotContain("/login", json);

        var e = AsSent(ScreenTextEventItem.Create(UrlFinding(), Prov, null));
        Assert.Equal("paypa1.com", e.GetProperty("host").GetString());
        Assert.Equal("typosquat", e.GetProperty("match_type").GetString());
        Assert.Equal(JsonValueKind.Null, e.GetProperty("masked_value").ValueKind);
        Assert.False(e.GetProperty("has_checksum").GetBoolean());
    }

    [Fact]
    public void Paste_RequiresPiiFindingAndDestination()
    {
        Assert.Throws<ArgumentException>(() => ClipboardEventItem.Paste(UrlFinding(), Prov, true, "slack.exe", "Slack"));
        Assert.ThrowsAny<ArgumentException>(() => ClipboardEventItem.Paste(CardFinding(), Prov, true, "", null));

        var blocked = ClipboardEventItem.Paste(CardFinding(), Prov, blocked: true, "slack.exe", "Slack");
        Assert.Equal("paste_blocked", blocked.EventType);
        Assert.Equal("paste", ClipboardEventItem.Paste(CardFinding(), Prov, blocked: false, "slack.exe", null).EventType);
    }

    [Fact]
    public void FileCopy_KeepsBaseNameOnly()
    {
        var item = ClipboardEventItem.Copy(CardFinding(), Prov, fileName: @"C:\Users\alice\Documents\payroll.csv");
        Assert.Equal("payroll.csv", item.FileName);
        Assert.Equal("files", item.ContentKind);
        Assert.Throws<ArgumentException>(() => ClipboardEventItem.Copy(UrlFinding(), Prov, fileName: "a.url"));
    }

    [Fact]
    public void LongValues_AreCappedToColumnLimits()
    {
        var match = new PiiDiscoveryDetector.DetectionMatch("custom_regex", new string('*', 2000), 0.604, 250, false, false, 0, 0, 0,
            RuleName: new string('r', 500));
        var f = TextFinding.FromPii(match);
        Assert.Equal(TextFinding.MaxMaskedValue, f.MaskedValue!.Length);
        Assert.Equal(TextFinding.MaxRuleName, f.RuleName!.Length);
        Assert.Equal(100, f.RiskScore);
        Assert.Equal(0.6, f.Confidence);

        var item = ScreenTextEventItem.Create(f, Prov with { UserName = new string('u', 999) }, new string('p', 999));
        Assert.Equal(TextLimits.MaxUserName, item.UserName!.Length);
        Assert.Equal(TextLimits.MaxProcessName, item.ForegroundProcess!.Length);
    }

    [Fact]
    public void Cap_EmptyBecomesNull_AndNeverSplitsSurrogates()
    {
        Assert.Null(TextLimits.Cap("", 10));
        Assert.Null(TextLimits.Cap(null, 10));
        var s = "ab" + char.ConvertFromUtf32(0x1F600);
        Assert.Equal("ab", TextLimits.Cap(s, 3));
    }

    [Fact]
    public void OverlongHost_IsNeverAFinding()
    {
        var verdict = new PhishingHostVerdict(new string('a', 254), PhishingUrlMatchType.Blocklist, "urlhaus", null, "x");
        Assert.Throws<ArgumentException>(() => TextFinding.FromPhishing(verdict));

        var longLabelHost = string.Join('.', Enumerable.Repeat(new string('a', 60), 5)) + ".test"; // > 253
        Assert.Empty(FreeTextUrlExtractor.Extract($"https://{longLabelHost}/").Hosts);
    }

    [Fact]
    public void UploadBatcher_StaysUnderBudget_AndAlwaysProgresses()
    {
        var items = Enumerable.Range(0, 500).Select(_ => ClipboardEventItem.Copy(CardFinding(), Prov)).ToList();
        var batch = TextFindingUploadBatcher.TakeBatch(items);
        Assert.InRange(batch.Count, 1, 499);

        var bytes = Encoding.UTF8.GetByteCount(JsonContent.Create(new ClipboardEventBatchRequest(batch)).ReadAsStringAsync().Result);
        Assert.True(bytes <= TextFindingUploadBatcher.MaxRequestBytes, $"{bytes} bytes");

        Assert.Single(TextFindingUploadBatcher.TakeBatch(items, maxRequestBytes: 1));
        Assert.Empty(TextFindingUploadBatcher.TakeBatch(new List<ClipboardEventItem>()));
    }
}

public class TextFindingEventQueueTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisTextFindingQueue_" + Guid.NewGuid());

    public TextFindingEventQueueTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { /* best effort */ }
    }

    private static ClipboardEventItem Item(string masked) => new(
        "copy", "text", "pii", "card_number", null, masked, 0.95, 90, true, true,
        null, null, null, null, null, null, null, 1, "CORP\\alice", null, "2026-09-30T10:00:00.0000000+00:00");

    private sealed class FailingEncryption : IEncryptionService
    {
        public byte[] Protect(byte[] plaintext) => throw new SecureStorageException("nope");
        public byte[] Unprotect(byte[] ciphertext) => throw new SecureStorageException("nope");
        public string ProtectString(string plaintext) => throw new SecureStorageException("nope");
        public string UnprotectString(string ciphertext) => throw new SecureStorageException("nope");
    }

    [Fact]
    public void RoundTrips_AcrossRestart_InOrder()
    {
        new ClipboardEventQueue(_dir).Enqueue(Item("**** 1111"));
        new ClipboardEventQueue(_dir).Enqueue(Item("**** 2222"));

        var q = new ClipboardEventQueue(_dir);
        Assert.Equal(2, q.Count());
        Assert.Equal(new[] { "**** 1111", "**** 2222" }, q.PeekBatch(10).Select(i => i.MaskedValue));

        q.RemoveFlushed(1);
        Assert.Equal("**** 2222", Assert.Single(q.PeekBatch(10)).MaskedValue);
    }

    [Fact]
    public void FileOnDisk_IsEncrypted()
    {
        new ClipboardEventQueue(_dir).Enqueue(Item("MASKED_MARKER_1111"));
        var raw = File.ReadAllText(Path.Combine(_dir, ClipboardEventQueue.FileName));
        Assert.DoesNotContain("MASKED_MARKER", raw);
        Assert.DoesNotContain("alice", raw);
    }

    [Fact]
    public void EncryptionFailure_Throws_AndWritesNothing()
    {
        var q = new ScreenTextEventQueue(_dir, new DpapiSecureFileStore(new FailingEncryption()));
        var item = new ScreenTextEventItem("pii", "phone", null, "030*******67", 0.65, 60, false, false,
            null, null, null, null, "excel.exe", 1, null, null, "2026-09-30T10:00:00Z");

        Assert.ThrowsAny<Exception>(() => q.Enqueue(item));
        var path = Path.Combine(_dir, ScreenTextEventQueue.FileName);
        Assert.True(!File.Exists(path) || new FileInfo(path).Length == 0);
    }

    [Fact]
    public void Queues_UseSeparateFiles()
    {
        new ClipboardEventQueue(_dir).Enqueue(Item("**** 1111"));
        Assert.Equal(0, new ScreenTextEventQueue(_dir).Count());
    }
}
