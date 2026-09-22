using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// PhishingUrlEventQueue at rest: every queued event (the full URL the user
// had open) goes through ISecureFileStore, nothing readable reaches the
// queue file, the queue's peek/remove/retry semantics are unchanged, and a
// plaintext queue left by the pre-encryption build of this detector is
// migrated rather than lost or left readable.
public class PhishingUrlEventQueueEncryptionTests : IDisposable
{
    private readonly string _tempDir;

    public PhishingUrlEventQueueEncryptionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpPhishingQueueTests_" + Guid.NewGuid());
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup, not the point of the test */ }
    }

    private string QueuePath => Path.Combine(_tempDir, "phishing-url-events-queue.jsonl");

    // The query string stands in for what real URLs carry: a session token
    // and an email address.
    private static PhishingUrlEventItem SampleEvent(string n) => new(
        Url: $"https://paypal-login-verify-{n}.example/signin?session=SECRET_SESSION_{n}&user=alice@contoso.com",
        Host: $"paypal-login-verify-{n}.example",
        BrowserProcessName: "msedge",
        BrowserProcessId: 4242,
        MatchType: PhishingUrlMatchType.Typosquat,
        BlocklistSource: null,
        MatchedBrand: "paypal.com",
        Notes: "brand + suspicious keyword",
        OccurredAt: "2026-01-01T00:00:00Z");

    // Delegates to the real DPAPI store and records which ISecureFileStore
    // operations the queue actually used.
    private sealed class RecordingSecureFileStore : ISecureFileStore
    {
        private readonly DpapiSecureFileStore _inner = new(new DpapiEncryptionService());
        public List<string> Calls { get; } = new();

        public void WriteEncrypted(string path, byte[] data) { Calls.Add(nameof(WriteEncrypted)); _inner.WriteEncrypted(path, data); }
        public byte[]? ReadDecrypted(string path) { Calls.Add(nameof(ReadDecrypted)); return _inner.ReadDecrypted(path); }
        public bool IsEncrypted(string path) { Calls.Add(nameof(IsEncrypted)); return _inner.IsEncrypted(path); }
        public bool MigratePlaintextFile(string path) { Calls.Add(nameof(MigratePlaintextFile)); return _inner.MigratePlaintextFile(path); }
        public void AppendEncryptedLine(string path, byte[] lineData) { Calls.Add(nameof(AppendEncryptedLine)); _inner.AppendEncryptedLine(path, lineData); }
        public List<byte[]> ReadDecryptedLines(string path, int maxLines = int.MaxValue) { Calls.Add(nameof(ReadDecryptedLines)); return _inner.ReadDecryptedLines(path, maxLines); }
        public void RemoveLines(string path, int count) { Calls.Add(nameof(RemoveLines)); _inner.RemoveLines(path, count); }
        public int CountLines(string path) { Calls.Add(nameof(CountLines)); return _inner.CountLines(path); }
        public bool IsLineFileEncrypted(string path) { Calls.Add(nameof(IsLineFileEncrypted)); return _inner.IsLineFileEncrypted(path); }
        public int MigratePlaintextLinesFile(string path) { Calls.Add(nameof(MigratePlaintextLinesFile)); return _inner.MigratePlaintextLinesFile(path); }
    }

    private sealed class FailingEncryptionService : IEncryptionService
    {
        public byte[] Protect(byte[] plaintext) => throw new SecureStorageException("Failed to encrypt protected local storage.");
        public byte[] Unprotect(byte[] ciphertext) => throw new SecureStorageException("Failed to decrypt protected local storage.");
        public string ProtectString(string plaintext) => throw new SecureStorageException("Failed to encrypt protected local storage.");
        public string UnprotectString(string ciphertext) => throw new SecureStorageException("Failed to decrypt protected local storage.");
    }

    // 1 + 4: queue, then read back decrypted -- also across a "restart".
    [Fact]
    public void Enqueue_ThenPeekBatch_RoundTripsEveryField_AcrossARestart()
    {
        var item = SampleEvent("1");
        new PhishingUrlEventQueue(_tempDir).Enqueue(item);

        var restarted = new PhishingUrlEventQueue(_tempDir, new DpapiSecureFileStore(new DpapiEncryptionService()));

        Assert.Equal(item, Assert.Single(restarted.PeekBatch(10)));
        Assert.Equal(1, restarted.Count());
    }

    // 2: every write and read goes through ISecureFileStore.
    [Fact]
    public void QueueOperations_GoThroughISecureFileStore()
    {
        var store = new RecordingSecureFileStore();
        var queue = new PhishingUrlEventQueue(_tempDir, store);

        queue.Enqueue(SampleEvent("1"));
        queue.PeekBatch(10);
        queue.RemoveFlushed(1);

        Assert.Contains(nameof(ISecureFileStore.AppendEncryptedLine), store.Calls);
        Assert.Contains(nameof(ISecureFileStore.ReadDecryptedLines), store.Calls);
        Assert.Contains(nameof(ISecureFileStore.RemoveLines), store.Calls);
    }

    // 2 (DI): the shared, container-registered store is the one injected.
    // The store here records calls and does no I/O at all: resolved through
    // the container, the queue uses the real %ProgramData% path, which a
    // test must never read, migrate or write.
    private sealed class NoIoRecordingStore : ISecureFileStore
    {
        public List<string> Calls { get; } = new();
        public void WriteEncrypted(string path, byte[] data) => Calls.Add(nameof(WriteEncrypted));
        public byte[]? ReadDecrypted(string path) { Calls.Add(nameof(ReadDecrypted)); return null; }
        public bool IsEncrypted(string path) { Calls.Add(nameof(IsEncrypted)); return false; }
        public bool MigratePlaintextFile(string path) { Calls.Add(nameof(MigratePlaintextFile)); return false; }
        public void AppendEncryptedLine(string path, byte[] lineData) => Calls.Add(nameof(AppendEncryptedLine));
        public List<byte[]> ReadDecryptedLines(string path, int maxLines = int.MaxValue) { Calls.Add(nameof(ReadDecryptedLines)); return new(); }
        public void RemoveLines(string path, int count) => Calls.Add(nameof(RemoveLines));
        public int CountLines(string path) { Calls.Add(nameof(CountLines)); return 0; }
        public bool IsLineFileEncrypted(string path) { Calls.Add(nameof(IsLineFileEncrypted)); return false; }
        public int MigratePlaintextLinesFile(string path) { Calls.Add(nameof(MigratePlaintextLinesFile)); return -1; }
    }

    [Fact]
    public void Container_InjectsTheRegisteredSecureFileStore()
    {
        var store = new NoIoRecordingStore();
        var services = new ServiceCollection();
        services.AddSingleton<ISecureFileStore>(store);
        services.AddSingleton<PhishingUrlEventQueue>();
        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<PhishingUrlEventQueue>().Enqueue(SampleEvent("1"));

        Assert.Contains(nameof(ISecureFileStore.AppendEncryptedLine), store.Calls);
    }

    // 3: nothing identifying reaches disk in plaintext.
    [Fact]
    public void QueueFileOnDisk_DoesNotContainTheVisitedUrlOrAnyPartOfIt()
    {
        var queue = new PhishingUrlEventQueue(_tempDir);
        queue.Enqueue(SampleEvent("1"));
        queue.Enqueue(SampleEvent("2"));

        var raw = File.ReadAllText(QueuePath);
        var rawBytes = File.ReadAllBytes(QueuePath);

        foreach (var fragment in new[] { "paypal-login-verify", "SECRET_SESSION_", "alice@contoso.com", "https://", "msedge", "typosquat", "\"url\"" })
        {
            Assert.DoesNotContain(fragment, raw, StringComparison.OrdinalIgnoreCase);
        }
        // Not merely base64 of the plaintext either (base64 isn't encryption).
        Assert.DoesNotContain("SECRET_SESSION_", Encoding.UTF8.GetString(DecodeEveryLine(rawBytes)), StringComparison.Ordinal);
        // Every line carries the store's versioned envelope.
        Assert.All(File.ReadAllLines(QueuePath), line => Assert.StartsWith(Convert.ToBase64String(Encoding.ASCII.GetBytes("AEGISENC"))[..10], line));
    }

    private static byte[] DecodeEveryLine(byte[] fileBytes) =>
        Encoding.ASCII.GetString(fileBytes)
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .SelectMany(Convert.FromBase64String)
            .ToArray();

    // No plaintext fallback: a failed encryption writes nothing at all.
    [Fact]
    public void EncryptionFailure_Throws_AndWritesNothing()
    {
        var queue = new PhishingUrlEventQueue(_tempDir, new DpapiSecureFileStore(new FailingEncryptionService()));

        Assert.Throws<SecureStorageException>(() => queue.Enqueue(SampleEvent("1")));

        Assert.False(File.Exists(QueuePath));
    }

    // 5: retry semantics -- peek never removes; only a confirmed flush does,
    // and only the oldest `count`, in order.
    [Fact]
    public void FailedFlush_LeavesEverythingQueued_AndSuccessfulFlushRemovesOnlyTheOldest()
    {
        var queue = new PhishingUrlEventQueue(_tempDir);
        for (var i = 0; i < 5; i++)
        {
            queue.Enqueue(SampleEvent(i.ToString()));
        }

        var firstAttempt = queue.PeekBatch(2);   // "POST failed": no RemoveFlushed
        var retry = queue.PeekBatch(2);
        Assert.Equal(firstAttempt, retry);
        Assert.Equal(5, queue.Count());

        queue.RemoveFlushed(retry.Count);        // "POST succeeded"

        Assert.Equal(Enumerable.Range(2, 3).Select(i => SampleEvent(i.ToString())), queue.PeekBatch(10));
    }

    // 6: corrupted data follows the shared queue behavior -- quarantined as
    // ciphertext, never fatal, and batches stay aligned with RemoveFlushed.
    [Fact]
    public void CorruptLine_IsQuarantined_AndTheQueueStaysAligned()
    {
        var queue = new PhishingUrlEventQueue(_tempDir);
        queue.Enqueue(SampleEvent("1"));
        File.AppendAllText(QueuePath, "not-a-valid-envelope" + Environment.NewLine);
        queue.Enqueue(SampleEvent("2"));
        queue.Enqueue(SampleEvent("3"));

        var batch = queue.PeekBatch(2);
        Assert.Equal(new[] { SampleEvent("1"), SampleEvent("2") }, batch);
        queue.RemoveFlushed(batch.Count);

        Assert.Equal(SampleEvent("3"), Assert.Single(queue.PeekBatch(10)));
        Assert.Equal("not-a-valid-envelope", Assert.Single(File.ReadAllLines(QueuePath + ".quarantine")));
    }

    // A queue written in plaintext by the pre-encryption build of this
    // detector is migrated in place: events kept, plaintext gone.
    [Fact]
    public void LegacyPlaintextQueue_IsMigrated_WithoutLosingEvents()
    {
        var legacy = new[] { SampleEvent("a"), SampleEvent("b") };
        File.WriteAllLines(QueuePath, legacy.Select(e => JsonSerializer.Serialize(e)));

        var queue = new PhishingUrlEventQueue(_tempDir);

        Assert.Equal(legacy, queue.PeekBatch(10));
        Assert.DoesNotContain("SECRET_SESSION_", File.ReadAllText(QueuePath), StringComparison.Ordinal);
    }

    // 7: the phishing queue is independent of the other encrypted queues.
    [Fact]
    public void OtherEncryptedQueues_AreUnaffected()
    {
        var fileQueue = new FileEventQueue(_tempDir);
        var fileEvent = new FileEventItem("create", @"C:\Users\alice\Desktop\a.txt", "a.txt", "txt", "desktop", 1, "2026-01-01T00:00:00Z");
        fileQueue.Enqueue(fileEvent);

        var phishingQueue = new PhishingUrlEventQueue(_tempDir);
        phishingQueue.Enqueue(SampleEvent("1"));
        phishingQueue.RemoveFlushed(1);

        Assert.Equal(fileEvent, Assert.Single(fileQueue.PeekBatch(10)));
        Assert.Equal(0, phishingQueue.Count());
        Assert.True(File.Exists(Path.Combine(_tempDir, "file-events-queue.jsonl")));
        Assert.False(File.Exists(QueuePath)); // drained queue file is removed, same as the others
    }
}
