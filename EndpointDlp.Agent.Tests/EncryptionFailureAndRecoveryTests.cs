using System.Security.Cryptography;
using System.Text;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Failure-path coverage for the at-rest encryption layer: what happens
// when DPAPI itself fails, when queue lines are unreadable (corruption,
// crash-truncation, or ciphertext from a different DPAPI key), and when a
// legacy plaintext queue can't be migrated yet. Every test here asserts
// the two invariants the feature exists for: nothing is ever written as
// plaintext in place of ciphertext, and no queued event is silently lost.
public class EncryptionFailureAndRecoveryTests : IDisposable
{
    private readonly string _tempDir;

    public EncryptionFailureAndRecoveryTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpEncFailureTests_" + Guid.NewGuid());
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup, not the point of the test */ }
    }

    private string PathFor(string name) => Path.Combine(_tempDir, name);

    private static string Utf8(byte[] b) => Encoding.UTF8.GetString(b);

    // Real DPAPI underneath, with a switch to make every call fail the
    // way DpapiEncryptionService reports a real CryptographicException,
    // and a count of Unprotect calls.
    private sealed class SwitchableEncryptionService : IEncryptionService
    {
        private readonly DpapiEncryptionService _inner = new();
        public bool Fail { get; set; }
        public int UnprotectCalls { get; private set; }

        public byte[] Protect(byte[] plaintext) =>
            Fail ? throw new SecureStorageException("Failed to encrypt protected local storage.") : _inner.Protect(plaintext);

        public byte[] Unprotect(byte[] ciphertext)
        {
            UnprotectCalls++;
            return Fail ? throw new SecureStorageException("Failed to decrypt protected local storage.") : _inner.Unprotect(ciphertext);
        }

        public string ProtectString(string plaintext) =>
            Fail ? throw new SecureStorageException("Failed to encrypt protected local storage.") : _inner.ProtectString(plaintext);

        public string UnprotectString(string ciphertext) =>
            Fail ? throw new SecureStorageException("Failed to decrypt protected local storage.") : _inner.UnprotectString(ciphertext);
    }

    // Genuine DPAPI ciphertext that the production service can NOT
    // decrypt -- same effect as a queue file carried over from another
    // machine or an OS reinstall (a different DPAPI master key).
    private sealed class ForeignKeyEncryptionService : IEncryptionService
    {
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("some-other-machine");

        public byte[] Protect(byte[] plaintext) =>
            ProtectedData.Protect(plaintext, Entropy, DataProtectionScope.CurrentUser);

        public byte[] Unprotect(byte[] ciphertext) =>
            ProtectedData.Unprotect(ciphertext, Entropy, DataProtectionScope.CurrentUser);

        public string ProtectString(string plaintext) => throw new NotSupportedException();
        public string UnprotectString(string ciphertext) => throw new NotSupportedException();
    }

    private static FileEventItem SampleEvent(string suffix) =>
        new("create", $"C:\\Users\\alice\\Desktop\\payroll-{suffix}.xlsx", $"payroll-{suffix}.xlsx",
            "xlsx", "desktop", 2048, "2026-01-01T00:00:00Z");

    // --- encryption failure: never a plaintext fallback -----------------

    [Fact]
    public void WriteEncrypted_EncryptionFails_ThrowsAndLeavesExistingFileUntouched()
    {
        var encryption = new SwitchableEncryptionService();
        var store = new DpapiSecureFileStore(encryption);
        var path = PathFor("policy.json");
        store.WriteEncrypted(path, Encoding.UTF8.GetBytes("previous-policy"));
        var before = File.ReadAllBytes(path);

        encryption.Fail = true;
        Assert.Throws<SecureStorageException>(() =>
            store.WriteEncrypted(path, Encoding.UTF8.GetBytes("NEW_POLICY_SECRET")));

        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.False(File.Exists(path + ".tmp"));
        Assert.DoesNotContain("NEW_POLICY_SECRET", File.ReadAllText(path), StringComparison.Ordinal);
    }

    [Fact]
    public void WriteEncrypted_EncryptionFails_NoFileCreatedAtAll()
    {
        var encryption = new SwitchableEncryptionService { Fail = true };
        var store = new DpapiSecureFileStore(encryption);
        var path = PathFor("policy.json");

        Assert.Throws<SecureStorageException>(() =>
            store.WriteEncrypted(path, Encoding.UTF8.GetBytes("SECRET")));

        Assert.False(File.Exists(path));
    }

    [Fact]
    public void ConfigStoreSave_EncryptionFails_ThrowsAndNeverWritesPlaintextToken()
    {
        var encryption = new SwitchableEncryptionService();
        var store = new ConfigStore(_tempDir, encryption);
        store.Save(new AgentIdentity("guid-1", "edlp_OLD_TOKEN", "endpoint-1", null));
        var before = File.ReadAllText(PathFor("config.json"));

        encryption.Fail = true;
        Assert.Throws<SecureStorageException>(() =>
            store.Save(new AgentIdentity("guid-1", "edlp_NEW_TOKEN_SECRET", "endpoint-1", null)));

        var after = File.ReadAllText(PathFor("config.json"));
        Assert.Equal(before, after);
        Assert.DoesNotContain("edlp_NEW_TOKEN_SECRET", after, StringComparison.Ordinal);
    }

    [Fact]
    public void ConfigStoreLoad_LegacyPlaintextAndMigrationFails_StillReturnsIdentityAndRetriesLater()
    {
        File.WriteAllText(PathFor("config.json"),
            "{\"DeviceGuid\":\"guid-2\",\"ApiToken\":\"edlp_legacy\",\"EndpointId\":\"e-2\",\"InstalledVersion\":null}");
        var encryption = new SwitchableEncryptionService { Fail = true };

        var loaded = new ConfigStore(_tempDir, encryption).Load();

        // The agent keeps working on the still-plaintext file (it was
        // already plaintext; nothing new was exposed)...
        Assert.Equal("edlp_legacy", loaded!.ApiToken);
        Assert.Contains("\"ApiToken\":\"edlp_legacy\"", File.ReadAllText(PathFor("config.json")), StringComparison.Ordinal);

        // ...and the next Load after DPAPI recovers finishes the migration.
        encryption.Fail = false;
        Assert.Equal("edlp_legacy", new ConfigStore(_tempDir, encryption).Load()!.ApiToken);
        Assert.DoesNotContain("edlp_legacy", File.ReadAllText(PathFor("config.json")), StringComparison.Ordinal);
    }

    [Fact]
    public void QueueEnqueue_EncryptionFails_ThrowsAndAppendsNothing()
    {
        var encryption = new SwitchableEncryptionService();
        var queue = new FileEventQueue(_tempDir, new DpapiSecureFileStore(encryption));
        queue.Enqueue(SampleEvent("1"));
        var before = File.ReadAllBytes(PathFor("file-events-queue.jsonl"));

        encryption.Fail = true;
        Assert.Throws<SecureStorageException>(() => queue.Enqueue(SampleEvent("SECRET")));

        Assert.Equal(before, File.ReadAllBytes(PathFor("file-events-queue.jsonl")));
    }

    // --- plaintext migration failure: events held, never lost -----------

    [Fact]
    public void MigratePlaintextLinesFile_EncryptionFails_OriginalPreservedByteForByte()
    {
        var path = PathFor("queue.jsonl");
        File.WriteAllText(path, "{\"a\":1}\r\n{\"b\":2}\r\n");
        var before = File.ReadAllBytes(path);
        var store = new DpapiSecureFileStore(new SwitchableEncryptionService { Fail = true });

        Assert.Throws<SecureStorageException>(() => store.MigratePlaintextLinesFile(path));

        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.False(File.Exists(path + ".tmp"));
    }

    [Fact]
    public void QueuePeekBatch_WhileMigrationFails_HoldsLegacyEventsThenDeliversThemOnceItSucceeds()
    {
        var legacy = SampleEvent("legacy");
        File.WriteAllText(PathFor("file-events-queue.jsonl"),
            System.Text.Json.JsonSerializer.Serialize(legacy) + Environment.NewLine);
        var encryption = new SwitchableEncryptionService { Fail = true };
        var queue = new FileEventQueue(_tempDir, new DpapiSecureFileStore(encryption));

        // Nothing readable yet, but nothing quarantined or dropped either.
        Assert.Empty(queue.PeekBatch(10));
        Assert.Equal(1, queue.Count());
        Assert.False(File.Exists(PathFor("file-events-queue.jsonl.quarantine")));

        encryption.Fail = false;
        Assert.Equal(legacy, Assert.Single(queue.PeekBatch(10)));
        Assert.DoesNotContain("payroll-legacy", File.ReadAllText(PathFor("file-events-queue.jsonl")), StringComparison.Ordinal);
    }

    [Fact]
    public void MigratePlaintextLinesFile_MixedFile_EncryptsOnlyPlaintextLinesAndKeepsOrder()
    {
        // A mixed file arises when migration of an old plaintext queue
        // failed but a later encrypted append succeeded.
        var path = PathFor("queue.jsonl");
        var store = new DpapiSecureFileStore(new DpapiEncryptionService());
        File.WriteAllText(path, "{\"n\":\"first-plaintext\"}" + Environment.NewLine);
        store.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("{\"n\":\"second-encrypted\"}"));
        File.AppendAllText(path, "{\"n\":\"third-plaintext\"}" + Environment.NewLine);

        Assert.False(store.IsLineFileEncrypted(path));
        Assert.Equal(2, store.MigratePlaintextLinesFile(path));
        Assert.True(store.IsLineFileEncrypted(path));

        // The already-encrypted line must NOT have been double-encrypted.
        Assert.Equal(
            new[] { "{\"n\":\"first-plaintext\"}", "{\"n\":\"second-encrypted\"}", "{\"n\":\"third-plaintext\"}" },
            store.ReadDecryptedLines(path).Select(Utf8));
        Assert.DoesNotContain("plaintext", File.ReadAllText(path), StringComparison.Ordinal);
    }

    // --- unreadable queue lines: quarantined, never silently dropped ----

    [Fact]
    public void QueueWithCorruptLine_PeekThenRemoveFlushed_StaysAligned_AndCorruptLineIsPreserved()
    {
        var queue = new FileEventQueue(_tempDir);
        queue.Enqueue(SampleEvent("1"));
        File.AppendAllText(PathFor("file-events-queue.jsonl"), "not-a-valid-envelope" + Environment.NewLine);
        queue.Enqueue(SampleEvent("2"));
        queue.Enqueue(SampleEvent("3"));

        var batch = queue.PeekBatch(2);
        Assert.Equal(new[] { SampleEvent("1"), SampleEvent("2") }, batch);
        queue.RemoveFlushed(batch.Count); // "upload succeeded"

        // Without quarantine, RemoveFlushed(2) would remove event-1 and
        // the corrupt line, leaving already-sent event-2 to be re-sent,
        // and the corrupt line would be deleted with no record.
        Assert.Equal(SampleEvent("3"), Assert.Single(queue.PeekBatch(10)));
        Assert.Equal("not-a-valid-envelope",
            Assert.Single(File.ReadAllLines(PathFor("file-events-queue.jsonl.quarantine"))));
    }

    [Fact]
    public void QueueWhoseHeadIsFromAnotherDpapiKey_StillDrains_AndForeignLinesArePreservedAsCiphertext()
    {
        var path = PathFor("file-events-queue.jsonl");
        var foreign = new DpapiSecureFileStore(new ForeignKeyEncryptionService());
        for (var i = 0; i < 5; i++)
        {
            foreign.AppendEncryptedLine(path, System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(SampleEvent("foreign" + i)));
        }
        var foreignLines = File.ReadAllLines(path);

        var queue = new FileEventQueue(_tempDir);
        queue.Enqueue(SampleEvent("local"));

        // Batch size smaller than the unreadable head: previously this
        // returned nothing forever, and the queue grew without bound.
        Assert.Equal(SampleEvent("local"), Assert.Single(queue.PeekBatch(3)));
        Assert.Equal(1, queue.Count());

        var quarantined = File.ReadAllLines(path + ".quarantine");
        Assert.Equal(foreignLines, quarantined);
        Assert.DoesNotContain("payroll-foreign", string.Join("\n", quarantined), StringComparison.Ordinal);
    }

    [Fact]
    public void AppendEncryptedLine_AfterCrashTruncatedLastLine_DoesNotLoseTheNewEvent()
    {
        var path = PathFor("queue.jsonl");
        var store = new DpapiSecureFileStore(new DpapiEncryptionService());
        store.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("good-1"));

        // Simulate a crash mid-append: half a line, no trailing newline.
        var fullLine = File.ReadAllLines(path)[0];
        File.AppendAllText(path, fullLine[..(fullLine.Length / 2)]);

        store.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("good-2"));

        Assert.Equal(new[] { "good-1", "good-2" }, store.ReadDecryptedLines(path).Select(Utf8));
        Assert.Single(File.ReadAllLines(path + ".quarantine"));
    }

    [Fact]
    public void ReadDecryptedLines_WithMaxLines_DecryptsOnlyTheRequestedBatch()
    {
        var encryption = new SwitchableEncryptionService();
        var store = new DpapiSecureFileStore(encryption);
        var path = PathFor("queue.jsonl");
        for (var i = 0; i < 40; i++)
        {
            store.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("event-" + i));
        }

        var batch = store.ReadDecryptedLines(path, maxLines: 5);

        Assert.Equal(Enumerable.Range(0, 5).Select(i => "event-" + i), batch.Select(Utf8));
        Assert.Equal(5, encryption.UnprotectCalls);
    }

    // --- crash recovery -------------------------------------------------

    [Fact]
    public void CrashBeforeRename_OriginalIntact_AndStartupCleanupRemovesOrphanedTemp()
    {
        var path = PathFor("policy.json");
        var store = new DpapiSecureFileStore(new DpapiEncryptionService());
        store.WriteEncrypted(path, Encoding.UTF8.GetBytes("committed-policy"));

        // A crash after the temp file was written but before the rename.
        File.WriteAllBytes(path + ".tmp", new byte[] { 1, 2, 3 });
        // The quarantine side file is not a temp file and must survive.
        File.WriteAllText(PathFor("file-events-queue.jsonl.quarantine"), "kept");

        DpapiSecureFileStore.CleanupStaleTempFiles(_tempDir);

        Assert.False(File.Exists(path + ".tmp"));
        Assert.True(File.Exists(PathFor("file-events-queue.jsonl.quarantine")));
        Assert.Equal("committed-policy", Utf8(new DpapiSecureFileStore(new DpapiEncryptionService()).ReadDecrypted(path)!));
    }

    [Fact]
    public void RestartMidBacklog_PeekRemovePeek_AcrossFreshInstances_DeliversEveryEventExactlyOnce()
    {
        var first = new FileEventQueue(_tempDir);
        for (var i = 0; i < 7; i++)
        {
            first.Enqueue(SampleEvent(i.ToString()));
        }
        first.RemoveFlushed(first.PeekBatch(3).Count);

        // "Service restart": brand-new queue and store instances.
        var second = new FileEventQueue(_tempDir, new DpapiSecureFileStore(new DpapiEncryptionService()));

        Assert.Equal(Enumerable.Range(3, 4).Select(i => SampleEvent(i.ToString())), second.PeekBatch(100));
    }
}
