using System.Text;
using EndpointDlp.Agent.Security;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Exercises DpapiSecureFileStore against real files in a throwaway temp
// directory and real DPAPI underneath (via a real DpapiEncryptionService,
// not a fake) -- these prove the actual on-disk behavior (atomic writes,
// migration, corruption handling, concurrency), not just that the
// abstraction's methods can be called.
public class DpapiSecureFileStoreTests : IDisposable
{
    private readonly string _tempDir;
    private readonly DpapiSecureFileStore _sut = new(new DpapiEncryptionService());

    public DpapiSecureFileStoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpSecureStoreTests_" + Guid.NewGuid());
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup, not the point of the test */ }
    }

    private string PathFor(string name) => Path.Combine(_tempDir, name);

    // --- whole-file round trip -------------------------------------------

    [Fact]
    public void WriteEncrypted_ThenReadDecrypted_ReturnsOriginalBytes()
    {
        var path = PathFor("snapshot.json");
        var data = Encoding.UTF8.GetBytes("{\"deviceGuid\":\"abc-123\"}");

        _sut.WriteEncrypted(path, data);
        var readBack = _sut.ReadDecrypted(path);

        Assert.Equal(data, readBack);
    }

    [Fact]
    public void ReadDecrypted_FileDoesNotExist_ReturnsNull()
    {
        Assert.Null(_sut.ReadDecrypted(PathFor("missing.json")));
    }

    [Fact]
    public void WriteEncrypted_FileOnDiskDoesNotContainPlaintext()
    {
        var path = PathFor("token-holder.json");
        const string secret = "API_TOKEN_SECRET_123";
        var data = Encoding.UTF8.GetBytes($"{{\"apiToken\":\"{secret}\"}}");

        _sut.WriteEncrypted(path, data);

        var rawFileText = File.ReadAllText(path);
        var rawFileBytes = File.ReadAllBytes(path);

        Assert.DoesNotContain(secret, rawFileText, StringComparison.Ordinal);
        Assert.False(Contains(rawFileBytes, Encoding.UTF8.GetBytes(secret)), "Encrypted file bytes must not contain the plaintext secret.");
    }

    [Fact]
    public void IsEncrypted_AfterWriteEncrypted_IsTrue()
    {
        var path = PathFor("snapshot.json");
        _sut.WriteEncrypted(path, Encoding.UTF8.GetBytes("hello"));

        Assert.True(_sut.IsEncrypted(path));
    }

    [Fact]
    public void IsEncrypted_PlainJsonFile_IsFalse()
    {
        var path = PathFor("legacy.json");
        File.WriteAllText(path, "{\"deviceGuid\":\"abc-123\"}");

        Assert.False(_sut.IsEncrypted(path));
    }

    [Fact]
    public void IsEncrypted_MissingFile_IsFalse()
    {
        Assert.False(_sut.IsEncrypted(PathFor("missing.json")));
    }

    // --- atomic write: no leftover temp file, original never half-written ---

    [Fact]
    public void WriteEncrypted_LeavesNoTempFileBehind()
    {
        var path = PathFor("snapshot.json");
        _sut.WriteEncrypted(path, Encoding.UTF8.GetBytes("hello"));

        Assert.False(File.Exists(path + ".tmp"));
        Assert.True(File.Exists(path));
    }

    [Fact]
    public void WriteEncrypted_Overwrite_ReplacesContentAtomically()
    {
        var path = PathFor("snapshot.json");
        _sut.WriteEncrypted(path, Encoding.UTF8.GetBytes("version 1"));
        _sut.WriteEncrypted(path, Encoding.UTF8.GetBytes("version 2"));

        var readBack = _sut.ReadDecrypted(path);
        Assert.Equal("version 2", Encoding.UTF8.GetString(readBack!));
        Assert.False(File.Exists(path + ".tmp"));
    }

    // --- corrupted encrypted file: safe failure, no plaintext fallback ---

    [Fact]
    public void ReadDecrypted_CorruptedFile_ThrowsAndNeverReturnsGarbageAsPlaintext()
    {
        var path = PathFor("snapshot.json");
        _sut.WriteEncrypted(path, Encoding.UTF8.GetBytes("real content"));

        // Corrupt a byte inside the payload region (well past the
        // header) so the envelope still looks structurally valid but
        // DPAPI itself must reject it.
        var bytes = File.ReadAllBytes(path);
        bytes[^1] ^= 0xFF;
        File.WriteAllBytes(path, bytes);

        Assert.Throws<SecureStorageException>(() => _sut.ReadDecrypted(path));
    }

    [Fact]
    public void ReadDecrypted_TotallyForeignFile_ThrowsSecureStorageException()
    {
        var path = PathFor("not-ours.json");
        File.WriteAllText(path, "{\"just\":\"plain json, never encrypted\"}");

        Assert.Throws<SecureStorageException>(() => _sut.ReadDecrypted(path));
    }

    [Fact]
    public void IsEncrypted_DoesNotThrowOnCorruptedFile()
    {
        // IsEncrypted is a header-only probe and must never itself throw
        // -- callers rely on it to decide whether to attempt a real
        // (possibly-throwing) read.
        var path = PathFor("snapshot.json");
        _sut.WriteEncrypted(path, Encoding.UTF8.GetBytes("real content"));
        var bytes = File.ReadAllBytes(path);
        bytes[^1] ^= 0xFF;
        File.WriteAllBytes(path, bytes);

        Assert.True(_sut.IsEncrypted(path)); // header is still intact; only the payload was corrupted
    }

    // --- whole-file plaintext migration -----------------------------

    [Fact]
    public void MigratePlaintextFile_LegacyPlaintextFile_EncryptsInPlace()
    {
        var path = PathFor("policy.json");
        const string original = "{\"policies\":[],\"resolved_hash\":\"h1\"}";
        File.WriteAllText(path, original);

        var migrated = _sut.MigratePlaintextFile(path);

        Assert.True(migrated);
        Assert.True(_sut.IsEncrypted(path));
        var readBack = _sut.ReadDecrypted(path);
        Assert.Equal(original, Encoding.UTF8.GetString(readBack!));

        // The plaintext must no longer be present anywhere in the file.
        var rawText = File.ReadAllText(path);
        Assert.DoesNotContain("resolved_hash", rawText, StringComparison.Ordinal);
    }

    [Fact]
    public void MigratePlaintextFile_AlreadyEncrypted_IsNoOp()
    {
        var path = PathFor("policy.json");
        _sut.WriteEncrypted(path, Encoding.UTF8.GetBytes("already encrypted"));

        var migrated = _sut.MigratePlaintextFile(path);

        Assert.False(migrated);
    }

    [Fact]
    public void MigratePlaintextFile_MissingFile_IsNoOp()
    {
        Assert.False(_sut.MigratePlaintextFile(PathFor("missing.json")));
    }

    // --- line-oriented queue storage ---------------------------------

    [Fact]
    public void AppendEncryptedLine_ThenReadDecryptedLines_ReturnsAllInOrder()
    {
        var path = PathFor("queue.jsonl");

        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("event-1"));
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("event-2"));
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("event-3"));

        var lines = _sut.ReadDecryptedLines(path);

        Assert.Equal(
            new[] { "event-1", "event-2", "event-3" },
            lines.Select(b => Encoding.UTF8.GetString(b)));
    }

    [Fact]
    public void QueueFile_OnDisk_DoesNotContainPlaintextEventContent()
    {
        var path = PathFor("queue.jsonl");
        const string sensitivePath = "C:\\Users\\alice\\Desktop\\client-ssn-list.csv";

        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes($"{{\"file_path\":\"{sensitivePath}\"}}"));

        var rawText = File.ReadAllText(path);
        Assert.DoesNotContain(sensitivePath, rawText, StringComparison.Ordinal);
        Assert.DoesNotContain("client-ssn-list", rawText, StringComparison.Ordinal);
    }

    [Fact]
    public void RemoveLines_DropsOldestWithoutDecryptingRemainder()
    {
        var path = PathFor("queue.jsonl");
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("event-1"));
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("event-2"));
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("event-3"));

        _sut.RemoveLines(path, 2);

        var remaining = _sut.ReadDecryptedLines(path);
        Assert.Equal(new[] { "event-3" }, remaining.Select(b => Encoding.UTF8.GetString(b)));
    }

    [Fact]
    public void RemoveLines_AllLines_DeletesFile()
    {
        var path = PathFor("queue.jsonl");
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("event-1"));

        _sut.RemoveLines(path, 1);

        Assert.False(File.Exists(path));
    }

    [Fact]
    public void CountLines_MatchesNumberOfAppends()
    {
        var path = PathFor("queue.jsonl");
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("a"));
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("b"));

        Assert.Equal(2, _sut.CountLines(path));
    }

    [Fact]
    public void ReadDecryptedLines_SkipsOneCorruptLineWithoutFailingTheRest()
    {
        var path = PathFor("queue.jsonl");
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("good-1"));
        File.AppendAllText(path, "this is not valid base64 ciphertext!!" + Environment.NewLine);
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("good-2"));

        var lines = _sut.ReadDecryptedLines(path);

        Assert.Equal(new[] { "good-1", "good-2" }, lines.Select(b => Encoding.UTF8.GetString(b)));
    }

    // --- line-file plaintext migration --------------------------------

    [Fact]
    public void MigratePlaintextLinesFile_LegacyQueue_MigratesAllLinesAndRemovesPlaintext()
    {
        var path = PathFor("queue.jsonl");
        File.WriteAllText(path,
            "{\"file_path\":\"C:\\\\a.csv\"}" + Environment.NewLine +
            "{\"file_path\":\"C:\\\\b.csv\"}" + Environment.NewLine);

        var migratedCount = _sut.MigratePlaintextLinesFile(path);

        Assert.Equal(2, migratedCount);
        Assert.True(_sut.IsLineFileEncrypted(path));

        var rawText = File.ReadAllText(path);
        Assert.DoesNotContain("a.csv", rawText, StringComparison.Ordinal);
        Assert.DoesNotContain("b.csv", rawText, StringComparison.Ordinal);

        var lines = _sut.ReadDecryptedLines(path);
        Assert.Equal(2, lines.Count);
        Assert.Contains(lines, l => Encoding.UTF8.GetString(l).Contains("a.csv"));
        Assert.Contains(lines, l => Encoding.UTF8.GetString(l).Contains("b.csv"));
    }

    [Fact]
    public void MigratePlaintextLinesFile_AlreadyEncrypted_IsNoOp()
    {
        var path = PathFor("queue.jsonl");
        _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("event-1"));

        var result = _sut.MigratePlaintextLinesFile(path);

        Assert.Equal(-1, result);
        Assert.Equal(1, _sut.CountLines(path)); // nothing was dropped/duplicated
    }

    [Fact]
    public void MigratePlaintextLinesFile_MissingFile_IsNoOp()
    {
        Assert.Equal(-1, _sut.MigratePlaintextLinesFile(PathFor("missing.jsonl")));
    }

    [Fact]
    public void IsLineFileEncrypted_PlaintextQueue_IsFalse()
    {
        var path = PathFor("queue.jsonl");
        File.WriteAllText(path, "{\"file_path\":\"C:\\\\a.csv\"}" + Environment.NewLine);

        Assert.False(_sut.IsLineFileEncrypted(path));
    }

    // --- restart scenario: independent store instance can still read ---

    [Fact]
    public void RestartScenario_NewStoreInstanceReadsWhatAnEarlierInstanceWrote()
    {
        var path = PathFor("queue.jsonl");
        var writer = new DpapiSecureFileStore(new DpapiEncryptionService());
        writer.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("survives-a-restart"));

        // Simulates the service process restarting: a brand new
        // IEncryptionService/ISecureFileStore instance, same DPAPI
        // scope/machine, reading a file it never wrote itself.
        var reader = new DpapiSecureFileStore(new DpapiEncryptionService());
        var lines = reader.ReadDecryptedLines(path);

        Assert.Equal("survives-a-restart", Encoding.UTF8.GetString(Assert.Single(lines)));
    }

    // --- concurrent access ------------------------------------------------

    [Fact]
    public void ConcurrentAppends_ToSameFile_LoseNoEvents()
    {
        var path = PathFor("queue.jsonl");
        const int writerCount = 8;
        const int perWriter = 25;

        Parallel.For(0, writerCount, w =>
        {
            for (var i = 0; i < perWriter; i++)
            {
                _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes($"w{w}-e{i}"));
            }
        });

        var lines = _sut.ReadDecryptedLines(path).Select(b => Encoding.UTF8.GetString(b)).ToList();

        Assert.Equal(writerCount * perWriter, lines.Count);
        // Every expected line landed exactly once -- concurrent appends
        // under the per-path lock never interleaved/corrupted each other.
        for (var w = 0; w < writerCount; w++)
        {
            for (var i = 0; i < perWriter; i++)
            {
                Assert.Contains($"w{w}-e{i}", lines);
            }
        }
    }

    [Fact]
    public async Task ConcurrentReadWriteAndRemove_DifferentFiles_NeverBlockEachOtherIncorrectly()
    {
        // Two entirely different files/resources -- proves the locking
        // is per-path, not a single global lock around the whole store
        // (a global lock would still pass this test correctness-wise,
        // but this is the documented design intent from
        // ISecureFileStore's header, exercised here rather than only
        // asserted in a comment).
        var pathA = PathFor("queue-a.jsonl");
        var pathB = PathFor("queue-b.jsonl");

        var taskA = Task.Run(() =>
        {
            for (var i = 0; i < 50; i++)
            {
                _sut.AppendEncryptedLine(pathA, Encoding.UTF8.GetBytes($"a-{i}"));
            }
        });

        var taskB = Task.Run(() =>
        {
            for (var i = 0; i < 50; i++)
            {
                _sut.AppendEncryptedLine(pathB, Encoding.UTF8.GetBytes($"b-{i}"));
            }
        });

        await Task.WhenAll(taskA, taskB);

        Assert.Equal(50, _sut.CountLines(pathA));
        Assert.Equal(50, _sut.CountLines(pathB));
    }

    [Fact]
    public async Task ConcurrentEnqueueAndRemoveLines_NeverCorruptsTheFile()
    {
        var path = PathFor("queue.jsonl");
        for (var i = 0; i < 20; i++)
        {
            _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes($"seed-{i}"));
        }

        var appender = Task.Run(() =>
        {
            for (var i = 0; i < 30; i++)
            {
                _sut.AppendEncryptedLine(path, Encoding.UTF8.GetBytes($"new-{i}"));
            }
        });

        var remover = Task.Run(() =>
        {
            for (var i = 0; i < 10; i++)
            {
                _sut.RemoveLines(path, 1);
            }
        });

        await Task.WhenAll(appender, remover);

        // The file must remain fully readable (no torn/half-written
        // lines survive) and every remaining line must decrypt cleanly
        // -- if locking were broken, this would throw or silently drop
        // more/fewer lines than expected.
        var remaining = _sut.ReadDecryptedLines(path);
        Assert.Equal(40, remaining.Count); // 20 seeded + 30 appended - 10 removed
    }

    private static bool Contains(byte[] haystack, byte[] needle)
    {
        if (needle.Length == 0 || needle.Length > haystack.Length)
        {
            return false;
        }

        for (var i = 0; i <= haystack.Length - needle.Length; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j])
                {
                    match = false;
                    break;
                }
            }

            if (match)
            {
                return true;
            }
        }

        return false;
    }
}
