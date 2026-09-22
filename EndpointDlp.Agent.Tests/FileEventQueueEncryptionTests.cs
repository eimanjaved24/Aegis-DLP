using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Exercises FileEventQueue's actual runtime Enqueue/PeekBatch/RemoveFlushed
// path -- proves queued file events are genuinely encrypted on disk, that
// an existing installation's legacy plaintext queue file migrates
// in-place without losing events, and that the queue survives a
// simulated service restart (a fresh instance reading what an earlier
// instance wrote).
public class FileEventQueueEncryptionTests : IDisposable
{
    private readonly string _tempDir;

    public FileEventQueueEncryptionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpFileEventQueueTests_" + Guid.NewGuid());
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup, not the point of the test */ }
    }

    private string QueuePath => Path.Combine(_tempDir, "file-events-queue.jsonl");

    private static FileEventItem SampleEvent(string suffix) =>
        new("create", $"C:\\Users\\alice\\Desktop\\client-report-{suffix}.csv", $"client-report-{suffix}.csv",
            "csv", "desktop", 1024, "2026-01-01T00:00:00Z");

    [Fact]
    public void Enqueue_ThenPeekBatch_ReturnsTheSameEvent()
    {
        var queue = new FileEventQueue(_tempDir);
        var item = SampleEvent("1");

        queue.Enqueue(item);
        var batch = queue.PeekBatch(10);

        Assert.Equal(item, Assert.Single(batch));
    }

    [Fact]
    public void Enqueue_QueueFileOnDisk_DoesNotContainThePlaintextFilePath()
    {
        var queue = new FileEventQueue(_tempDir);
        queue.Enqueue(SampleEvent("secret"));

        var rawText = File.ReadAllText(QueuePath);

        Assert.DoesNotContain("client-report-secret", rawText, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", rawText, StringComparison.Ordinal);
    }

    [Fact]
    public void RemoveFlushed_DropsOldestEventsOnly()
    {
        var queue = new FileEventQueue(_tempDir);
        queue.Enqueue(SampleEvent("1"));
        queue.Enqueue(SampleEvent("2"));
        queue.Enqueue(SampleEvent("3"));

        queue.RemoveFlushed(2);

        var remaining = queue.PeekBatch(10);
        Assert.Equal(SampleEvent("3"), Assert.Single(remaining));
    }

    [Fact]
    public void PlaintextMigration_LegacyQueueFile_MigratesWithoutLosingEvents()
    {
        // Simulates an existing installation: a queue file written by
        // the pre-encryption version of this class (plain JSON, one
        // object per line).
        var legacyLine1 = System.Text.Json.JsonSerializer.Serialize(SampleEvent("legacy-1"));
        var legacyLine2 = System.Text.Json.JsonSerializer.Serialize(SampleEvent("legacy-2"));
        File.WriteAllText(QueuePath, legacyLine1 + Environment.NewLine + legacyLine2 + Environment.NewLine);

        var queue = new FileEventQueue(_tempDir);

        // Any queue operation triggers the lazy migration.
        Assert.Equal(2, queue.Count());

        var rawText = File.ReadAllText(QueuePath);
        Assert.DoesNotContain("legacy-1", rawText, StringComparison.Ordinal);
        Assert.DoesNotContain("legacy-2", rawText, StringComparison.Ordinal);

        var batch = queue.PeekBatch(10);
        Assert.Equal(2, batch.Count);
        Assert.Contains(batch, e => e.FileName.Contains("legacy-1"));
        Assert.Contains(batch, e => e.FileName.Contains("legacy-2"));

        // Flush works normally after migration, same as any other queue.
        queue.RemoveFlushed(2);
        Assert.Equal(0, queue.Count());
    }

    [Fact]
    public void RestartScenario_NewQueueInstanceReadsWhatAnEarlierInstanceEnqueued()
    {
        var firstInstance = new FileEventQueue(_tempDir);
        firstInstance.Enqueue(SampleEvent("before-restart"));

        // A brand new FileEventQueue (as Program.cs's DI container would
        // construct on the next service start) pointed at the same
        // directory.
        var afterRestart = new FileEventQueue(_tempDir);
        var batch = afterRestart.PeekBatch(10);

        var single = Assert.Single(batch);
        Assert.Contains("before-restart", single.FileName);
    }

    [Fact]
    public void Count_EmptyQueue_IsZero()
    {
        Assert.Equal(0, new FileEventQueue(_tempDir).Count());
    }
}
