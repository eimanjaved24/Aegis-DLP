using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Logging;

namespace EndpointDlp.Agent.Services;

// File-backed FIFO queue at
// %ProgramData%\EndpointDLP\pii-scan-events-queue.jsonl -- same
// offline-safe append/drain design as FileEventQueue, applied to PII scan
// results instead of raw file events. Kept as its own file/class rather
// than reusing FileEventQueue<T> generically: this project's other
// per-source queues (FileEventQueue, and BrowserUploadDetector's own
// queue) are each concrete, non-generic classes too, so this matches the
// existing convention rather than introducing a new generic-queue pattern
// this milestone doesn't need.
//
// Encrypted at rest via ISecureFileStore, same one-envelope-per-line
// design as every other queue in this agent (see ISecureFileStore's
// header for why whole-file encryption doesn't fit an append log). This
// is the single most sensitive queue in the agent to leave unencrypted:
// each row's masked_value/detection_type/file_path is the actual output
// of PII discovery, sitting on disk between detection and upload. The
// detector itself never constructs or transmits the raw matched value
// (see PiiDiscoveryDetector -- masking happens before a DetectionMatch is
// even built), so nothing here is worse than what already reaches the
// manager, but a masked value plus its exact file path/location is still
// meaningfully sensitive at rest.
public class PiiScanEventQueue
{
    private readonly object _lock = new();

    private readonly string _configDir;
    private readonly ISecureFileStore _store;
    private readonly ILogger<PiiScanEventQueue>? _logger;

    // configDir/secureFileStore/logger overrides exist only for unit
    // tests (see EndpointDlp.Agent.Tests) -- default below is unchanged
    // production behavior, same rationale as PolicyStore's constructor.
    public PiiScanEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null, ILogger<PiiScanEventQueue>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP");
        _store = secureFileStore ?? new DpapiSecureFileStore(new DpapiEncryptionService());
        _logger = logger;
    }

    private string QueuePath => Path.Combine(_configDir, "pii-scan-events-queue.jsonl");

    // Set once migration of a legacy plaintext queue file has succeeded
    // (or wasn't needed). Only this process writes the queue file after
    // that, always encrypted, so it never needs re-checking.
    private bool _migrated;

    // Best-effort, retried-until-it-succeeds migration of a legacy
    // plaintext queue file -- see ISecureFileStore.MigratePlaintextLinesFile.
    // Failure here (e.g. a transient DPAPI or disk problem) is logged and
    // swallowed rather than thrown: it must never block Enqueue, whose
    // encrypted appends a later migration carries over unchanged. Reads
    // are what wait on it -- see PeekBatch. Caller holds _lock.
    private bool EnsureMigrated()
    {
        if (_migrated)
        {
            return true;
        }

        try
        {
            _store.MigratePlaintextLinesFile(QueuePath);
            _migrated = true;
        }
        catch (Exception ex) when (ex is SecureStorageException or IOException or UnauthorizedAccessException)
        {
            _logger?.LogError(ex, "Failed to migrate {Path} to encrypted storage; will retry on the next call.", QueuePath);
        }

        return _migrated;
    }

    public void Enqueue(PiiScanEventItem item)
    {
        lock (_lock)
        {
            EnsureMigrated();
            var bytes = JsonSerializer.SerializeToUtf8Bytes(item);
            _store.AppendEncryptedLine(QueuePath, bytes);
        }
    }

    public List<PiiScanEventItem> PeekBatch(int maxCount) => PeekBatch(maxCount, out _);

    // Returns up to `maxCount` of the oldest queued events without removing
    // them, and `linesRead`: how many queue lines that batch covers. The two
    // differ when a line decrypts but isn't a valid event (skipped below), so
    // the flusher must pass linesRead -- not the batch size -- to
    // RemoveFlushed. Otherwise a skipped line shifts the removal by one: the
    // last event sent stays queued and is sent again on the next flush, and a
    // queue whose head is nothing but unreadable lines returns an empty batch
    // forever and never drains.
    public List<PiiScanEventItem> PeekBatch(int maxCount, out int linesRead)
    {
        lock (_lock)
        {
            var result = new List<PiiScanEventItem>(maxCount);
            linesRead = 0;

            // Until a legacy plaintext file has been migrated, its
            // plaintext lines aren't decryptable, and reading now would
            // quarantine them as "corrupt". Hold them (nothing is sent,
            // nothing is lost) and retry on the next flush tick.
            if (!EnsureMigrated())
            {
                return result;
            }

            foreach (var bytes in _store.ReadDecryptedLines(QueuePath, maxCount))
            {
                if (linesRead >= maxCount)
                {
                    break;
                }
                linesRead++;

                try
                {
                    var item = JsonSerializer.Deserialize<PiiScanEventItem>(bytes);
                    if (item is not null)
                    {
                        result.Add(item);
                    }
                }
                catch (JsonException)
                {
                    // A single corrupt line shouldn't poison the whole
                    // queue -- skip it and keep reading; it is dropped with
                    // the rest of this batch's lines once the batch is
                    // flushed (see linesRead).
                    _logger?.LogWarning("Skipped an unreadable PII scan event in {Path}; it will be dropped with this batch.", QueuePath);
                }
            }

            return result;
        }
    }

    public void RemoveFlushed(int count)
    {
        lock (_lock)
        {
            _store.RemoveLines(QueuePath, count);
        }
    }

    public int Count()
    {
        lock (_lock)
        {
            EnsureMigrated();
            return _store.CountLines(QueuePath);
        }
    }
}
