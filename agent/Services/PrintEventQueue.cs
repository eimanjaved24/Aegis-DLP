using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Logging;

namespace EndpointDlp.Agent.Services;

// File-backed FIFO queue at %ProgramData%\EndpointDLP\print-events-queue.jsonl
// -- same offline-safe buffering pattern as FileEventQueue (see that
// class's doc comment for the full rationale): the file itself is the
// source of truth, so a crash or power loss between enqueue and flush
// never silently drops a print detection event.
//
// Encrypted at rest via ISecureFileStore, one envelope per line, same
// design as every other queue in this agent -- see ISecureFileStore's
// header for why whole-file encryption doesn't fit an append log, and
// FileEventQueue's header for why a print event's document/printer
// details are worth protecting at rest, not just in transit.
//
// Enqueue comes from PrintJobProcessor's worker tasks and flushing from
// PrintEventUploader; this class's lock serializes them. Bounded: past
// MaxQueuedEvents (the manager unreachable for a long time) new events are
// dropped and logged rather than growing the file without limit.
public class PrintEventQueue : IPrintEventSink
{
    public const int MaxQueuedEvents = 20_000;

    private readonly object _lock = new();

    private readonly string _configDir;
    private readonly ISecureFileStore _store;
    private readonly ILogger<PrintEventQueue>? _logger;

    // configDir/secureFileStore/logger overrides exist only for unit
    // tests (see EndpointDlp.Agent.Tests) -- default below is unchanged
    // production behavior, same rationale as PolicyStore's constructor.
    public PrintEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null, ILogger<PrintEventQueue>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP");
        _store = secureFileStore ?? new DpapiSecureFileStore(new DpapiEncryptionService());
        _logger = logger;
    }

    private string QueuePath => Path.Combine(_configDir, "print-events-queue.jsonl");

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

    public void Enqueue(PrintEventItem item)
    {
        lock (_lock)
        {
            EnsureMigrated();
            if (_store.CountLines(QueuePath) >= MaxQueuedEvents)
            {
                _logger?.LogError("Print event queue is full ({Max} events waiting for the manager); dropping the event for job {Job}.", MaxQueuedEvents, item.JobId);
                return;
            }
            var bytes = JsonSerializer.SerializeToUtf8Bytes(item);
            _store.AppendEncryptedLine(QueuePath, bytes);
        }
    }

    public List<PrintEventItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            var result = new List<PrintEventItem>(maxCount);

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
                if (result.Count >= maxCount)
                {
                    break;
                }

                try
                {
                    var item = JsonSerializer.Deserialize<PrintEventItem>(bytes);
                    if (item is not null)
                    {
                        result.Add(item);
                    }
                }
                catch (JsonException)
                {
                    // A single corrupt line shouldn't poison the whole
                    // queue -- skip it and keep reading, same as
                    // FileEventQueue.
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
