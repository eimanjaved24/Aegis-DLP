using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Logging;

namespace EndpointDlp.Agent.Services;

// File-backed FIFO queue at %ProgramData%\EndpointDLP\file-events-queue.jsonl
// -- the offline-safe buffer FileActivityWatcher enqueues every detected
// file event into and periodically flushes in batches to
// POST /api/agents/file-events. Unlike PolicyStore/ConfigStore (which
// hold a single current snapshot), this is an append/drain log: the file
// itself is the source of truth, so an in-memory-only buffer would lose
// everything queued since the last flush if the service crashes or the
// machine loses power -- the same "never silently drop data while
// offline" principle used by heartbeat backoff and cached-policy
// enforcement elsewhere in this agent, applied to telemetry instead of
// enforcement state.
//
// Encrypted at rest via ISecureFileStore (one DPAPI-protected envelope
// per line, not one envelope for the whole file -- see that interface's
// header for why): a file_events row carries a user's real file paths
// and file names, which can themselves be sensitive (a path or filename
// can reveal a project name, a client, a document's subject) even before
// PII-scan content is involved. Each Enqueue/PeekBatch/RemoveFlushed/
// Count call transparently migrates a legacy plaintext queue file on
// first touch (cheap no-op once already encrypted) -- see
// ISecureFileStore.MigratePlaintextLinesFile.
//
// Not safe for concurrent use from multiple threads calling Enqueue and
// TakeBatch/RemoveFlushed at the same time without external locking beyond
// what's here -- FileActivityWatcher only ever touches this from its own
// single background loop plus its FileSystemWatcher event handlers, which
// this class's internal lock serializes against each other.
public class FileEventQueue
{
    private readonly object _lock = new();

    private readonly string _configDir;
    private readonly ISecureFileStore _store;
    private readonly ILogger<FileEventQueue>? _logger;

    // configDir/secureFileStore/logger overrides exist only for unit
    // tests (see EndpointDlp.Agent.Tests) -- default below is unchanged
    // production behavior, same rationale as PolicyStore's constructor.
    public FileEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null, ILogger<FileEventQueue>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP");
        _store = secureFileStore ?? new DpapiSecureFileStore(new DpapiEncryptionService());
        _logger = logger;
    }

    private string QueuePath => Path.Combine(_configDir, "file-events-queue.jsonl");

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

    public void Enqueue(FileEventItem item)
    {
        lock (_lock)
        {
            EnsureMigrated();
            var bytes = JsonSerializer.SerializeToUtf8Bytes(item);
            // No plaintext fallback: AppendEncryptedLine throws rather
            // than appending anything if encryption fails, so a failed
            // enqueue is a loud, visible failure the caller can decide
            // how to handle -- never a silently-written plaintext line.
            _store.AppendEncryptedLine(QueuePath, bytes);
        }
    }

    // Returns up to `maxCount` of the oldest queued events without removing
    // them -- the caller only calls RemoveFlushed after a successful POST,
    // so a failed/interrupted flush leaves everything queued for retry next
    // cycle instead of losing it.
    public List<FileEventItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            var result = new List<FileEventItem>(maxCount);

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
                    var item = JsonSerializer.Deserialize<FileEventItem>(bytes);
                    if (item is not null)
                    {
                        result.Add(item);
                    }
                }
                catch (JsonException)
                {
                    // A single corrupt line (e.g. truncated by a crash
                    // mid-write) shouldn't poison the whole queue -- skip it
                    // and keep reading; RemoveFlushed below drops it along
                    // with everything else in this batch once it succeeds.
                }
            }

            return result;
        }
    }

    // Drops the first `count` lines from the queue file -- called only
    // after those events were successfully accepted by the manager.
    // Rewrites the file via ISecureFileStore.RemoveLines (temp-file-then-
    // replace under the hood) so a crash mid-write can't leave the queue
    // file half-written; worst case on a crash between POST success and
    // this call, a few events get resent and duplicated server-side,
    // which file_events tolerates (see migration 0007) -- the
    // alternative (removing before the POST is confirmed) risks silently
    // losing events instead, which is worse.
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
