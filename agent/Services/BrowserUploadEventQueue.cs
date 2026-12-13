using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Logging;

namespace EndpointDlp.Agent.Services;

// File-backed FIFO queue at
// %ProgramData%\EndpointDLP\browser-upload-events-queue.jsonl -- same
// shape and same reasoning as FileEventQueue, kept as its own file/class
// so a bug in one detector's flush loop can't corrupt or block the
// other's backlog. See FileEventQueue.cs for the full "why a file and
// not an in-memory buffer" rationale; it applies unchanged here.
//
// Encrypted at rest via ISecureFileStore, one envelope per line, same
// design as every other queue in this agent -- see ISecureFileStore's
// header for why whole-file encryption doesn't fit an append log, and
// FileEventQueue's header for why a browser-upload event's file
// name/destination-domain details are worth protecting at rest.
//
// Not safe for concurrent use from multiple threads calling Enqueue and
// PeekBatch/RemoveFlushed at the same time without external locking beyond
// what's here -- BrowserUploadDetector only ever touches this from its own
// single background loop plus the UI Automation event handlers it owns,
// which this class's internal lock serializes against each other.
public class BrowserUploadEventQueue
{
    private readonly object _lock = new();

    private readonly string _configDir;
    private readonly ISecureFileStore _store;
    private readonly ILogger<BrowserUploadEventQueue>? _logger;

    // configDir/secureFileStore/logger overrides exist only for unit
    // tests (see EndpointDlp.Agent.Tests) -- default below is unchanged
    // production behavior, same rationale as PolicyStore's constructor.
    public BrowserUploadEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null, ILogger<BrowserUploadEventQueue>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP");
        _store = secureFileStore ?? new DpapiSecureFileStore(new DpapiEncryptionService());
        _logger = logger;
    }

    private string QueuePath => Path.Combine(_configDir, "browser-upload-events-queue.jsonl");

    // User attribution from the browser process's token (monitor_user_activity,
    // manager migration 0058). Null: events carry none.
    public IProcessAttributor? Attributor { get; init; }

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

    // Bounded like the other event queues: past this (the manager
    // unreachable for a long time) new events are refused and logged, so
    // the encrypted file can't grow without limit.
    public const int MaxQueuedEvents = 20_000;

    // Appends one event -- see the header above for what "encrypted at
    // rest" means here. False if the queue is full.
    public bool Enqueue(BrowserUploadEventItem item)
    {
        if (item.UserAttribution is null && Attributor?.Attribute(item.BrowserProcessId) is { } a)
        {
            item = item with { UserAttribution = a.Attribution, UserName = a.UserName, UserSid = a.UserSid, WindowsSessionId = a.SessionId };
        }
        lock (_lock)
        {
            EnsureMigrated();
            if (_store.CountLines(QueuePath) >= MaxQueuedEvents)
            {
                _logger?.LogError("Browser upload event queue is full ({Max} events waiting for the manager); dropping the event for '{File}'.",
                    MaxQueuedEvents, item.SelectedFileName ?? "(unknown)");
                return false;
            }
            var bytes = JsonSerializer.SerializeToUtf8Bytes(item);
            _store.AppendEncryptedLine(QueuePath, bytes);
            return true;
        }
    }

    // Returns up to `maxCount` of the oldest queued events without removing
    // them -- the caller only calls RemoveFlushed after a successful POST,
    // so a failed/interrupted flush leaves everything queued for retry next
    // cycle instead of losing it.
    public List<BrowserUploadEventItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            var result = new List<BrowserUploadEventItem>(maxCount);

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
                    var item = JsonSerializer.Deserialize<BrowserUploadEventItem>(bytes);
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
    // this call, a few events get resent; Phase 1 events carry an event_id
    // the manager stores once (migration 0041), so the resend is ignored --
    // the alternative (removing before the POST is confirmed) risks
    // silently losing events instead, which is worse.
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
