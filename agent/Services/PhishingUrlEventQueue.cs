using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Logging;

namespace EndpointDlp.Agent.Services;

// File-backed FIFO queue at
// %ProgramData%\EndpointDLP\phishing-url-events-queue.jsonl -- same shape
// and same reasoning as BrowserUploadEventQueue/FileEventQueue: kept as its
// own file/class rather than a shared generic queue so a bug in one
// detector's flush loop can't corrupt or block another's backlog.
//
// Encrypted at rest via ISecureFileStore, one envelope per line, same
// design as every other queue in this agent (see ISecureFileStore's header
// for why whole-file encryption doesn't fit an append log). A queued
// phishing event carries the full URL the user had open -- effectively
// browsing history, and URLs routinely embed session tokens, email
// addresses or document IDs in their query strings -- so it must never sit
// in plaintext in this directory, which install.ps1 leaves readable by
// every local user. There is no plaintext fallback: if encryption fails,
// Enqueue throws and nothing is written. A queue file left in plaintext by
// an earlier (pre-encryption) build of this detector is migrated in place
// on first use -- see EnsureMigrated.
//
// Not safe for concurrent use from multiple threads without external
// locking beyond what's here -- PhishingUrlDetector only ever touches this
// from its own single background loop, which this class's internal lock
// serializes against itself.
public class PhishingUrlEventQueue
{
    private readonly object _lock = new();

    private readonly string _configDir;
    private readonly ISecureFileStore _store;
    private readonly ILogger<PhishingUrlEventQueue>? _logger;

    // configDir/secureFileStore/logger overrides exist only for unit
    // tests (see EndpointDlp.Agent.Tests) -- default below is unchanged
    // production behavior, same rationale as PolicyStore's constructor;
    // DI supplies the real ISecureFileStore (see Program.cs).
    public PhishingUrlEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null, ILogger<PhishingUrlEventQueue>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP");
        _store = secureFileStore ?? new DpapiSecureFileStore(new DpapiEncryptionService());
        _logger = logger;
    }

    private string QueuePath => Path.Combine(_configDir, "phishing-url-events-queue.jsonl");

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

    // User attribution from the browser process's token (monitor_user_activity,
    // manager migration 0058). Browser URL events only -- an email event has
    // no browser process and stays unattributed. Null: events carry none.
    public IProcessAttributor? Attributor { get; init; }

    public void Enqueue(PhishingUrlEventItem item)
    {
        if (item.UserAttribution is null && item.BrowserProcessId is > 0 && Attributor?.Attribute(item.BrowserProcessId.Value) is { } a)
        {
            item = item with { UserAttribution = a.Attribution, UserName = a.UserName, UserSid = a.UserSid, WindowsSessionId = a.SessionId };
        }
        lock (_lock)
        {
            EnsureMigrated();
            var bytes = JsonSerializer.SerializeToUtf8Bytes(item);
            // No plaintext fallback: AppendEncryptedLine throws rather
            // than appending anything if encryption fails.
            _store.AppendEncryptedLine(QueuePath, bytes);
        }
    }

    // Returns up to `maxCount` of the oldest queued events without removing
    // them -- the caller only calls RemoveFlushed after a successful POST,
    // so a failed/interrupted flush leaves everything queued for retry next
    // cycle instead of losing it.
    public List<PhishingUrlEventItem> PeekBatch(int maxCount) => PeekBatch(maxCount, out _, out _);

    // linesThrough[i] = how many queue lines the first i+1 events span. A
    // line that decrypts but isn't a valid event is skipped in the batch but
    // still occupies a line, so the flusher removes linesThrough[sent - 1]
    // lines, not `sent` -- otherwise the last event sent would stay queued
    // and be uploaded twice (and an all-unreadable head would never drain).
    // linesRead: every line this peek covered, readable or not.
    public List<PhishingUrlEventItem> PeekBatch(int maxCount, out List<int> linesThrough, out int linesRead)
    {
        lock (_lock)
        {
            var result = new List<PhishingUrlEventItem>(maxCount);
            linesThrough = new List<int>(maxCount);
            linesRead = 0;
            var lines = 0;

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
                if (lines >= maxCount)
                {
                    break;
                }
                lines++;

                try
                {
                    var item = JsonSerializer.Deserialize<PhishingUrlEventItem>(bytes);
                    if (item is not null)
                    {
                        result.Add(item);
                        linesThrough.Add(lines);
                    }
                }
                catch (JsonException)
                {
                    // A single corrupt line shouldn't poison the whole
                    // queue -- skip it and keep reading, same as
                    // FileEventQueue.
                }
            }

            linesRead = lines;
            return result;
        }
    }

    // Drops the first `count` lines from the queue file -- called only
    // after those events were successfully accepted by the manager.
    // ISecureFileStore.RemoveLines rewrites via temp-file-then-replace, so
    // a crash mid-write can't leave the queue file half-written; worst case
    // on a crash between POST success and this call, a few events get
    // resent -- and the manager skips them by event_id (migration 0035), so
    // no duplicate row or incident results. The alternative (removing
    // before the POST is confirmed) risks silently losing events instead.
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
