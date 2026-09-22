using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Extensions.Logging;

namespace EndpointDlp.Agent.Security;

// ISecureFileStore implementation over IEncryptionService (DPAPI). Owns
// the on-disk encrypted envelope format and every atomic-write/migration
// rule described on the interface; see that file for the full contract.
//
// --- Envelope format ---------------------------------------------------
// Every encrypted blob this class produces -- whether it's the entire
// contents of config.json/policy.json, or one base64 line inside a
// *-events-queue.jsonl file -- has the same small versioned header, so
// "is this ours" is a cheap byte check rather than a decrypt attempt:
//
//     offset  size  field
//     0       8     magic = ASCII "AEGISENC"
//     8       1     format version (currently 1)
//     9       4     payload length, little-endian int32
//     13      N     DPAPI-protected payload (ProtectedData.Protect output)
//
// The header carries no secret material -- magic/version/length are all
// public, fixed, or derivable from the ciphertext's own ordinary length.
// A future format change increments the version byte; this class only
// ever recognizes version 1, so an old build simply treats a newer-
// version file as "not our format" (IsEncrypted returns false, a real
// read throws SecureStorageException) rather than misinterpreting it.
[SupportedOSPlatform("windows")]
public class DpapiSecureFileStore : ISecureFileStore
{
    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("AEGISENC");
    private const byte FormatVersion = 1;
    private const int HeaderPrefixLength = 9; // magic + version, enough for a cheap "is this ours" probe
    private const int HeaderLength = HeaderPrefixLength + 4; // + 4-byte payload length

    private readonly IEncryptionService _encryption;
    private readonly ILogger<DpapiSecureFileStore>? _logger;

    // Per-full-path lock objects -- concurrent callers touching two
    // different files never block each other; callers touching the same
    // file are serialized. A ConcurrentDictionary of lightweight lock
    // objects is more than enough for this agent's small, fixed set of
    // distinct paths (config.json, policy.json, four queue files).
    // Deliberately NOT a single global lock around all storage -- see
    // ISecureFileStore's header and the encryption spec's "lock only the
    // affected file/resource" rule.
    private static readonly ConcurrentDictionary<string, object> FileLocks =
        new(StringComparer.OrdinalIgnoreCase);

    public DpapiSecureFileStore(IEncryptionService encryption, ILogger<DpapiSecureFileStore>? logger = null)
    {
        _encryption = encryption;
        _logger = logger;
    }

    private static object LockFor(string path) =>
        FileLocks.GetOrAdd(Path.GetFullPath(path), static _ => new object());

    // Deletes any leftover "*.tmp" files under `directory` -- startup
    // hygiene for a crash that landed between writing a temp file and
    // the atomic rename that replaces the real file with it. Always
    // safe: every write path below only ever touches the real file via
    // that rename, so an orphaned temp file never represents data that
    // isn't also either still safely present in the original file, or
    // was never confirmed written at all.
    public static void CleanupStaleTempFiles(string directory)
    {
        if (!Directory.Exists(directory))
        {
            return;
        }

        foreach (var tempFile in Directory.EnumerateFiles(directory, "*.tmp"))
        {
            try
            {
                File.Delete(tempFile);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Best-effort cleanup only -- not worth failing agent
                // startup over a leftover temp file another process
                // still has open.
            }
        }
    }

    // ---- envelope framing -------------------------------------------

    private byte[] BuildEnvelope(byte[] plaintext)
    {
        var protectedPayload = _encryption.Protect(plaintext);

        var envelope = new byte[HeaderLength + protectedPayload.Length];
        Buffer.BlockCopy(Magic, 0, envelope, 0, Magic.Length);
        envelope[Magic.Length] = FormatVersion;
        BitConverter.GetBytes(protectedPayload.Length).CopyTo(envelope, HeaderPrefixLength);
        Buffer.BlockCopy(protectedPayload, 0, envelope, HeaderLength, protectedPayload.Length);
        return envelope;
    }

    // Cheap header-only probe -- magic + version, nothing else. Used by
    // IsEncrypted/IsLineFileEncrypted so "is this ours" never requires a
    // full read or a decrypt attempt.
    private static bool HasValidHeaderPrefix(ReadOnlySpan<byte> data) =>
        data.Length >= HeaderPrefixLength
        && data[..Magic.Length].SequenceEqual(Magic)
        && data[Magic.Length] == FormatVersion;

    // Full parse, used when actually reading a payload back out. Unlike
    // HasValidHeaderPrefix, this also checks the declared payload length
    // against the envelope's actual length, so a truncated/corrupted
    // envelope is rejected here rather than handed to DPAPI with a
    // wrong slice.
    private static bool TryParsePayload(byte[] envelope, out byte[] payload)
    {
        payload = Array.Empty<byte>();
        if (envelope.Length < HeaderLength || !HasValidHeaderPrefix(envelope))
        {
            return false;
        }

        var payloadLength = BitConverter.ToInt32(envelope, HeaderPrefixLength);
        if (payloadLength < 0 || envelope.Length != HeaderLength + payloadLength)
        {
            return false;
        }

        payload = new byte[payloadLength];
        Buffer.BlockCopy(envelope, HeaderLength, payload, 0, payloadLength);
        return true;
    }

    // ---- whole-file API ------------------------------------------------

    public void WriteEncrypted(string path, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        lock (LockFor(path))
        {
            // BuildEnvelope (and the Protect() call inside it) runs
            // entirely before anything touches disk -- an encryption
            // failure here throws and leaves `path` completely
            // untouched, satisfying "no plaintext fallback, ever" and
            // "preserve original data on failure" together.
            var envelope = BuildEnvelope(data);
            AtomicFile.WriteAllBytes(path, envelope);
        }
    }

    public byte[]? ReadDecrypted(string path)
    {
        lock (LockFor(path))
        {
            if (!File.Exists(path))
            {
                return null;
            }

            var envelope = File.ReadAllBytes(path);
            if (!TryParsePayload(envelope, out var protectedPayload))
            {
                _logger?.LogError("Refusing to read {Path}: not a recognizable Aegis-DLP encrypted file.", path);
                throw new SecureStorageException("Failed to decrypt protected local storage.");
            }

            try
            {
                return _encryption.Unprotect(protectedPayload);
            }
            catch (SecureStorageException)
            {
                _logger?.LogError("Failed to decrypt protected local storage at {Path}.", path);
                throw;
            }
        }
    }

    public bool IsEncrypted(string path)
    {
        lock (LockFor(path))
        {
            if (!File.Exists(path))
            {
                return false;
            }

            try
            {
                using var fs = File.OpenRead(path);
                if (fs.Length < HeaderPrefixLength)
                {
                    return false;
                }

                var header = new byte[HeaderPrefixLength];
                var read = fs.Read(header, 0, header.Length);
                return read == header.Length && HasValidHeaderPrefix(header);
            }
            catch (IOException)
            {
                return false;
            }
        }
    }

    public bool MigratePlaintextFile(string path)
    {
        lock (LockFor(path))
        {
            if (!File.Exists(path) || IsEncrypted(path))
            {
                return false;
            }

            byte[] plaintext;
            try
            {
                plaintext = File.ReadAllBytes(path);
            }
            catch (IOException ex)
            {
                _logger?.LogError(ex, "Failed to read {Path} for encryption migration; leaving it as plaintext for now.", path);
                return false;
            }

            if (plaintext.Length == 0)
            {
                return false;
            }

            // Same ordering as WriteEncrypted: the envelope is fully
            // built (encryption succeeds) before the original file is
            // touched. If Protect() throws here, `path` still contains
            // its original plaintext bytes, untouched -- migration
            // simply didn't happen this time and will be retried on the
            // next call.
            var envelope = BuildEnvelope(plaintext);
            AtomicFile.WriteAllBytes(path, envelope);
            return true;
        }
    }

    // ---- line-oriented API ---------------------------------------------
    //
    // Line classification, used by every method below. A non-blank line
    // in a queue file is exactly one of:
    //   * an encrypted line -- base64 of a complete envelope;
    //   * a legacy plaintext line -- a JSON object, i.e. starts with '{'.
    //     Base64's alphabet has no '{', so this can never be confused
    //     with an encrypted line, and it is cheap to check (no decode);
    //   * garbage -- anything else, realistically a last line truncated
    //     by a crash mid-append. Never "migrated" (encrypting garbage
    //     would only turn it into undecodable-JSON garbage), just
    //     quarantined on the next read -- see ReadDecryptedLines.

    private static bool IsLegacyPlaintextLine(string line) =>
        line.AsSpan().TrimStart().StartsWith("{", StringComparison.Ordinal);

    private bool TryDecryptLine(string line, out byte[] plaintext)
    {
        plaintext = Array.Empty<byte>();

        byte[] envelope;
        try
        {
            envelope = Convert.FromBase64String(line.Trim());
        }
        catch (FormatException)
        {
            return false;
        }

        if (!TryParsePayload(envelope, out var protectedPayload))
        {
            return false;
        }

        try
        {
            plaintext = _encryption.Unprotect(protectedPayload);
            return true;
        }
        catch (SecureStorageException)
        {
            return false;
        }
    }

    public void AppendEncryptedLine(string path, byte[] lineData)
    {
        ArgumentNullException.ThrowIfNull(lineData);
        lock (LockFor(path))
        {
            var directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            // Built before the file is opened: an encryption failure
            // throws here with nothing appended -- no plaintext fallback.
            var envelope = BuildEnvelope(lineData);
            var line = Encoding.ASCII.GetBytes(Convert.ToBase64String(envelope) + Environment.NewLine);

            using var fs = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);

            // If a previous append was cut off by a crash, the file ends
            // mid-line; appending straight onto it would fuse this
            // (perfectly good) event onto that truncated fragment and
            // lose both. Starting a fresh line first confines the damage
            // to the fragment alone, which ReadDecryptedLines quarantines.
            var needsLeadingNewline = false;
            if (fs.Length > 0)
            {
                fs.Seek(-1, SeekOrigin.End);
                needsLeadingNewline = fs.ReadByte() != '\n';
            }

            fs.Seek(0, SeekOrigin.End);
            if (needsLeadingNewline)
            {
                fs.Write(Encoding.ASCII.GetBytes(Environment.NewLine));
            }
            fs.Write(line);
        }
    }

    public List<byte[]> ReadDecryptedLines(string path, int maxLines = int.MaxValue)
    {
        lock (LockFor(path))
        {
            var result = ReadDecryptedLinesCore(path, maxLines, out var sawUnreadable);
            if (!sawUnreadable)
            {
                return result;
            }

            // Callers pair this with RemoveLines(path, result.Count) once
            // the batch is uploaded, which counts *raw* lines. If an
            // unreadable line were merely skipped here, that count would
            // be off by one per bad line -- re-sending already-uploaded
            // events, and deleting the unreadable line with no record --
            // and a queue whose head was entirely unreadable (e.g. after
            // a DPAPI key change) would never drain at all. So unreadable lines are moved out of
            // the queue into a side file, kept exactly as they were on
            // disk (still ciphertext, never decrypted or logged), and the
            // read is redone once against the cleaned queue. (Once, not
            // recursively: if DPAPI is flapping, a line can pass the
            // quarantine pass and fail the re-read; that line is then
            // just left out of this batch and quarantined next time.)
            QuarantineUnreadableLines(path);
            return ReadDecryptedLinesCore(path, maxLines, out _);
        }
    }

    // Lazy: stops reading (and calling DPAPI) once maxLines lines have
    // been decrypted, so a large offline backlog costs O(batch) per
    // flush, not O(queue). Caller holds the path lock.
    private List<byte[]> ReadDecryptedLinesCore(string path, int maxLines, out bool sawUnreadable)
    {
        sawUnreadable = false;
        var result = new List<byte[]>();
        if (!File.Exists(path) || maxLines <= 0)
        {
            return result;
        }

        foreach (var rawLine in File.ReadLines(path))
        {
            if (result.Count >= maxLines)
            {
                break;
            }
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                continue;
            }

            if (TryDecryptLine(rawLine, out var plaintext))
            {
                result.Add(plaintext);
            }
            else
            {
                sawUnreadable = true;
            }
        }

        return result;
    }

    // Moves every non-blank line that doesn't decrypt into
    // "<path>.quarantine" (appended, never overwritten) and atomically
    // rewrites `path` with the rest. Caller holds the path lock.
    private void QuarantineUnreadableLines(string path)
    {
        var keep = new List<string>();
        var quarantined = new List<string>();

        foreach (var rawLine in File.ReadLines(path))
        {
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                continue;
            }

            if (TryDecryptLine(rawLine, out _))
            {
                keep.Add(rawLine);
            }
            else
            {
                quarantined.Add(rawLine);
            }
        }

        if (quarantined.Count == 0)
        {
            return;
        }

        // Quarantine file first, then the queue rewrite: a crash between
        // the two duplicates the bad lines (harmless, they're re-found
        // and re-quarantined next read) rather than losing them.
        File.AppendAllLines(path + ".quarantine", quarantined);
        WriteLinesAtomic(path, keep);

        _logger?.LogWarning(
            "Moved {Count} unreadable line(s) out of {Path} into {QuarantinePath}; they could not be decrypted and were preserved as-is.",
            quarantined.Count, path, path + ".quarantine");
    }

    // Atomically replaces `path` with `lines`, or deletes it if there are
    // none. Caller holds the path lock.
    private static void WriteLinesAtomic(string path, List<string> lines)
    {
        if (lines.Count == 0)
        {
            File.Delete(path);
            return;
        }

        var sb = new StringBuilder();
        foreach (var line in lines)
        {
            sb.Append(line).Append(Environment.NewLine);
        }
        AtomicFile.WriteAllBytes(path, Encoding.UTF8.GetBytes(sb.ToString()));
    }

    public void RemoveLines(string path, int count)
    {
        lock (LockFor(path))
        {
            if (count <= 0 || !File.Exists(path))
            {
                return;
            }

            // Lines are kept exactly as they already are on disk (still
            // base64-encoded ciphertext) -- no decrypt/re-encrypt round
            // trip, so this costs zero DPAPI calls regardless of queue
            // size.
            var remaining = File.ReadLines(path)
                .Where(line => !string.IsNullOrWhiteSpace(line))
                .Skip(count)
                .ToList();

            WriteLinesAtomic(path, remaining);
        }
    }

    public int CountLines(string path)
    {
        lock (LockFor(path))
        {
            if (!File.Exists(path))
            {
                return 0;
            }

            return File.ReadLines(path).Count(line => !string.IsNullOrWhiteSpace(line));
        }
    }

    public bool IsLineFileEncrypted(string path)
    {
        lock (LockFor(path))
        {
            if (!File.Exists(path))
            {
                return false;
            }

            // Every line must be checked, not just the first: a file can
            // be mixed if an encrypted append landed while a migration
            // attempt of the older plaintext content was still failing.
            var sawEncryptedLine = false;
            foreach (var line in File.ReadLines(path))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }
                if (IsLegacyPlaintextLine(line))
                {
                    return false;
                }
                sawEncryptedLine = true;
            }

            return sawEncryptedLine; // empty/whitespace-only file: nothing to call "encrypted"
        }
    }

    public int MigratePlaintextLinesFile(string path)
    {
        lock (LockFor(path))
        {
            if (!File.Exists(path))
            {
                return -1;
            }

            List<string> lines;
            try
            {
                lines = File.ReadAllLines(path)
                    .Where(line => !string.IsNullOrWhiteSpace(line))
                    .ToList();
            }
            catch (IOException ex)
            {
                _logger?.LogError(ex, "Failed to read {Path} for encryption migration; leaving it as plaintext for now.", path);
                return -1;
            }

            if (!lines.Any(IsLegacyPlaintextLine))
            {
                return -1;
            }

            // The entire replacement is built in memory first -- if
            // Protect() throws partway through (e.g. DPAPI becomes
            // unavailable mid-loop), nothing has been written to `path`
            // yet, so the original queue is preserved exactly as-is and
            // no queued event is lost. The exception propagates to the
            // caller rather than being swallowed here, matching "log the
            // failure, don't silently discard events" -- callers (the
            // *EventQueue classes) log and retry on the next call rather
            // than treating this as fatal.
            //
            // Only legacy plaintext lines are encrypted; lines that are
            // already encrypted (a mixed file) or garbage are carried
            // over byte-for-byte, in their original order.
            var migrated = 0;
            var output = new List<string>(lines.Count);
            foreach (var line in lines)
            {
                if (IsLegacyPlaintextLine(line))
                {
                    output.Add(Convert.ToBase64String(BuildEnvelope(Encoding.UTF8.GetBytes(line.Trim()))));
                    migrated++;
                }
                else
                {
                    output.Add(line);
                }
            }

            WriteLinesAtomic(path, output); // only now does the plaintext actually disappear

            _logger?.LogInformation("Migrated {Count} queued line(s) in {Path} from plaintext to encrypted storage.", migrated, path);
            return migrated;
        }
    }
}
