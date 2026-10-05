using System.Buffers;
using System.Security.Cryptography;

namespace EndpointDlp.Agent.Services;

// SHA-256 of a file's actual BYTES, for file_events.file_hash -- 64
// lowercase hex characters. Not to be confused with
// FileActivityWatcher.ComputePiiScanFingerprint, which fingerprints decoded
// TEXT only to de-duplicate PII scans and is never sent anywhere.
//
// Streams the file through IncrementalHash in fixed-size chunks from a
// pooled buffer, so memory use is constant regardless of file size -- the
// file is never loaded whole.
//
// Never throws, and never returns a partial or guessed hash: every failure
// is a null hash plus a short reason (no file content, ever):
//   * gone, locked by another process, access denied, not a regular file;
//   * larger than the caller's limit (the whole file is hashed or nothing);
//   * changed while being read. The file is opened allowing other readers
//     and writers (so a document an editor merely holds open can still be
//     hashed), which also means nothing stops a writer mid-read. Length and
//     last-write time are compared before and after, and bytes read must
//     equal the starting length; any difference -> null. That catches
//     appends, truncation and timestamped writes, but an in-place overwrite
//     that keeps both the same length and the same last-write time during
//     the read window cannot be detected -- so this is a best-effort
//     consistency check, not an atomic snapshot.
internal static class FileContentHasher
{
    // SkipCode: the same reason as a fixed code for file_events.hash_skip_reason
    // (migration 0032) -- one of HashSkipCodes; null when hashed.
    internal readonly record struct Result(string? Sha256Hex, string? SkipReason, string? SkipCode = null);

    internal const int ChunkSize = 81920;

    public static Result TryHashFile(string path, long maxBytes)
    {
        if (maxBytes <= 0)
        {
            return new Result(null, "file hashing is disabled", HashSkipCodes.Disabled);
        }

        try
        {
            // bufferSize 0: no FileStream-level buffer on top of ours.
            using var stream = new FileStream(
                path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 0, FileOptions.SequentialScan);
            var handle = stream.SafeFileHandle;

            var lengthBefore = RandomAccess.GetLength(handle);
            if (lengthBefore > maxBytes)
            {
                return new Result(null, $"file is {lengthBefore} bytes, over the {maxBytes}-byte hashing limit", HashSkipCodes.TooLarge);
            }
            var writtenBefore = File.GetLastWriteTimeUtc(handle);

            var hex = HashStream(stream, out var bytesRead);

            if (bytesRead != lengthBefore
                || RandomAccess.GetLength(handle) != lengthBefore
                || File.GetLastWriteTimeUtc(handle) != writtenBefore)
            {
                return new Result(null, "file changed while it was being hashed", HashSkipCodes.ChangedWhileHashing);
            }
            return new Result(hex, null);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return new Result(null, "file no longer exists", HashSkipCodes.Gone);
        }
        catch (UnauthorizedAccessException)
        {
            // Also what opening a directory as a file throws.
            return new Result(null, "access denied, or not a regular file", HashSkipCodes.AccessDenied);
        }
        catch (IOException)
        {
            return new Result(null, "file could not be read (locked by another process or unavailable)", HashSkipCodes.Locked);
        }
        catch (Exception ex)
        {
            return new Result(null, $"file could not be hashed ({ex.GetType().Name})", HashSkipCodes.Error);
        }
    }

    // Constant memory: one pooled ChunkSize buffer, whatever the stream length.
    internal static string HashStream(Stream stream, out long bytesRead)
    {
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = ArrayPool<byte>.Shared.Rent(ChunkSize);
        try
        {
            long total = 0;
            int read;
            while ((read = stream.Read(buffer, 0, ChunkSize)) > 0)
            {
                sha256.AppendData(buffer, 0, read);
                total += read;
            }
            bytesRead = total;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
        return Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant();
    }
}

// Why a file event carries no hash -- the values of file_events.
// hash_skip_reason (migration 0032; the manager validates against the same
// set). Observability only: it never changes what is hashed.
internal static class HashSkipCodes
{
    public const string Gone = "gone";
    public const string TooLarge = "too_large";
    public const string Locked = "locked";
    public const string AccessDenied = "access_denied";
    public const string ChangedWhileHashing = "changed_while_hashing";
    public const string Disabled = "disabled";
    public const string Error = "error";
}
