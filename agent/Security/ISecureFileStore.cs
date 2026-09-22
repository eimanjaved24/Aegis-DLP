namespace EndpointDlp.Agent.Security;

// Reusable at-rest storage abstraction sitting on top of
// IEncryptionService: every local file that holds a secret or
// DLP-sensitive payload is written/read through this instead of raw
// File.* calls, so there is exactly one place that owns the encrypted
// envelope format, atomic-write behavior, and plaintext-to-encrypted
// migration. See DpapiSecureFileStore for the implementation and the
// envelope format itself.
//
// Two storage shapes, both needed by existing callers in this agent:
//   - whole-file snapshot storage (config.json holds one JSON object it
//     rewrites wholesale on every Save; policy.json is the same), and
//   - line-oriented append-log storage (the four *-events-queue.jsonl
//     files, each one JSON object per line, appended to continuously and
//     drained in batches).
// A single whole-file envelope per queue file would force every single
// Enqueue call to decrypt, append, and re-encrypt the *entire* queue
// (O(n) per append instead of O(1)), which turns a burst of N file
// events into O(n^2) work. The line-oriented methods below keep the
// original O(1)-append / O(remaining) cost profile FileEventQueue and
// friends already had before encryption -- each line is its own
// self-contained encrypted envelope, so appending one never touches the
// others.
//
// Synchronous, not Task-based: every existing caller (ConfigStore,
// PolicyStore, FileEventQueue, PrintEventQueue, BrowserUploadEventQueue,
// PiiScanEventQueue) is already synchronous, and both DPAPI and File I/O
// underneath this are blocking OS calls either way -- an async surface
// here would only push .Result/await plumbing up into
// FileActivityWatcher, WindowsPrintEnforcer, BrowserUploadDetector,
// Worker, and PolicyWorker for no real concurrency benefit, which is
// exactly the kind of architecture-wide change this feature is scoped
// to avoid (see the "do not redesign the whole agent" ground rule).
public interface ISecureFileStore
{
    // ---- whole-file snapshot storage (config.json / policy.json) ------

    // Encrypts `data` and atomically replaces the file at `path` with
    // it (write-to-temp, flush, then rename over the original -- see
    // DpapiSecureFileStore). If encryption itself fails, `path` is left
    // completely untouched and a SecureStorageException is thrown; the
    // temp file is never renamed over the original unless the full
    // envelope was built and durably written first.
    void WriteEncrypted(string path, byte[] data);

    // Reads and decrypts the file at `path`. Returns null if the file
    // doesn't exist. Throws SecureStorageException if the file exists
    // but isn't valid ciphertext in this store's format (corrupted,
    // truncated, tampered, or produced under a different DPAPI
    // scope/machine) -- never falls back to returning the raw bytes as
    // if they were plaintext.
    byte[]? ReadDecrypted(string path);

    // Cheap format probe: true if `path` exists and its first bytes
    // match this store's magic/version header. Never attempts a
    // decrypt, so this is safe to call speculatively before deciding
    // whether a legacy-plaintext migration is needed.
    bool IsEncrypted(string path);

    // One-shot migration for a legacy (pre-encryption) installation:
    // if `path` exists and is not already in this store's encrypted
    // format, encrypts its current bytes in place (atomic
    // temp-then-replace, same as WriteEncrypted) and returns true. A
    // no-op (returns false) if the file is missing, empty, or already
    // encrypted. The original plaintext bytes are never discarded until
    // the encrypted replacement has been durably written and the atomic
    // rename has succeeded; if encryption fails partway through, `path`
    // is left exactly as it was.
    bool MigratePlaintextFile(string path);

    // ---- line-oriented append-log storage (*-events-queue.jsonl) ------

    // Appends one encrypted, self-contained envelope as a single base64
    // text line to `path` (creating the file/its directory if needed).
    // Not itself wrapped in a temp-file swap -- an append cut off
    // mid-write by a crash can leave a truncated last line. The next
    // append starts a fresh line rather than fusing onto that fragment,
    // and ReadDecryptedLines quarantines the fragment rather than
    // treating it as fatal -- the same crash-safety trade-off
    // FileEventQueue's plaintext .AppendAllText already made before this
    // feature existed.
    void AppendEncryptedLine(string path, byte[] lineData);

    // Reads and decrypts up to `maxLines` lines from the start of `path`,
    // in file order, stopping early (no DPAPI calls past the batch).
    // Returns an empty list if the file doesn't exist.
    //
    // A corrupt/undecryptable/non-base64 line is never returned and never
    // fails the read. It is moved out of `path` into "<path>.quarantine"
    // (appended as-is, still ciphertext) before this returns, so the
    // returned lines are always exactly the first N raw lines of `path`
    // -- which is what makes a follow-up RemoveLines(path, N) drop
    // precisely the lines that were returned (no duplicate re-sends, no
    // unrecorded deletion of the unreadable line), and what stops an
    // unreadable head-of-queue from blocking it forever.
    List<byte[]> ReadDecryptedLines(string path, int maxLines = int.MaxValue);

    // Removes the first `count` (non-blank) lines from `path`, leaving
    // every remaining line exactly as it already was on disk -- still
    // encrypted, never decrypted and re-encrypted, so this costs no
    // DPAPI calls at all. Atomic temp-file-then-replace, or a delete if
    // nothing remains; a no-op if `path` doesn't exist or `count <= 0`.
    // This is the encrypted-queue equivalent of the original
    // `File.ReadLines(path).Skip(count)` + temp-file rewrite every
    // *EventQueue.RemoveFlushed already did.
    void RemoveLines(string path, int count);

    // Number of non-blank lines in `path`, without decrypting any of
    // them -- same cost profile as the original
    // `File.ReadLines(path).Count(...)`.
    int CountLines(string path);

    // True if `path` exists, has at least one non-blank line, and no line
    // is still legacy plaintext (a JSON object).
    bool IsLineFileEncrypted(string path);

    // One-shot migration for a legacy plaintext JSONL queue: rewrites
    // `path` so every legacy plaintext line (a JSON object) becomes its
    // own encrypted envelope line, atomically (temp-then-replace).
    // Already-encrypted lines in a mixed file are carried over unchanged,
    // in order. Returns the number of lines encrypted, or -1 if `path`
    // doesn't exist or has no plaintext lines (no-op). The original
    // plaintext is never removed from disk until the fully-encrypted
    // replacement has been durably written; if encryption fails partway
    // through, `path` is left exactly as it was and the failure
    // propagates as a SecureStorageException rather than silently
    // discarding any queued events.
    int MigratePlaintextLinesFile(string path);
}
