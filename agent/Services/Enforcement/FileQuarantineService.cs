using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;

namespace EndpointDlp.Agent.Services.Enforcement;

// Reversible file quarantine.
//
//   <root>\items\<id>.bin   the file's bytes (never executed, never opened by the agent otherwise)
//   <root>\meta\<id>.json   recovery metadata, kept apart from the content
//
// The root is ACL'd to SYSTEM and Administrators only (inheritance removed),
// so an ordinary user cannot open quarantined content.
//
// Quarantine, in order (nothing is deleted until a verified copy exists):
//   1. Validate: absolute local path, not a protected location, no reparse
//      point on the file or any parent directory, size within the limit.
//   2. Open the file with an exclusive share mode and DELETE access, without
//      following a reparse point; confirm the handle's final path equals the
//      requested one (catches a junction swapped in after step 1).
//   3. Copy through that handle into items\<id>.bin (CreateNew: never
//      overwrites), hashing as it goes; write metadata (state "copied").
//   4. Re-read the copy and compare SHA-256.
//   5. Mark the ORIGINAL handle delete-on-close (same handle: no path race),
//      close it, confirm the original is gone; metadata state "quarantined".
//   Any failure before 5 removes the copy and leaves the original untouched.
//
// Restore writes the content back to its original path only when nothing
// exists there (CreateNew), verifies the hash, then removes the quarantined
// copy. Interrupted operations are reconciled by RecoverInterrupted().
public sealed record QuarantineRecord
{
    public required string Id { get; init; }
    public required string OriginalPath { get; init; }
    public required string BlobName { get; init; }
    public required string Sha256 { get; init; }
    public required long Size { get; init; }
    public DateTimeOffset? CreatedUtc { get; init; }
    public DateTimeOffset? LastWriteUtc { get; init; }
    public int Attributes { get; init; }
    public required DateTimeOffset QuarantinedAt { get; init; }
    public required string State { get; init; }
    public string? RequestId { get; init; }
    public string? DecisionId { get; init; }
    public string? PolicyId { get; init; }
    public int? PolicyVersion { get; init; }
    public string? RemoteCommandId { get; init; }
    public string? EndpointId { get; init; }
    public string? UserSid { get; init; }
    public DateTimeOffset? RestoredAt { get; init; }
    public string? Note { get; init; }
}

public static class QuarantineStates
{
    public const string Copying = "copying";
    public const string Copied = "copied";
    public const string Quarantined = "quarantined";
    public const string RolledBack = "rolled_back";
    public const string Restoring = "restoring";
    public const string Restored = "restored";
    public const string Lost = "lost";
}

public sealed record QuarantineOutcome(bool Ok, string Code, string Explanation, QuarantineRecord? Record = null, bool Attempted = false, bool Verified = false);

[SupportedOSPlatform("windows")]
public sealed class FileQuarantineService
{
    public const long DefaultMaxBytes = 512L * 1024 * 1024;

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true,
    };

    private readonly string _root;
    private readonly IReadOnlyList<string> _protectedRoots;
    private readonly long _maxBytes;
    private readonly bool _restrictAcl;
    private readonly Func<DateTimeOffset> _clock;
    private readonly ILogger _logger;
    private readonly object _lock = new();

    public FileQuarantineService(string? root = null, IEnumerable<string>? extraProtectedRoots = null, long? maxBytes = null,
        bool restrictAcl = true, Func<DateTimeOffset>? clock = null, ILogger<FileQuarantineService>? logger = null)
    {
        _root = Path.GetFullPath(root ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP", "quarantine"));
        _maxBytes = maxBytes ?? DefaultMaxBytes;
        _restrictAcl = restrictAcl;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _logger = logger ?? (ILogger)NullLogger.Instance;
        _protectedRoots = DefaultProtectedRoots().Concat(extraProtectedRoots ?? Array.Empty<string>()).Append(_root)
            .Where(p => !string.IsNullOrWhiteSpace(p)).Select(Normalize).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public string Root => _root;
    private string ItemsDir => Path.Combine(_root, "items");
    private string MetaDir => Path.Combine(_root, "meta");

    public static IEnumerable<string> DefaultProtectedRoots()
    {
        string Env(Environment.SpecialFolder f) => Environment.GetFolderPath(f);
        var programData = Env(Environment.SpecialFolder.CommonApplicationData);
        yield return Env(Environment.SpecialFolder.Windows);
        yield return Env(Environment.SpecialFolder.ProgramFiles);
        yield return Env(Environment.SpecialFolder.ProgramFilesX86);
        yield return Path.Combine(programData, "EndpointDLP");
        yield return Path.Combine(programData, "Microsoft");
        yield return AppContext.BaseDirectory;
        var systemDrive = Environment.GetEnvironmentVariable("SystemDrive");
        if (!string.IsNullOrEmpty(systemDrive))
        {
            yield return Path.Combine(systemDrive + "\\", "Recovery");
            yield return Path.Combine(systemDrive + "\\", "System Volume Information");
            yield return Path.Combine(systemDrive + "\\", "$Recycle.Bin");
        }
    }

    // Returns null when the path may be quarantined, else a reason code.
    public string? CheckPath(string path, out string full)
    {
        full = "";
        if (string.IsNullOrWhiteSpace(path) || path.Length > 1024 || path.Contains('\0')) return "invalid_path";
        if (!Path.IsPathFullyQualified(path)) return "path_not_absolute";
        if (path.StartsWith(@"\\", StringComparison.Ordinal)) return "path_not_local"; // UNC and \\?\ device paths
        if (path.Contains(':', StringComparison.Ordinal) && path.IndexOf(':', 2) >= 0) return "invalid_path"; // alternate data streams
        full = Normalize(path);
        if (!string.Equals(full, Normalize(Path.GetFullPath(path)), StringComparison.OrdinalIgnoreCase)) return "invalid_path";
        if (path.Split('\\', '/').Any(seg => seg is ".." or ".")) return "path_traversal";
        foreach (var root in _protectedRoots)
            if (IsUnder(full, root)) return "protected_location";
        return null;
    }

    public QuarantineOutcome Quarantine(string path, EnforcementRequest? request = null, bool dryRun = false)
    {
        var reason = CheckPath(path, out var full);
        if (reason is not null) return new(false, reason, Explain(reason));
        FileInfo info;
        try
        {
            info = new FileInfo(full);
            if (!info.Exists) return new(false, "file_not_found", "No file exists at that path.");
            if (info.Attributes.HasFlag(FileAttributes.ReparsePoint)) return new(false, "reparse_point", "The path is a link or reparse point; it is not followed.");
            if (info.Attributes.HasFlag(FileAttributes.System)) return new(false, "protected_file", "System files are never quarantined.");
            if (HasReparseAncestor(info.Directory)) return new(false, "reparse_point", "A parent folder is a link or junction; it is not followed.");
            if (info.Length > _maxBytes) return new(false, "file_too_large", $"The file is larger than the {_maxBytes / (1024 * 1024)} MB quarantine limit.");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            return new(false, "access_denied", "The file's details could not be read: " + ex.GetType().Name);
        }
        if (dryRun) return new(true, "dry_run_ok", "Dry run: the file can be quarantined; nothing was changed.");

        lock (_lock)
        {
            EnsureStore();
            var id = Guid.NewGuid().ToString("N");
            var blob = Path.Combine(ItemsDir, id + ".bin");
            SafeFileHandle handle;
            try
            {
                handle = OpenExclusive(full);
            }
            catch (Win32Exception ex)
            {
                return ex.NativeErrorCode switch
                {
                    ERROR_SHARING_VIOLATION or ERROR_LOCK_VIOLATION => new(false, "file_locked", "The file is open in another program; it was left in place.", Attempted: true),
                    ERROR_ACCESS_DENIED => new(false, "access_denied", "Access to the file was denied; it was left in place.", Attempted: true),
                    _ => new(false, "open_failed", $"The file could not be opened (Windows error {ex.NativeErrorCode}); it was left in place.", Attempted: true),
                };
            }

            using (handle)
            {
                var finalPath = FinalPathOf(handle);
                if (finalPath is null || !string.Equals(Normalize(finalPath), full, StringComparison.OrdinalIgnoreCase))
                    return new(false, "path_changed", "The path resolved somewhere else when opened (link or junction); nothing was changed.", Attempted: true);

                var record = new QuarantineRecord
                {
                    Id = id, OriginalPath = full, BlobName = id + ".bin", Sha256 = "", Size = info.Length,
                    CreatedUtc = info.CreationTimeUtc, LastWriteUtc = info.LastWriteTimeUtc, Attributes = (int)info.Attributes,
                    QuarantinedAt = _clock(), State = QuarantineStates.Copying,
                    RequestId = request?.RequestId, DecisionId = request?.Policy.DecisionId, PolicyId = request?.Policy.PolicyId,
                    PolicyVersion = request?.Policy.PolicyVersion, RemoteCommandId = request?.Authorization?.RemoteCommandId,
                    EndpointId = request?.EndpointId, UserSid = request?.UserSid,
                };
                SaveMeta(record);

                string hash;
                try
                {
                    // Read through the handle without wrapping it in a stream
                    // (disposing a stream would close the handle needed below).
                    using var target = new FileStream(blob, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    using var sha = SHA256.Create();
                    var buffer = new byte[81920];
                    long offset = 0;
                    int n;
                    while ((n = RandomAccess.Read(handle, buffer, offset)) > 0)
                    {
                        sha.TransformBlock(buffer, 0, n, null, 0);
                        target.Write(buffer, 0, n);
                        offset += n;
                    }
                    sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                    target.Flush(flushToDisk: true);
                    hash = Convert.ToHexString(sha.Hash!).ToLowerInvariant();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    TryDelete(blob);
                    SaveMeta(record with { State = QuarantineStates.RolledBack, Note = "copy failed" });
                    return new(false, "copy_failed", "Copying the file into quarantine failed; the original was left in place.", Attempted: true);
                }

                record = record with { Sha256 = hash, State = QuarantineStates.Copied };
                SaveMeta(record);
                if (HashFile(blob) != hash)
                {
                    TryDelete(blob);
                    SaveMeta(record with { State = QuarantineStates.RolledBack, Note = "copy did not verify" });
                    return new(false, "copy_unverified", "The quarantined copy did not match the original; the original was left in place.", Attempted: true);
                }

                if (!MarkDeleteOnClose(handle, out var err))
                {
                    TryDelete(blob);
                    SaveMeta(record with { State = QuarantineStates.RolledBack, Note = "original could not be removed" });
                    return new(false, err == ERROR_ACCESS_DENIED ? "access_denied" : "delete_failed",
                        $"The original could not be removed (Windows error {err}); the quarantine was rolled back and the file is unchanged.", Attempted: true);
                }
            }

            var final = Load(id)! with { State = QuarantineStates.Quarantined };
            if (File.Exists(full))
            {
                // Should not happen (delete-on-close on our own exclusive handle).
                SaveMeta(final with { Note = "original still present after close" });
                return new(false, "original_still_present", "The file was copied but the original is still present; review the quarantine item.", final, Attempted: true);
            }
            SaveMeta(final);
            _logger.LogInformation("[QUARANTINE] Quarantined a file as item {Id} ({Size} bytes).", id, final.Size);
            return new(true, "quarantined", "The file was moved into quarantine and verified.", final, Attempted: true, Verified: File.Exists(blob));
        }
    }

    public QuarantineOutcome Restore(string id, bool dryRun = false)
    {
        if (!UserNotificationResult.IsValidId(id)) return new(false, "invalid_item", "Unknown quarantine item.");
        lock (_lock)
        {
            var record = Load(id);
            if (record is null) return new(false, "item_not_found", "No quarantine item with that id.");
            if (record.State != QuarantineStates.Quarantined) return new(false, "item_not_restorable", $"The item is {record.State}, not quarantined.");
            var reason = CheckPath(record.OriginalPath, out var full);
            if (reason is not null) return new(false, reason, "The recorded original path is not allowed: " + Explain(reason));
            var blob = Path.Combine(ItemsDir, record.BlobName);
            if (!File.Exists(blob)) return new(false, "content_missing", "The quarantined content is missing.");
            if (File.Exists(full) || Directory.Exists(full)) return new(false, "destination_exists", "Something already exists at the original path; it is never overwritten.");
            var parent = Path.GetDirectoryName(full)!;
            if (Directory.Exists(parent) && HasReparseAncestor(new DirectoryInfo(parent)))
                return new(false, "reparse_point", "A parent folder of the original path is now a link or junction.");
            if (dryRun) return new(true, "dry_run_ok", "Dry run: the item can be restored; nothing was changed.", record);

            SaveMeta(record with { State = QuarantineStates.Restoring });
            try
            {
                Directory.CreateDirectory(parent);
                using (var src = new FileStream(blob, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var dst = new FileStream(full, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    src.CopyTo(dst);
                    dst.Flush(flushToDisk: true);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                SaveMeta(record);
                return new(false, ex is UnauthorizedAccessException ? "access_denied" : "restore_failed",
                    "Writing the file back failed; it stays in quarantine.", record, Attempted: true);
            }
            if (HashFile(full) != record.Sha256)
            {
                TryDelete(full);
                SaveMeta(record);
                return new(false, "restore_unverified", "The restored file did not match; it stays in quarantine.", record, Attempted: true);
            }
            try
            {
                if (record.CreatedUtc is { } c) File.SetCreationTimeUtc(full, c.UtcDateTime);
                if (record.LastWriteUtc is { } w) File.SetLastWriteTimeUtc(full, w.UtcDateTime);
                File.SetAttributes(full, (FileAttributes)record.Attributes & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.Archive));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Content restored and verified; timestamps are best effort.
            }
            TryDelete(blob);
            var restored = record with { State = QuarantineStates.Restored, RestoredAt = _clock() };
            SaveMeta(restored);
            _logger.LogInformation("[QUARANTINE] Restored item {Id} to its original path.", id);
            return new(true, "restored", "The file was restored to its original path and verified.", restored, Attempted: true, Verified: true);
        }
    }

    public QuarantineRecord? Get(string id) => UserNotificationResult.IsValidId(id) ? Load(id) : null;

    public IReadOnlyList<QuarantineRecord> List()
    {
        if (!Directory.Exists(MetaDir)) return Array.Empty<QuarantineRecord>();
        return Directory.EnumerateFiles(MetaDir, "*.json").Select(f => Load(Path.GetFileNameWithoutExtension(f))).OfType<QuarantineRecord>()
            .OrderByDescending(r => r.QuarantinedAt).ToList();
    }

    // Reconciles operations interrupted by a crash or power loss.
    public int RecoverInterrupted()
    {
        var fixedCount = 0;
        lock (_lock)
        {
            foreach (var r in List().Where(r => r.State is QuarantineStates.Copying or QuarantineStates.Copied or QuarantineStates.Restoring))
            {
                var blob = Path.Combine(ItemsDir, r.BlobName);
                var originalExists = File.Exists(r.OriginalPath);
                var blobOk = File.Exists(blob) && r.Sha256.Length == 64 && HashFile(blob) == r.Sha256;
                QuarantineRecord next;
                if (r.State == QuarantineStates.Restoring)
                {
                    // Restore interrupted: content is still in quarantine.
                    if (originalExists && blobOk && HashFile(r.OriginalPath) == r.Sha256) { TryDelete(blob); next = r with { State = QuarantineStates.Restored, RestoredAt = _clock(), Note = "restore completed during recovery" }; }
                    else next = blobOk ? r with { State = QuarantineStates.Quarantined, Note = "interrupted restore rolled back" } : r with { State = QuarantineStates.Lost, Note = "content missing after an interrupted restore" };
                }
                else if (originalExists)
                {
                    TryDelete(blob);
                    next = r with { State = QuarantineStates.RolledBack, Note = "interrupted before the original was removed" };
                }
                else
                {
                    next = blobOk ? r with { State = QuarantineStates.Quarantined, Note = "completed during recovery" } : r with { State = QuarantineStates.Lost, Note = "original and verified copy both missing" };
                }
                SaveMeta(next);
                fixedCount++;
            }
        }
        return fixedCount;
    }

    private void EnsureStore()
    {
        if (!Directory.Exists(_root))
        {
            if (_restrictAcl)
            {
                var info = new DirectoryInfo(_root);
                info.Create(RestrictedSecurity());
            }
            else Directory.CreateDirectory(_root);
        }
        Directory.CreateDirectory(ItemsDir);
        Directory.CreateDirectory(MetaDir);
    }

    // SYSTEM and Administrators full control, inherited by everything below;
    // no inherited ACEs from the parent (ProgramData grants Users read).
    public static DirectorySecurity RestrictedSecurity()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
        {
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }
        return security;
    }

    private QuarantineRecord? Load(string id)
    {
        try
        {
            var path = Path.Combine(MetaDir, id + ".json");
            return File.Exists(path) ? JsonSerializer.Deserialize<QuarantineRecord>(File.ReadAllBytes(path), Json) : null;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    // Written to a temp file and moved over the old one, so a crash leaves
    // either the old or the new metadata, never half of it.
    private void SaveMeta(QuarantineRecord record)
    {
        var path = Path.Combine(MetaDir, record.Id + ".json");
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(record, Json));
        File.Move(tmp, path, overwrite: true);
    }

    private static string HashFile(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static bool HasReparseAncestor(DirectoryInfo? dir)
    {
        for (var d = dir; d is not null; d = d.Parent)
        {
            if (d.Parent is null) break; // the volume root itself
            if (d.Exists && d.Attributes.HasFlag(FileAttributes.ReparsePoint)) return true;
        }
        return false;
    }

    public static string Normalize(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    private static bool IsUnder(string path, string root) =>
        string.Equals(path, root, StringComparison.OrdinalIgnoreCase)
        || path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static string Explain(string code) => code switch
    {
        "protected_location" => "Files in Windows, program, agent or recovery folders are never quarantined.",
        "path_not_absolute" => "The path must be a full local path.",
        "path_not_local" => "Network and device paths are not supported.",
        "path_traversal" => "The path contains relative segments.",
        _ => "The path is not valid.",
    };

    // --- Win32 ---------------------------------------------------------------

    private const int ERROR_ACCESS_DENIED = 5, ERROR_SHARING_VIOLATION = 32, ERROR_LOCK_VIOLATION = 33;
    private const uint GENERIC_READ = 0x80000000, DELETE = 0x00010000;
    private const uint OPEN_EXISTING = 3, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000, FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000;

    private static SafeFileHandle OpenExclusive(string path)
    {
        var h = CreateFileW(path, GENERIC_READ | DELETE, 0, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, IntPtr.Zero);
        if (h.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            h.Dispose();
            throw new Win32Exception(err);
        }
        return h;
    }

    private static string? FinalPathOf(SafeFileHandle h)
    {
        var buffer = new char[1100];
        var n = GetFinalPathNameByHandleW(h, buffer, (uint)buffer.Length, 0);
        if (n == 0 || n >= buffer.Length) return null;
        var p = new string(buffer, 0, (int)n);
        if (p.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)) return null;
        return p.StartsWith(@"\\?\", StringComparison.Ordinal) ? p[4..] : p;
    }

    private static bool MarkDeleteOnClose(SafeFileHandle h, out int error)
    {
        var info = new FILE_DISPOSITION_INFO { DeleteFile = true };
        if (SetFileInformationByHandle(h, 4 /* FileDispositionInfo */, ref info, (uint)Marshal.SizeOf<FILE_DISPOSITION_INFO>()))
        {
            error = 0;
            return true;
        }
        error = Marshal.GetLastWin32Error();
        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_DISPOSITION_INFO
    {
        [MarshalAs(UnmanagedType.U1)] public bool DeleteFile;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, [Out] char[] buffer, uint size, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle h, int infoClass, ref FILE_DISPOSITION_INFO info, uint size);
}

// quarantine_file / restore_quarantined_file through the engine.
// quarantine_file: TargetId = absolute file path. restore: TargetId = item id.
// Parameter dry_run=true validates without changing anything.
[SupportedOSPlatform("windows")]
public sealed class FileQuarantineAdapter : IEnforcementAdapter
{
    private readonly FileQuarantineService _service;

    public FileQuarantineAdapter(FileQuarantineService service) => _service = service;

    public EnforcementAdapterDescriptor Descriptor { get; } = new(
        "file-quarantine", "1",
        new HashSet<string> { EnforcementActions.QuarantineFile, EnforcementActions.RestoreQuarantinedFile },
        new HashSet<string> { EnforcementTargetTypes.File, EnforcementTargetTypes.QuarantineItem },
        "LocalSystem (read + delete on the file; the quarantine folder is SYSTEM/Administrators only)",
        "Local fixed paths only; no network paths, links, system or program folders; files over the size limit and files open in other programs are refused.",
        Reversible: true,
        VerificationAvailable: true,
        "Exclusive open, hashed copy, verify, delete-on-close through the same handle.",
        "Any failure before the original is removed rolls back the copy; the original is never lost.");

    public Task<AdapterOutcome> ExecuteAsync(EnforcementRequest request, CancellationToken ct)
    {
        var dryRun = request.Parameters.TryGetValue("dry_run", out var d) && d == "true";
        var quarantining = request.Action == EnforcementActions.QuarantineFile;
        if (quarantining != (request.TargetType == EnforcementTargetTypes.File))
            return Task.FromResult(AdapterOutcome.Reject("target_type_mismatch", "quarantine_file targets a file; restore targets a quarantine item."));
        var o = quarantining ? _service.Quarantine(request.TargetId, request, dryRun) : _service.Restore(request.TargetId, dryRun);
        var data = new Dictionary<string, string>();
        if (o.Record is { } r)
        {
            data["quarantine_id"] = r.Id;
            data["sha256"] = r.Sha256;
            data["size"] = r.Size.ToString();
            data["state"] = r.State;
        }
        if (dryRun) data["dry_run"] = "true";
        if (o.Ok)
            return Task.FromResult(new AdapterOutcome(EnforcementStatuses.Succeeded, o.Attempted, o.Verified, o.Code, o.Explanation, null, data));
        var status = o.Code is "protected_location" or "path_not_absolute" or "path_not_local" or "path_traversal" or "invalid_path"
            or "reparse_point" or "protected_file" or "file_too_large" or "invalid_item"
            ? EnforcementStatuses.Rejected : EnforcementStatuses.Failed;
        return Task.FromResult(new AdapterOutcome(status, o.Attempted, false, o.Code, o.Explanation, o.Code, data));
    }
}
