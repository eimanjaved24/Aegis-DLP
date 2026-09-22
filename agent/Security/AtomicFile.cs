namespace EndpointDlp.Agent.Security;

// The one crash-safe "replace this file's contents" primitive every
// persistence path in this agent uses (DpapiSecureFileStore's whole-file
// writes, queue rewrites and migrations, and ConfigStore.Save):
//
//     write <path>.tmp  ->  flush to stable storage  ->  rename over <path>
//
// The flush matters, not just the rename: NTFS journals the rename's
// metadata but not the file's data, so without flushing first a power
// loss right after the rename can leave <path> pointing at a zero-length
// or partially-written file -- i.e. exactly the corruption the rename was
// meant to prevent. A crash anywhere before the rename leaves the
// original <path> untouched plus an orphaned <path>.tmp, which
// DpapiSecureFileStore.CleanupStaleTempFiles removes at next startup.
//
// Callers are responsible for their own per-path locking; this helper
// always uses the same "<path>.tmp" name, so two unsynchronized writers
// of the same path would race on it.
internal static class AtomicFile
{
    public static void WriteAllBytes(string path, byte[] bytes)
    {
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var tempPath = path + ".tmp";

        using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize: 4096, FileOptions.WriteThrough))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }

        // Same-volume File.Move(overwrite: true) is MoveFileEx with
        // MOVEFILE_REPLACE_EXISTING -- readers of `path` see either the
        // fully old file or the fully new one, never a partial write.
        File.Move(tempPath, path, overwrite: true);
    }
}
