using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;

namespace EndpointDlp.Agent.Services;

// Encrypted local buffer for FileClassificationItem (see EncryptedEventQueue),
// flushed by FileActivityWatcher alongside the PII scan queue.
public sealed class FileClassificationQueue : EncryptedEventQueue<FileClassificationItem>
{
    public const string FileName = "file-classifications-queue.jsonl";

    // configDir is for tests; DI supplies the real ISecureFileStore.
    public FileClassificationQueue(string? configDir = null, ISecureFileStore? secureFileStore = null)
        : base(FileName, configDir, secureFileStore) { }
}
