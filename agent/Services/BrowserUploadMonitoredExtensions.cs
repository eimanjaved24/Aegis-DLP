namespace EndpointDlp.Agent.Services;

// Which file extensions BrowserUploadDetector observes when NO
// monitor_browser_uploads policy applies -- the pre-Phase 1 behavior, kept
// so upgrading the agent doesn't change what is logged. With a policy, its
// own scope / monitored_extensions are used instead and block_file_copy is
// not consulted (see BrowserUploadPolicySnapshot.IsInScope). The baseline
// list below is also that policy's default monitored_extensions.
//
// The original prototype for this module (browser_upload_detection/
// MonitoredExtensions.cs, the standalone spike this was built from) kept a
// second, hand-maintained copy of the extension list and flagged that as
// exactly the kind of thing that silently drifts out of sync with
// block_file_copy over time. Since this agent already resolves an
// effective block_file_copy policy per endpoint (extensions the admin
// actually configured for that machine/group -- see PolicyModels.cs and
// IFileCopyEnforcer), this reads that instead of hand-maintaining a second
// list: Resolve() prefers the endpoint's currently effective
// block_file_copy extensions when that policy is enabled and has at least
// one extension configured, and only falls back to BaselineExtensions when
// there's no such policy yet (e.g. this endpoint's group has no
// block_file_copy policy assigned, or the agent hasn't completed its first
// policy fetch).
//
// This is still an approximation, not a perfect sync, and that's worth
// being explicit about (see root README): block_file_copy's extension list
// can change at any time the admin edits the policy, but this only re-reads
// it once per BrowserUploadDetector tick (same PolicyStore.Load() call
// PolicyWorker itself uses to decide enforcement, so it's never more stale
// than the agent's last successful policy fetch/cache).
public static class BrowserUploadMonitoredExtensions
{
    // Only used when no block_file_copy policy is currently in effect for
    // this endpoint. Deliberately small and generic (common
    // document/archive types) rather than an attempt to guess a sensible
    // default per organization -- once a real block_file_copy policy
    // exists for this endpoint's group, that takes over entirely.
    public static readonly HashSet<string> BaselineExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        "pdf", "docx", "doc", "xlsx", "xls", "csv", "txt", "pptx",
        "zip", "rar", "7z",
    };

    public static HashSet<string> Resolve(PolicyStore policyStore)
    {
        var policy = policyStore.Load();
        var fileCopyPolicy = policy?.Policies.FirstOrDefault(
            p => p.Type == "block_file_copy" && p.Enabled);

        if (fileCopyPolicy?.Extensions is { Count: > 0 } extensions)
        {
            var normalized = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in extensions)
            {
                var cleaned = raw?.Trim().TrimStart('*').TrimStart('.');
                if (!string.IsNullOrEmpty(cleaned))
                {
                    normalized.Add(cleaned);
                }
            }

            if (normalized.Count > 0)
            {
                return normalized;
            }
        }

        return BaselineExtensions;
    }

    public static bool IsMonitored(string? extensionWithoutDot, HashSet<string> monitoredExtensions) =>
        extensionWithoutDot is not null && monitoredExtensions.Contains(extensionWithoutDot);
}
