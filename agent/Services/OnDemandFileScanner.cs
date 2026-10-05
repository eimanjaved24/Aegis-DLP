using EndpointDlp.Agent.Options;

namespace EndpointDlp.Agent.Services;

internal static class ScanTriggers
{
    public const string OnChange = "on_change";
    public const string OnDemand = "on_demand";
}

// What one gated discovery scan of a file did (FileActivityWatcher.ScanFileForPii).
internal enum PiiScanOutcome
{
    NotScanned, // a gate said no (policy, location, extension, size, unreadable, extraction failed)
    Duplicate,  // identical content scanned moments ago
    Clean,
    Findings,
}

internal sealed record WatchedRoot(string Path, string LocationType);

internal readonly record struct OnDemandScanSummary(
    bool Ok, string Message, int Candidates, int Scanned, int WithFindings, int NotScanned, bool HitFileCap);

// An admin-requested discovery scan of the files already in this endpoint's
// watched locations (the force_scan remote command), for files that existed
// before monitoring started or haven't changed since.
//
// What it does NOT change -- every file goes through the same
// ScanFileForPii as an on_change scan: the active pii_discovery policy's
// location scope, the scanned extensions, the per-file size caps, the
// extraction limits, the detector and its reporting. On top of that:
//   * only the roots FileActivityWatcher is currently watching, intersected
//     with the policy's location_types -- never anything else on disk;
//   * one run at a time (a second request while one runs is refused);
//   * at most OnDemandScanMaxFiles candidates, with a pause of
//     OnDemandScanFileDelayMilliseconds between files -- a background
//     trickle, reported (not silent) when the cap stops it early;
//   * no reparse points (junction loops), system files, or cloud placeholder
//     files (reading those would download them from OneDrive and the like);
//   * reading a file changes nothing FileSystemWatcher listens for, so a
//     run produces no file activity events -- only its own scan results,
//     marked scan_trigger "on_demand", through the usual batched queues.
internal sealed class OnDemandFileScanner
{
    // FILE_ATTRIBUTE_RECALL_ON_OPEN / _RECALL_ON_DATA_ACCESS: cloud files
    // whose content isn't local. Not named in System.IO.FileAttributes.
    private const FileAttributes RecallOnOpen = (FileAttributes)0x00040000;
    private const FileAttributes RecallOnDataAccess = (FileAttributes)0x00400000;
    internal const FileAttributes SkippedAttributes =
        FileAttributes.ReparsePoint | FileAttributes.System | FileAttributes.Offline | RecallOnOpen | RecallOnDataAccess;

    private readonly ILogger _logger;
    private readonly Func<IReadOnlyList<WatchedRoot>> _watchedRoots;
    private readonly Func<IReadOnlyCollection<string>?> _policyLocationTypes;
    private readonly Func<string, string, PiiScanOutcome> _scanFile;
    private readonly Func<AgentOptions> _options;
    private int _running;

    public OnDemandFileScanner(
        ILogger logger,
        Func<IReadOnlyList<WatchedRoot>> watchedRoots,
        Func<IReadOnlyCollection<string>?> policyLocationTypes,
        Func<string, string, PiiScanOutcome> scanFile,
        Func<AgentOptions> options)
    {
        _logger = logger;
        _watchedRoots = watchedRoots;
        _policyLocationTypes = policyLocationTypes;
        _scanFile = scanFile;
        _options = options;
    }

    public bool IsRunning => Volatile.Read(ref _running) == 1;

    // Starts a run in the background and returns at once; false (and nothing
    // started) if one is already running. onCompleted gets the summary
    // exactly once, however the run ends.
    public bool TryStart(Func<OnDemandScanSummary, Task> onCompleted, CancellationToken stoppingToken)
    {
        if (Interlocked.CompareExchange(ref _running, 1, 0) != 0)
        {
            return false;
        }

        _ = Task.Run(async () =>
        {
            OnDemandScanSummary summary;
            try
            {
                summary = await RunAsync(stoppingToken);
            }
            catch (OperationCanceledException)
            {
                summary = new OnDemandScanSummary(false, "On-demand scan cancelled: the agent is stopping.", 0, 0, 0, 0, false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[PII] On-demand scan failed.");
                summary = new OnDemandScanSummary(false, $"On-demand scan failed ({ex.GetType().Name}).", 0, 0, 0, 0, false);
            }
            finally
            {
                Volatile.Write(ref _running, 0);
            }

            try
            {
                await onCompleted(summary);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[PII] Could not report the on-demand scan result.");
            }
        });
        return true;
    }

    internal async Task<OnDemandScanSummary> RunAsync(CancellationToken ct)
    {
        var scope = _policyLocationTypes();
        if (scope is null)
        {
            return new OnDemandScanSummary(false,
                "No active pii_discovery policy applies to this endpoint -- nothing was scanned.", 0, 0, 0, 0, false);
        }

        var roots = _watchedRoots().Where(r => scope.Contains(r.LocationType)).ToList();
        if (roots.Count == 0)
        {
            return new OnDemandScanSummary(true,
                $"No watched location is in the policy's scope ({string.Join(", ", scope)}) right now -- nothing was scanned.",
                0, 0, 0, 0, false);
        }

        var opts = _options();
        var maxFiles = Math.Max(1, opts.OnDemandScanMaxFiles);
        var delay = TimeSpan.FromMilliseconds(Math.Max(0, opts.OnDemandScanFileDelayMilliseconds));
        var extensions = new HashSet<string>(opts.PiiScanAllowedExtensions, StringComparer.OrdinalIgnoreCase);
        var enumeration = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true,
            AttributesToSkip = SkippedAttributes,
        };

        _logger.LogInformation("[PII] On-demand scan starting over {Roots} (up to {Max} files).",
            string.Join(", ", roots.Select(r => $"{r.LocationType}={r.Path}")), maxFiles);

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int candidates = 0, scanned = 0, withFindings = 0, notScanned = 0;
        var hitCap = false;

        foreach (var root in roots)
        {
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(root.Path, "*", enumeration);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogInformation("[PII] On-demand scan: {Root} is not available ({Error}); skipped.", root.Path, ex.GetType().Name);
                continue;
            }

            foreach (var path in files)
            {
                ct.ThrowIfCancellationRequested();
                var ext = Path.GetExtension(path).TrimStart('.');
                if (ext.Length == 0 || !extensions.Contains(ext) || !seen.Add(path))
                {
                    continue; // metadata only -- never opened
                }
                if (candidates >= maxFiles)
                {
                    hitCap = true;
                    break;
                }
                candidates++;

                switch (_scanFile(path, root.LocationType))
                {
                    case PiiScanOutcome.Findings:
                        scanned++;
                        withFindings++;
                        break;
                    case PiiScanOutcome.Clean:
                    case PiiScanOutcome.Duplicate:
                        scanned++;
                        break;
                    default:
                        notScanned++;
                        break;
                }

                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(delay, ct);
                }
            }
            if (hitCap)
            {
                break;
            }
        }

        var message = $"On-demand scan complete: {scanned} file(s) scanned, {withFindings} with findings, " +
                      $"{notScanned} not scanned (size/extraction/read limits)" +
                      (hitCap ? $"; stopped at the {maxFiles}-file limit -- remaining files were not scanned." : ".");
        _logger.LogInformation("[PII] {Message}", message);
        return new OnDemandScanSummary(true, message, candidates, scanned, withFindings, notScanned, hitCap);
    }
}
