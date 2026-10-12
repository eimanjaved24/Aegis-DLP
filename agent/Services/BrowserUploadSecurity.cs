using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Browser upload security, Phase 1: what happens to one file-picker
// observation (FileDialogWatcher) before it is queued -- destination
// evidence, file metadata, SHA-256, content-aware classification with the
// existing PII engine, policy evaluation and risk. This file is the pure,
// testable part; BrowserUploadDetector owns the UI Automation signal, the
// background analysis worker and the queue.
//
// (Phase 2 -- real blocking through the managed browser extension -- reuses
// the analysis, policy and risk code here; see BrowserUploadAttempts.cs.
// Everything below about "nothing is blocked" describes this file-dialog
// observation path.)
//
// What Phase 1 is and is not:
//   * A file-picker observation is NOT an upload. The dialog can close on
//     Cancel as well as Open, and nothing here sees the file leave the
//     machine, so every event says upload_status = "unknown" -- there is no
//     code path that produces "confirmed" (see BrowserUploadEvidence).
//   * The destination is the host of the page the browser showed when the
//     dialog closed. That is where the user was, not proof of where bytes
//     went (an upload request can target another host).
//   * Nothing is blocked. A policy may decide "block"; Phase 1 records that
//     decision with enforcement_status = block_not_supported and an
//     effective action of monitor or warn. No browser, dialog, process or
//     network traffic is touched (see BrowserUploadEnforcement).

public static class BrowserUploadPolicyTypes
{
    public const string MonitorBrowserUploads = "monitor_browser_uploads";
}

// The event schema this agent writes (manager migration 0041). Events
// without it are legacy (pre-Phase 1) rows.
public static class BrowserUploadSchema
{
    public const int Version = 2;
}

public static class BrowserUploadEvidence
{
    public const string ObservedFileSelection = "observed_file_selection"; // always: the picker closed with this file in it
    public const string BrowserPageObserved = "browser_page_observed";     // the page host was read from the address bar
    public const string DestinationInferred = "destination_inferred";      // that host is a known upload / file-sharing service

    // There is deliberately no "upload_confirmed": no Phase 1 signal can
    // confirm an upload, and the manager refuses the claim.
    public const string UploadStatusUnknown = "unknown";

    public static readonly IReadOnlyList<string> All = new[] { ObservedFileSelection, BrowserPageObserved, DestinationInferred };
}

public static class BrowserUploadActions
{
    public const string Monitor = "monitor";
    public const string Warn = "warn";
    public const string Block = "block";
    public const string Allow = "allow";
}

// What Phase 1 can enforce: nothing. Stated once, used everywhere.
public static class BrowserUploadEnforcement
{
    public const string NotRequested = "not_requested";
    public const string BlockNotSupported = "block_not_supported";

    // The file-dialog observation path (Phase 1, schema 2 events) can't
    // block: it sees a selection after the fact. Blocking exists only via
    // the browser extension (Phase 2, BrowserUploadAttempts.cs).
    public const bool BlockingImplemented = false;

    public const string BlockNotSupportedDetail =
        "Upload blocking is not implemented in Phase 1: the policy decision is recorded and the upload is not affected.";
}

// Phase 2: how a decision is enforced.
public static class BrowserUploadEnforcementModes
{
    public const string Off = "off";             // Phase 1: recorded, never blocked
    public const string Extension = "extension"; // the browser extension withholds files until the agent decides
}

public static class BrowserUploadFallbackModes
{
    public const string FailOpen = "fail_open";
    public const string FailClosed = "fail_closed";
}

public static class BrowserUploadDecisionReasons
{
    public const string NoPolicy = "no_policy";
    public const string BlockedDestination = "blocked_destination";
    public const string BlockedFileCategory = "blocked_file_category";
    public const string FileTooLarge = "file_too_large";
    public const string AllowedDestination = "allowed_destination";
    public const string SensitiveContent = "sensitive_content";
    public const string AllowedFileCategory = "allowed_file_category";
    public const string IncompleteScan = "incomplete_scan";
    public const string UnknownDestination = "unknown_destination";
    public const string DefaultAllow = "default_allow";
}

public static class BrowserUploadFileCategories
{
    public const string Document = "document";
    public const string Spreadsheet = "spreadsheet";
    public const string Presentation = "presentation";
    public const string Pdf = "pdf";
    public const string Text = "text";
    public const string Archive = "archive";
    public const string Executable = "executable";
    public const string Image = "image";
    public const string LegacyOffice = "legacy_office"; // OLE2: .doc/.xls/.ppt or a password-protected OOXML file
    public const string Empty = "empty";
    public const string Unknown = "unknown";

    public static readonly IReadOnlyList<string> All = new[]
    {
        Document, Spreadsheet, Presentation, Pdf, Text, Archive, Executable, Image, LegacyOffice, Empty, Unknown,
    };

    // FileTypeDetector's content-based format -> category.
    public static string FromDetectedFormat(string format) => format switch
    {
        "empty" => Empty,
        "text" or "csv" or "json" => Text,
        "pdf" => Pdf,
        "png" or "jpeg" or "gif" => Image,
        "zip" => Archive,
        "docx" => Document,
        "xlsx" => Spreadsheet,
        "pptx" => Presentation,
        "ole2" => LegacyOffice,
        "exe" or "dll" => Executable,
        _ => Unknown,
    };

    // Extension -> category, used only when the content says nothing.
    public static string FromExtension(string? extension) => extension?.ToLowerInvariant() switch
    {
        "doc" or "docx" or "docm" or "odt" or "rtf" => Document,
        "xls" or "xlsx" or "xlsm" or "ods" => Spreadsheet,
        "ppt" or "pptx" or "pptm" or "odp" => Presentation,
        "pdf" => Pdf,
        "txt" or "csv" or "tsv" or "json" or "log" or "md" or "xml" or "yaml" or "yml" or "ini" or "sql" => Text,
        "zip" or "rar" or "7z" or "gz" or "tgz" or "tar" or "bz2" or "xz" or "cab" or "iso" => Archive,
        "exe" or "dll" or "msi" or "bat" or "cmd" or "ps1" or "vbs" or "js" or "scr" or "com" => Executable,
        "png" or "jpg" or "jpeg" or "gif" or "bmp" or "tif" or "tiff" or "webp" or "heic" => Image,
        _ => Unknown,
    };

    // A content category that contradicts the extension's (e.g. an
    // executable named .pdf). OLE2 is compatible with every legacy or
    // encrypted Office extension; "unknown" and "empty" never count.
    public static bool IsMismatch(string contentCategory, string extensionCategory)
    {
        if (contentCategory is Unknown or Empty || extensionCategory == Unknown || contentCategory == extensionCategory)
        {
            return false;
        }
        if (contentCategory == LegacyOffice && extensionCategory is Document or Spreadsheet or Presentation)
        {
            return false;
        }
        // DOCX/XLSX/PPTX are ZIPs; a ZIP whose parts weren't recognized is still plausible.
        if (contentCategory == Archive && extensionCategory is Document or Spreadsheet or Presentation)
        {
            return false;
        }
        return true;
    }
}

public static class BrowserUploadScanStatuses
{
    public const string Completed = "completed";
    public const string Partial = "partial";            // scanned up to a limit
    public const string NotEnabled = "not_enabled";      // no browser upload policy: content is never read
    public const string UnsupportedFormat = "unsupported_format";
    public const string Encrypted = "encrypted";
    public const string Corrupt = "corrupt";
    public const string TooLarge = "too_large";
    public const string Unreadable = "unreadable";      // gone, locked, access denied, path not available
    public const string Timeout = "timeout";
    public const string Stale = "stale";                 // the file changed while it was being scanned
    public const string Failed = "failed";

    public static readonly IReadOnlyList<string> All = new[]
    {
        Completed, Partial, NotEnabled, UnsupportedFormat, Encrypted, Corrupt, TooLarge, Unreadable, Timeout, Stale, Failed,
    };
}

public static class BrowserUploadHashStatuses
{
    public const string Completed = "completed";
    public const string Failed = "failed";
    public const string Skipped = "skipped";             // over the size limit, or hashing disabled
    public const string NotAttempted = "not_attempted";  // no readable path

    // hash_skip_reason values beyond FileContentHasher's HashSkipCodes.
    public const string PathUnavailable = "path_unavailable";
    public const string NotRegularFile = "not_regular_file";
    public const string NotAnalyzed = "not_analyzed";
}

public static class BrowserUploadPiiScanStatuses
{
    public const string Completed = "completed";
    public const string Partial = "partial";
    public const string NotPerformed = "not_performed";
    public const string NotEnabled = "not_enabled";
}

public static class BrowserUploadClassifications
{
    public const string Restricted = FileClassifier.Restricted;
    public const string Confidential = FileClassifier.Confidential;
    public const string Internal = FileClassifier.Internal;   // scanned completely, nothing found
    public const string Unknown = "unknown";                  // not (fully) scanned and nothing found

    public static int Rank(string level) => level switch
    {
        Restricted => 3,
        Confidential => 2,
        Internal => 1,
        _ => 0,
    };
}

// ---------------------------------------------------------------------------
// Settings and policy snapshot
// ---------------------------------------------------------------------------

public sealed record BrowserUploadSettings(
    string Action,
    bool AllFiles,
    IReadOnlySet<string> MonitoredExtensions,
    string MinClassification,
    IReadOnlyList<string> PiiDetectors,
    double PiiMinConfidence,
    int PiiMinFindings,
    IReadOnlyList<string> BlockedFileCategories,
    IReadOnlyList<string> AllowedFileCategories,
    IReadOnlyList<string> BlockedDestinations,
    IReadOnlyList<string> AllowedDestinations,
    string UnknownDestinationAction,
    string IncompleteScanAction,
    int AlertMinRisk,
    string Enforcement,
    string FallbackMode,
    int DecisionTimeoutMs,
    string WarnMode,
    long? MaxFileSizeBytes)
{
    public const int DefaultAlertMinRisk = 50;
    public const int DefaultDecisionTimeoutMs = 15000;

    // Phase 2: the managed browser extension withholds a selected file from
    // the page until the agent has decided (BrowserExtensionBroker).
    public bool ExtensionEnforcement => Enforcement == BrowserUploadEnforcementModes.Extension;

    public static readonly BrowserUploadSettings Default = From(null);

    // Every key optional. Unknown or invalid values fall back to the
    // default (the manager validates first; this protects against a stale
    // cached policy.json), never to "allow everything".
    public static BrowserUploadSettings From(BrowserUploadConfig? c)
    {
        static string Pick(string? v, string fallback, params string[] allowed) =>
            v is not null && allowed.Contains(v) ? v : fallback;

        var monitored = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in c?.MonitoredExtensions ?? new List<string>())
        {
            var cleaned = e?.Trim().TrimStart('*').TrimStart('.').ToLowerInvariant();
            if (!string.IsNullOrEmpty(cleaned)) monitored.Add(cleaned);
        }
        if (monitored.Count == 0)
        {
            monitored.UnionWith(BrowserUploadMonitoredExtensions.BaselineExtensions);
        }

        var detectors = (c?.PiiDetectors ?? PiiDetectionTypes.BuiltInDetectors.ToList())
            .Where(d => PiiDetectionTypes.BuiltInDetectors.Contains(d)).Distinct().ToList();

        return new BrowserUploadSettings(
            Action: Pick(c?.Action, BrowserUploadActions.Warn, BrowserUploadActions.Monitor, BrowserUploadActions.Warn, BrowserUploadActions.Block),
            AllFiles: c?.Scope == "all_files",
            MonitoredExtensions: monitored,
            MinClassification: Pick(c?.MinClassification, BrowserUploadClassifications.Confidential,
                BrowserUploadClassifications.Confidential, BrowserUploadClassifications.Restricted),
            PiiDetectors: detectors,
            PiiMinConfidence: c?.PiiMinConfidence is >= 0 and <= 1 ? c.PiiMinConfidence.Value : 0,
            PiiMinFindings: c?.PiiMinFindings is >= 1 and <= 100_000 ? c.PiiMinFindings.Value : 1,
            BlockedFileCategories: Categories(c?.BlockedFileCategories),
            AllowedFileCategories: Categories(c?.AllowedFileCategories),
            BlockedDestinations: Destinations(c?.BlockedDestinations),
            AllowedDestinations: Destinations(c?.AllowedDestinations),
            UnknownDestinationAction: Pick(c?.UnknownDestinationAction, BrowserUploadActions.Allow,
                BrowserUploadActions.Allow, BrowserUploadActions.Warn, BrowserUploadActions.Block),
            IncompleteScanAction: Pick(c?.IncompleteScanAction, BrowserUploadActions.Warn,
                BrowserUploadActions.Allow, BrowserUploadActions.Warn, BrowserUploadActions.Block),
            AlertMinRisk: c?.AlertMinRisk is >= 0 and <= 100 ? c.AlertMinRisk.Value : DefaultAlertMinRisk,
            Enforcement: Pick(c?.Enforcement, BrowserUploadEnforcementModes.Off, BrowserUploadEnforcementModes.Off, BrowserUploadEnforcementModes.Extension),
            FallbackMode: Pick(c?.FallbackMode, BrowserUploadFallbackModes.FailOpen, BrowserUploadFallbackModes.FailOpen, BrowserUploadFallbackModes.FailClosed),
            DecisionTimeoutMs: c?.DecisionTimeoutMs is >= 1000 and <= 60000 ? c.DecisionTimeoutMs.Value : DefaultDecisionTimeoutMs,
            WarnMode: Pick(c?.WarnMode, "confirm", "confirm", "notify"),
            MaxFileSizeBytes: c?.MaxFileSizeMb is >= 1 and <= 1_000_000 ? c.MaxFileSizeMb.Value * 1024L * 1024 : null);
    }

    private static List<string> Categories(List<string>? values) =>
        (values ?? new List<string>()).Where(v => BrowserUploadFileCategories.All.Contains(v)).Distinct().ToList();

    private static List<string> Destinations(List<string>? values) =>
        (values ?? new List<string>()).Select(BrowserUploadDestination.NormalizeRule).OfType<string>().Distinct().ToList();

    public PiiDiscoveryDetector.DetectorConfig DetectorConfig() => new(
        CardNumber: PiiDetectors.Contains(PiiDetectionTypes.CardNumber),
        Iban: PiiDetectors.Contains(PiiDetectionTypes.Iban),
        NationalId: PiiDetectors.Contains(PiiDetectionTypes.NationalId),
        Phone: PiiDetectors.Contains(PiiDetectionTypes.Phone),
        PassportNumber: PiiDetectors.Contains(PiiDetectionTypes.PassportNumber),
        Email: PiiDetectors.Contains(PiiDetectionTypes.Email),
        BankAccount: PiiDetectors.Contains(PiiDetectionTypes.BankAccount),
        CustomerId: PiiDetectors.Contains(PiiDetectionTypes.CustomerId),
        OrderId: PiiDetectors.Contains(PiiDetectionTypes.OrderId),
        Address: PiiDetectors.Contains(PiiDetectionTypes.Address),
        DateOfBirth: PiiDetectors.Contains(PiiDetectionTypes.DateOfBirth),
        MinConfidence: PiiMinConfidence);
}

// The effective monitor_browser_uploads policy for this endpoint (resolved
// server-side), or none. A disabled policy counts as none.
public sealed record BrowserUploadPolicySnapshot(bool Active, string? PolicyId, string? PolicyVersion, string? ResolvedHash, BrowserUploadSettings Settings)
{
    public static readonly BrowserUploadPolicySnapshot None = new(false, null, null, null, BrowserUploadSettings.Default);

    public static BrowserUploadPolicySnapshot FromPolicies(IEnumerable<PolicyItem>? policies, string? resolvedHash)
    {
        var p = policies?.FirstOrDefault(x => x.Type == BrowserUploadPolicyTypes.MonitorBrowserUploads && x.Enabled);
        return p is null
            ? None with { ResolvedHash = resolvedHash }
            : new BrowserUploadPolicySnapshot(true, p.Id, p.UpdatedAt, resolvedHash, BrowserUploadSettings.From(p.BrowserUploadConfig));
    }

    // Which selected files are analyzed and reported. Without a policy this
    // is the pre-Phase 1 behavior (BrowserUploadMonitoredExtensions: the
    // block_file_copy list or the baseline) so upgrading the agent does not
    // change what is logged; with a policy, its own scope -- never
    // block_file_copy's.
    public bool IsInScope(string? extension, PolicyStore? legacyPolicyStore)
    {
        if (Active)
        {
            return Settings.AllFiles || (extension is not null && Settings.MonitoredExtensions.Contains(extension));
        }
        var legacy = legacyPolicyStore is null
            ? BrowserUploadMonitoredExtensions.BaselineExtensions
            : BrowserUploadMonitoredExtensions.Resolve(legacyPolicyStore);
        return BrowserUploadMonitoredExtensions.IsMonitored(extension, legacy);
    }
}

// ---------------------------------------------------------------------------
// Destination
// ---------------------------------------------------------------------------

public sealed record BrowserUploadDestinationInfo(string? Host, string Source, string Confidence, string? Category)
{
    public static readonly BrowserUploadDestinationInfo None = new(null, "none", "none", null);
}

public static class BrowserUploadDestination
{
    private static readonly Regex HostRe = new(
        @"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    // Address-bar text -> a lowercase ASCII (punycode) host, or null. Only
    // http(s) pages count; the scheme, user info, port, path, query and
    // fragment are discarded here, so a URL's tokens never leave this
    // method. "drive.google.com@evil.example/" is evil.example (that is
    // where the browser is), and a Unicode look-alike stays distinct from
    // the real name because it is compared in punycode.
    public static string? NormalizeHost(string? addressBarText)
    {
        if (string.IsNullOrWhiteSpace(addressBarText))
        {
            return null;
        }
        var candidate = addressBarText.Trim();
        if (candidate.Any(char.IsWhiteSpace))
        {
            return null; // typed search text, not an address
        }
        if (!candidate.Contains("://", StringComparison.Ordinal))
        {
            candidate = "https://" + candidate;
        }
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            return null;
        }
        string host;
        try
        {
            host = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
        }
        catch (Exception)
        {
            return null;
        }
        return host.Length == 0 ? null : host;
    }

    // A policy rule: a host name (ASCII / punycode); "*.example.com" and
    // ".example.com" mean the same as "example.com" (which already covers
    // subdomains). Null if not a host name -- no schemes, paths, ports or
    // wildcards elsewhere.
    public static string? NormalizeRule(string? rule)
    {
        if (string.IsNullOrWhiteSpace(rule))
        {
            return null;
        }
        var r = rule.Trim().ToLowerInvariant();
        if (r.StartsWith("*.", StringComparison.Ordinal)) r = r[2..];
        r = r.TrimStart('.').TrimEnd('.');
        return HostRe.IsMatch(r) ? r : null;
    }

    // Dot-boundary suffix match: "example.com" matches "example.com" and
    // "a.example.com", never "notexample.com" or "example.com.evil.net".
    public static bool Matches(string host, string rule) =>
        host.Equals(rule, StringComparison.Ordinal) || host.EndsWith("." + rule, StringComparison.Ordinal);

    public static string? FirstMatch(string? host, IEnumerable<string> rules) =>
        host is null ? null : rules.FirstOrDefault(r => Matches(host, r));

    public static BrowserUploadDestinationInfo FromAddressBar(string? addressBarText)
    {
        var host = NormalizeHost(addressBarText);
        if (host is null)
        {
            return BrowserUploadDestinationInfo.None;
        }
        return UploadDomainMatchlist.IsUploadDomain(host)
            ? new BrowserUploadDestinationInfo(host, "address_bar", "medium", "known_upload_service")
            : new BrowserUploadDestinationInfo(host, "address_bar", "low", "other");
    }

    public static string BrowserFamily(string processName) => processName.ToLowerInvariant() switch
    {
        "chrome" => "chrome",
        "msedge" => "edge",
        "firefox" => "firefox",
        _ => "other",
    };
}

// ---------------------------------------------------------------------------
// File analysis: metadata, SHA-256, format, content scan, PII, classification
// ---------------------------------------------------------------------------

public sealed record BrowserUploadScanLimits
{
    // Whole-file SHA-256 above this is skipped (status "skipped", too_large).
    public long HashMaxBytes { get; init; } = 512L * 1024 * 1024;
    // Plain text read for the PII scan; a longer file is scanned up to here ("partial").
    public int TextMaxChars { get; init; } = 4 * 1024 * 1024;
    // DOCX / XLSX / PDF larger than this are not opened ("too_large").
    public long DocumentMaxBytes { get; init; } = 25L * 1024 * 1024;
    // Wall-clock budget for extraction + detection of one file.
    public TimeSpan ScanTimeout { get; init; } = TimeSpan.FromSeconds(30);
    // A file that changes while it is read is retried this many times in total.
    public int MaxAttempts { get; init; } = 2;
    internal TextExtractionLimits Extraction { get; init; } = TextExtractionLimits.Default;

    public static readonly BrowserUploadScanLimits Default = new();
}

public sealed record BrowserUploadFileAnalysis(
    string? PathHash,
    string FileLocation,
    long? Size,
    DateTime? ModifiedUtc,
    string? DetectedFormat,
    string FileCategory,
    string FileCategorySource,
    bool ExtensionMismatch,
    bool IsLink,
    string MetadataStatus,
    string HashStatus,
    string? Sha256,
    string? HashSkipReason,
    string ContentScanStatus,
    string? ContentScanDetail,
    string? ContentSource,
    int ScanAttempts,
    DateTime ScannedAtUtc,
    string Classification,
    string ClassificationBasis,
    IReadOnlyList<string> ClassificationEvidence,
    string PiiScanStatus,
    IReadOnlyList<BrowserUploadPiiFinding> PiiFindings,
    int PiiTotal,
    bool PiiBulk)
{
    public bool ScanIncomplete => ContentScanStatus != BrowserUploadScanStatuses.Completed;
}

// One instance per detector (it caches). Thread-safe.
public sealed class BrowserUploadFileAnalyzer
{
    private const int CacheCapacity = 256;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(10);

    private readonly BrowserUploadScanLimits _limits;
    private readonly Func<DateTime> _now;
    private readonly object _cacheLock = new();
    private readonly Dictionary<string, (BrowserUploadFileAnalysis Analysis, DateTime At)> _cache = new(StringComparer.Ordinal);

    public BrowserUploadFileAnalyzer(BrowserUploadScanLimits? limits = null, Func<DateTime>? now = null)
    {
        _limits = limits ?? BrowserUploadScanLimits.Default;
        _now = now ?? (() => DateTime.UtcNow);
    }

    // Counts real analyses (not cache hits) -- for tests and diagnostics.
    public int AnalysesPerformed { get; private set; }

    // Tests only: runs after the hash of each attempt (path, attempt number),
    // so a test can change the file mid-analysis deterministically.
    internal Action<string, int>? AfterHashForTests { get; set; }

    // detectorConfig null = no browser upload policy: metadata and hash
    // only, the content is never read for scanning. configKey identifies
    // the settings the cached result was produced under.
    public BrowserUploadFileAnalysis Analyze(string? path, string? extension, PiiDiscoveryDetector.DetectorConfig? detectorConfig, string configKey, bool monitoredExtension)
    {
        var scanContent = detectorConfig is not null;
        var extCategory = BrowserUploadFileCategories.FromExtension(extension);

        if (string.IsNullOrWhiteSpace(path) || !IsUsablePath(path))
        {
            return Unavailable(extension, extCategory, monitoredExtension, scanContent, BrowserUploadHashStatuses.PathUnavailable,
                "the file path is not known (no usable path was observed for it, or the path is not supported)", null, false);
        }

        string readPath;
        bool isLink;
        FileInfo info;
        try
        {
            info = new FileInfo(path);
            isLink = info.Exists && info.Attributes.HasFlag(FileAttributes.ReparsePoint);
            readPath = path;
            if (isLink)
            {
                // The browser uploads what the link points to, so that is
                // what is hashed and scanned -- but only a regular file.
                if (info.ResolveLinkTarget(returnFinalTarget: true) is not FileInfo target || !target.Exists)
                {
                    return Unavailable(extension, extCategory, monitoredExtension, scanContent, HashSkipCodes.Gone,
                        "the link's target does not exist or is not a regular file", PathHash(path), true);
                }
                info = target;
                readPath = target.FullName;
            }
            if (!info.Exists)
            {
                return Directory.Exists(path)
                    ? Unavailable(extension, extCategory, monitoredExtension, scanContent, BrowserUploadHashStatuses.NotRegularFile,
                        "the selection is a folder, not a file", PathHash(path), false)
                    : Unavailable(extension, extCategory, monitoredExtension, scanContent, HashSkipCodes.Gone,
                        "the file no longer exists", PathHash(path), false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return Unavailable(extension, extCategory, monitoredExtension, scanContent, HashSkipCodes.AccessDenied,
                "the file's details could not be read", PathHash(path), false);
        }

        var cacheKey = $"{readPath.ToLowerInvariant()}|{info.Length}|{info.LastWriteTimeUtc.Ticks}|{configKey}|{scanContent}";
        lock (_cacheLock)
        {
            if (_cache.TryGetValue(cacheKey, out var hit) && _now() - hit.At < CacheTtl)
            {
                return hit.Analysis with { ScannedAtUtc = _now() };
            }
        }

        var result = AnalyzeFile(path, readPath, isLink, extension, extCategory, monitoredExtension, detectorConfig);
        AnalysesPerformed++;

        // Only a result for a file that stood still is reusable.
        if (result.HashStatus == BrowserUploadHashStatuses.Completed && result.ContentScanStatus != BrowserUploadScanStatuses.Stale
            && result.ContentScanStatus != BrowserUploadScanStatuses.Timeout)
        {
            lock (_cacheLock)
            {
                if (_cache.Count >= CacheCapacity)
                {
                    foreach (var key in _cache.OrderBy(kv => kv.Value.At).Take(CacheCapacity / 4).Select(kv => kv.Key).ToList())
                    {
                        _cache.Remove(key);
                    }
                }
                _cache[cacheKey] = (result, _now());
            }
        }
        return result;
    }

    // An observation recorded without looking at the file at all (backlog
    // full, analysis crashed): every status says so; nothing is "clean".
    public BrowserUploadFileAnalysis NotAnalyzed(string? path, string? extension, bool monitoredExtension, bool scanContent, string reason)
    {
        var pathHash = !string.IsNullOrWhiteSpace(path) && IsUsablePath(path) ? PathHash(path) : null;
        var a = Unavailable(extension, BrowserUploadFileCategories.FromExtension(extension), monitoredExtension, scanContent,
            BrowserUploadHashStatuses.NotAnalyzed, reason, pathHash, false);
        return a with
        {
            HashStatus = BrowserUploadHashStatuses.NotAttempted,
            ContentScanStatus = scanContent ? BrowserUploadScanStatuses.Failed : BrowserUploadScanStatuses.NotEnabled,
            ContentScanDetail = reason,
            ClassificationEvidence = a.ClassificationEvidence.Select(e => e.StartsWith("scan:", StringComparison.Ordinal)
                ? $"scan:{(scanContent ? BrowserUploadScanStatuses.Failed : BrowserUploadScanStatuses.NotEnabled)}" : e).ToList(),
        };
    }

    // Fully qualified local or UNC paths only; never device namespaces.
    internal static bool IsUsablePath(string path)
    {
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return false;
        }
        try
        {
            return Path.IsPathFullyQualified(path) && path.IndexOfAny(Path.GetInvalidPathChars()) < 0;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    // A correlation key for one path that does not reveal it: SHA-256 of
    // the case-folded path, truncated.
    internal static string PathHash(string path) =>
        "p-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("browser-upload-path:" + path.ToLowerInvariant())))
            .ToLowerInvariant()[..32];

    internal static string FileLocation(string path)
    {
        try
        {
            if (path.StartsWith(@"\\", StringComparison.Ordinal)) return "network";
            var root = Path.GetPathRoot(path);
            if (!string.IsNullOrEmpty(root))
            {
                var drive = new DriveInfo(root);
                if (drive.DriveType == DriveType.Network) return "network";
                if (drive.DriveType == DriveType.Removable) return "removable";
            }
            var users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users") + Path.DirectorySeparatorChar;
            return path.StartsWith(users, StringComparison.OrdinalIgnoreCase) ? "user_profile" : "local";
        }
        catch (Exception)
        {
            return "unknown";
        }
    }

    private BrowserUploadFileAnalysis Unavailable(
        string? extension, string extCategory, bool monitoredExtension, bool scanContent, string hashReason, string detail, string? pathHash, bool isLink)
    {
        var evidence = new List<string>();
        if (monitoredExtension && extension is not null) evidence.Add($"extension:{Short(extension)}");
        evidence.Add($"scan:{BrowserUploadScanStatuses.Unreadable}");
        return new BrowserUploadFileAnalysis(
            PathHash: pathHash,
            FileLocation: "unknown",
            Size: null,
            ModifiedUtc: null,
            DetectedFormat: null,
            FileCategory: extCategory,
            FileCategorySource: extCategory == BrowserUploadFileCategories.Unknown ? "none" : "extension",
            ExtensionMismatch: false,
            IsLink: isLink,
            MetadataStatus: "unavailable",
            HashStatus: hashReason == BrowserUploadHashStatuses.PathUnavailable ? BrowserUploadHashStatuses.NotAttempted : BrowserUploadHashStatuses.Failed,
            Sha256: null,
            HashSkipReason: hashReason,
            ContentScanStatus: scanContent ? BrowserUploadScanStatuses.Unreadable : BrowserUploadScanStatuses.NotEnabled,
            ContentScanDetail: scanContent ? detail : "no browser upload policy: file content is not scanned",
            ContentSource: null,
            ScanAttempts: 0,
            ScannedAtUtc: _now(),
            Classification: BrowserUploadClassifications.Unknown,
            ClassificationBasis: monitoredExtension ? "extension_only" : "none",
            ClassificationEvidence: evidence,
            PiiScanStatus: scanContent ? BrowserUploadPiiScanStatuses.NotPerformed : BrowserUploadPiiScanStatuses.NotEnabled,
            PiiFindings: Array.Empty<BrowserUploadPiiFinding>(),
            PiiTotal: 0,
            PiiBulk: false);
    }

    private BrowserUploadFileAnalysis AnalyzeFile(
        string originalPath, string readPath, bool isLink, string? extension, string extCategory, bool monitoredExtension,
        PiiDiscoveryDetector.DetectorConfig? detectorConfig)
    {
        var maxAttempts = Math.Max(1, _limits.MaxAttempts);
        Attempt? last = null;
        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            last = RunAttempt(readPath, detectorConfig, attempt);
            if (!last.Changed)
            {
                break;
            }
        }
        var a = last!;

        var contentCategory = a.Format is null ? BrowserUploadFileCategories.Unknown : BrowserUploadFileCategories.FromDetectedFormat(a.Format);
        var (category, categorySource) = contentCategory != BrowserUploadFileCategories.Unknown
            ? (contentCategory, "content")
            : extCategory != BrowserUploadFileCategories.Unknown ? (extCategory, "extension") : (BrowserUploadFileCategories.Unknown, "none");
        var mismatch = BrowserUploadFileCategories.IsMismatch(contentCategory, extCategory);

        string hashStatus;
        string? sha = null;
        string? hashReason = null;
        if (a.Changed)
        {
            hashStatus = BrowserUploadHashStatuses.Failed;
            hashReason = HashSkipCodes.ChangedWhileHashing;
        }
        else if (a.Hash.Sha256Hex is not null)
        {
            hashStatus = BrowserUploadHashStatuses.Completed;
            sha = a.Hash.Sha256Hex;
        }
        else
        {
            hashStatus = a.Hash.SkipCode is HashSkipCodes.TooLarge or HashSkipCodes.Disabled
                ? BrowserUploadHashStatuses.Skipped
                : BrowserUploadHashStatuses.Failed;
            hashReason = a.Hash.SkipCode ?? HashSkipCodes.Error;
        }

        var scanStatus = a.Changed && a.ScanStatus is BrowserUploadScanStatuses.Completed or BrowserUploadScanStatuses.Partial
            ? BrowserUploadScanStatuses.Stale
            : a.ScanStatus;
        var scanned = a.Matches is not null;
        var matches = a.Matches ?? Array.Empty<PiiDiscoveryDetector.DetectionMatch>();

        var findings = matches
            .GroupBy(m => m.DetectionType)
            .OrderBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => new BrowserUploadPiiFinding(g.Key, g.Count(), Math.Round(g.Max(m => m.Confidence), 2)))
            .ToList();
        var classified = FileClassifier.Classify(matches, FileClassifier.Internal);

        string classification;
        string basis;
        if (matches.Count > 0)
        {
            classification = classified.Level;
            basis = "content";
        }
        else if (scanStatus == BrowserUploadScanStatuses.Completed)
        {
            classification = BrowserUploadClassifications.Internal;
            basis = "content";
        }
        else
        {
            classification = BrowserUploadClassifications.Unknown;
            basis = monitoredExtension ? "extension_only" : "none";
        }

        var evidence = new List<string>();
        if (monitoredExtension && extension is not null) evidence.Add($"extension:{Short(extension)}");
        if (a.Format is not null) evidence.Add($"format:{a.Format}");
        if (mismatch) evidence.Add($"extension_mismatch:{Short(extension ?? "none")}->{a.Format}");
        foreach (var f in findings.Take(8)) evidence.Add($"pii:{f.Type}:{f.Count}");
        if (matches.Any(m => m.ChecksumValid)) evidence.Add("checksum_validated");
        if (classified.Bulk) evidence.Add("bulk_pii");
        evidence.Add($"scan:{scanStatus}");

        return new BrowserUploadFileAnalysis(
            PathHash: PathHash(originalPath),
            FileLocation: FileLocation(originalPath),
            Size: a.Size,
            ModifiedUtc: a.ModifiedUtc,
            DetectedFormat: a.Format,
            FileCategory: category,
            FileCategorySource: categorySource,
            ExtensionMismatch: mismatch,
            IsLink: isLink,
            MetadataStatus: a.Format is null ? "partial" : "complete",
            HashStatus: hashStatus,
            Sha256: sha,
            HashSkipReason: hashReason,
            ContentScanStatus: scanStatus,
            ContentScanDetail: a.ScanDetail,
            ContentSource: a.ContentSource,
            ScanAttempts: a.Number,
            ScannedAtUtc: _now(),
            Classification: classification,
            ClassificationBasis: basis,
            ClassificationEvidence: evidence.Take(16).ToList(),
            PiiScanStatus: detectorConfig is null
                ? BrowserUploadPiiScanStatuses.NotEnabled
                : !scanned ? BrowserUploadPiiScanStatuses.NotPerformed
                : scanStatus == BrowserUploadScanStatuses.Completed ? BrowserUploadPiiScanStatuses.Completed
                : BrowserUploadPiiScanStatuses.Partial,
            PiiFindings: findings,
            PiiTotal: matches.Count,
            PiiBulk: classified.Bulk);
    }

    private sealed record Attempt(
        int Number, long? Size, DateTime? ModifiedUtc, FileContentHasher.Result Hash, string? Format,
        string ScanStatus, string? ScanDetail, string? ContentSource, IReadOnlyList<PiiDiscoveryDetector.DetectionMatch>? Matches, bool Changed);

    private Attempt RunAttempt(string path, PiiDiscoveryDetector.DetectorConfig? detectorConfig, int number)
    {
        var before = Stat(path);
        var hash = FileContentHasher.TryHashFile(path, _limits.HashMaxBytes);
        AfterHashForTests?.Invoke(path, number);
        var format = FileTypeDetector.Detect(path);

        string status;
        string? detail;
        string? source = null;
        IReadOnlyList<PiiDiscoveryDetector.DetectionMatch>? matches = null;
        if (detectorConfig is null)
        {
            status = BrowserUploadScanStatuses.NotEnabled;
            detail = "no browser upload policy: file content is not scanned";
        }
        else
        {
            (status, detail, source, matches) = ScanContent(path, format, before.Size, detectorConfig);
        }

        var after = Stat(path);
        var changed = hash.SkipCode == HashSkipCodes.ChangedWhileHashing
            || before.Size != after.Size || before.ModifiedUtc != after.ModifiedUtc;
        if (changed)
        {
            detail = "the file changed while it was being read; results may not match what was selected";
        }
        return new Attempt(number, after.Size ?? before.Size, after.ModifiedUtc ?? before.ModifiedUtc, hash, format, status, detail, source, matches, changed);
    }

    private static (long? Size, DateTime? ModifiedUtc) Stat(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            return fi.Exists ? (fi.Length, fi.LastWriteTimeUtc) : (null, null);
        }
        catch (Exception)
        {
            return (null, null);
        }
    }

    private (string Status, string? Detail, string? Source, IReadOnlyList<PiiDiscoveryDetector.DetectionMatch>? Matches) ScanContent(
        string path, string? format, long? size, PiiDiscoveryDetector.DetectorConfig config)
    {
        switch (format)
        {
            case null:
                return (BrowserUploadScanStatuses.Unreadable, "the file could not be opened (gone, locked or access denied)", null, null);
            case "empty":
                return (BrowserUploadScanStatuses.Completed, "empty file", "text", Array.Empty<PiiDiscoveryDetector.DetectionMatch>());
            case "pptx":
                return (BrowserUploadScanStatuses.UnsupportedFormat, "PowerPoint content is not scanned", null, null);
            case "ole2":
                return (BrowserUploadScanStatuses.UnsupportedFormat, "legacy (pre-2007) or password-protected Office file; content is not scanned", null, null);
            case "zip":
                return (BrowserUploadScanStatuses.UnsupportedFormat, "archive contents are not scanned", null, null);
            case "png" or "jpeg" or "gif":
                return (BrowserUploadScanStatuses.UnsupportedFormat, "images are not scanned (no OCR)", null, null);
            case "exe" or "dll":
                return (BrowserUploadScanStatuses.UnsupportedFormat, "executables are not scanned", null, null);
            case "text" or "csv" or "json" or "docx" or "xlsx" or "pdf":
                break;
            default:
                return (BrowserUploadScanStatuses.UnsupportedFormat, "unrecognized format; content is not scanned", null, null);
        }

        var isDocument = format is "docx" or "xlsx" or "pdf";
        if (isDocument && size > _limits.DocumentMaxBytes)
        {
            return (BrowserUploadScanStatuses.TooLarge, $"{format} file is over the {_limits.DocumentMaxBytes / (1024 * 1024)} MB scan limit", null, null);
        }

        // Extraction and detection run with a wall-clock budget. Every
        // extractor is itself bounded (TextExtractionLimits), so a timed-out
        // task still finishes on its own; its result is simply not used.
        var work = Task.Run(() => isDocument ? ExtractDocument(path, format!) : ReadText(path));
        try
        {
            if (!work.Wait(_limits.ScanTimeout))
            {
                return (BrowserUploadScanStatuses.Timeout, $"scan did not finish within {_limits.ScanTimeout.TotalSeconds:0} s", null, null);
            }
        }
        catch (AggregateException ex)
        {
            return (BrowserUploadScanStatuses.Failed, $"scan failed ({ex.InnerException?.GetType().Name ?? "error"})", null, null);
        }

        var (status, detail, text) = work.Result;
        if (text is null)
        {
            return (status, detail, null, null);
        }

        var source = isDocument ? format : "text";
        try
        {
            var matches = PiiDiscoveryDetector.Scan(text, config);
            return (status, detail, source, matches);
        }
        catch (Exception ex)
        {
            return (BrowserUploadScanStatuses.Failed, $"PII detection failed ({ex.GetType().Name})", source, null);
        }
    }

    private (string Status, string? Detail, string? Text) ExtractDocument(string path, string format)
    {
        var r = DocumentTextExtractors.Extract(path, format, _limits.Extraction);
        return r.Status switch
        {
            TextExtractionStatus.Extracted when format == "pdf" && string.IsNullOrWhiteSpace(r.Text) =>
                (BrowserUploadScanStatuses.UnsupportedFormat, "PDF has no text layer (scanned image?); OCR is not performed", null),
            TextExtractionStatus.Extracted => r.Truncated
                ? (BrowserUploadScanStatuses.Partial, "text extraction stopped at a limit; the rest was not scanned", r.Text)
                : (BrowserUploadScanStatuses.Completed, null, r.Text),
            TextExtractionStatus.Encrypted => (BrowserUploadScanStatuses.Encrypted, r.Reason, null),
            TextExtractionStatus.Corrupt => (BrowserUploadScanStatuses.Corrupt, r.Reason, null),
            TextExtractionStatus.TooLarge => (BrowserUploadScanStatuses.TooLarge, r.Reason, null),
            TextExtractionStatus.Unreadable => (BrowserUploadScanStatuses.Unreadable, r.Reason, null),
            _ => (BrowserUploadScanStatuses.UnsupportedFormat, r.Reason, null),
        };
    }

    private (string Status, string? Detail, string? Text) ReadText(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan);
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            var max = Math.Max(1, _limits.TextMaxChars);
            var buffer = new char[Math.Min(max, 64 * 1024)];
            var text = new StringBuilder();
            int read;
            while (text.Length < max && (read = reader.Read(buffer, 0, Math.Min(buffer.Length, max - text.Length))) > 0)
            {
                text.Append(buffer, 0, read);
            }
            var truncated = reader.Peek() >= 0;
            return truncated
                ? (BrowserUploadScanStatuses.Partial, $"only the first {max} characters were scanned", text.ToString())
                : (BrowserUploadScanStatuses.Completed, null, text.ToString());
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return (BrowserUploadScanStatuses.Unreadable, "the file no longer exists", null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (BrowserUploadScanStatuses.Unreadable, "the file could not be read (locked or access denied)", null);
        }
    }

    // Evidence codes carry [a-z0-9] only (the manager refuses anything else),
    // so an odd extension can never make a whole batch unacceptable.
    private static string Short(string s)
    {
        var t = new string(s.ToLowerInvariant().Where(c => c is >= 'a' and <= 'z' or >= '0' and <= '9').Take(16).ToArray());
        return t.Length == 0 ? "none" : t;
    }
}

// ---------------------------------------------------------------------------
// Policy evaluation
// ---------------------------------------------------------------------------

public sealed record BrowserUploadDecision(
    string PolicySource,
    string? PolicyId,
    string? PolicyVersion,
    string? ConfiguredAction,
    string Decision,
    string Reason,
    string? MatchedRule,
    string EffectiveAction,
    string EnforcementStatus);

public static class BrowserUploadPolicyEvaluator
{
    // Deterministic, first match wins:
    //   1 blocked destination      -> action
    //   2 blocked file category    -> action
    //   2b file over max_file_size -> action
    //   3 allowed destination      -> allow (a sanctioned destination)
    //   4 sensitive content        -> action  (classification >= min and >= pii_min_findings)
    //   5 allowed file category    -> allow
    //   6 incomplete content scan  -> incomplete_scan_action
    //   7 no page host observed    -> unknown_destination_action
    //   8 otherwise                -> allow
    // "action" is the policy's configured action: monitor and warn recommend
    // "warn", block recommends "block". Destination rules only match a host
    // that was actually observed. topHost (Phase 2: the top-level page of an
    // embedded upload frame) can only make a blocked-destination rule match,
    // never an allow rule.
    public static BrowserUploadDecision Evaluate(
        BrowserUploadPolicySnapshot snapshot, BrowserUploadFileAnalysis file, BrowserUploadDestinationInfo destination, string? topHost = null)
    {
        if (!snapshot.Active)
        {
            return new BrowserUploadDecision("none", null, null, null, BrowserUploadActions.Allow, BrowserUploadDecisionReasons.NoPolicy,
                null, BrowserUploadActions.Monitor, BrowserUploadEnforcement.NotRequested);
        }

        var s = snapshot.Settings;
        var violation = s.Action == BrowserUploadActions.Block ? BrowserUploadActions.Block : BrowserUploadActions.Warn;

        (string Decision, string Reason, string? Rule)? hit = null;
        if ((BrowserUploadDestination.FirstMatch(destination.Host, s.BlockedDestinations)
             ?? BrowserUploadDestination.FirstMatch(topHost, s.BlockedDestinations)) is { } blockedHost)
        {
            hit = (violation, BrowserUploadDecisionReasons.BlockedDestination, $"destination:{blockedHost}");
        }
        else if (s.BlockedFileCategories.Contains(file.FileCategory))
        {
            hit = (violation, BrowserUploadDecisionReasons.BlockedFileCategory, $"file_category:{file.FileCategory}");
        }
        else if (s.MaxFileSizeBytes is { } max && file.Size > max)
        {
            hit = (violation, BrowserUploadDecisionReasons.FileTooLarge, $"max_file_size:{max / (1024 * 1024)}mb");
        }
        else if (BrowserUploadDestination.FirstMatch(destination.Host, s.AllowedDestinations) is { } allowedHost)
        {
            hit = (BrowserUploadActions.Allow, BrowserUploadDecisionReasons.AllowedDestination, $"destination:{allowedHost}");
        }
        else if (BrowserUploadClassifications.Rank(file.Classification) >= BrowserUploadClassifications.Rank(s.MinClassification)
                 && file.PiiTotal >= s.PiiMinFindings)
        {
            hit = (violation, BrowserUploadDecisionReasons.SensitiveContent, $"classification:{file.Classification}");
        }
        else if (s.AllowedFileCategories.Contains(file.FileCategory))
        {
            hit = (BrowserUploadActions.Allow, BrowserUploadDecisionReasons.AllowedFileCategory, $"file_category:{file.FileCategory}");
        }
        else if (file.ScanIncomplete && s.IncompleteScanAction != BrowserUploadActions.Allow)
        {
            hit = (s.IncompleteScanAction, BrowserUploadDecisionReasons.IncompleteScan, $"scan:{file.ContentScanStatus}");
        }
        else if (destination.Host is null && s.UnknownDestinationAction != BrowserUploadActions.Allow)
        {
            hit = (s.UnknownDestinationAction, BrowserUploadDecisionReasons.UnknownDestination, null);
        }

        var (decision, reason, rule) = hit ?? (BrowserUploadActions.Allow, BrowserUploadDecisionReasons.DefaultAllow, null);
        return new BrowserUploadDecision(
            BrowserUploadPolicyTypes.MonitorBrowserUploads, snapshot.PolicyId, snapshot.PolicyVersion, s.Action,
            decision, reason, rule, EffectiveAction(decision, s.Action), EnforcementFor(decision));
    }

    // Phase 1 can only record and alert. Never "block".
    public static string EffectiveAction(string decision, string configuredAction) =>
        decision == BrowserUploadActions.Allow || configuredAction == BrowserUploadActions.Monitor
            ? BrowserUploadActions.Monitor
            : BrowserUploadActions.Warn;

    public static string EnforcementFor(string decision) =>
        decision == BrowserUploadActions.Block ? BrowserUploadEnforcement.BlockNotSupported : BrowserUploadEnforcement.NotRequested;
}

// ---------------------------------------------------------------------------
// Risk
// ---------------------------------------------------------------------------

public sealed record BrowserUploadRisk(int Score, string Band, IReadOnlyList<BrowserUploadRiskFactor> Factors);

public static class BrowserUploadRiskScorer
{
    // A 0-100 policy heuristic, not a probability of exfiltration. Each
    // factor counts once and the factors add up to the score; the largest
    // possible sum is exactly 100 (40 + 10 + 20 + 15 + 10 + 5).
    public static BrowserUploadRisk Score(BrowserUploadFileAnalysis file, BrowserUploadDestinationInfo destination, BrowserUploadDecision decision)
    {
        var f = new List<BrowserUploadRiskFactor>();
        if (file.Classification == BrowserUploadClassifications.Restricted)
            f.Add(new("content:restricted", 40, "restricted content (checksum-validated or bulk personal data)"));
        else if (file.Classification == BrowserUploadClassifications.Confidential)
            f.Add(new("content:confidential", 25, "personal or sensitive data found in the file"));
        if (file.PiiBulk)
            f.Add(new("content:bulk_pii", 10, "many records of one kind of personal data"));

        if (decision.Reason == BrowserUploadDecisionReasons.BlockedDestination)
            f.Add(new("destination:blocked", 20, "the page is a blocked destination"));
        else if (destination.Category == "known_upload_service")
            f.Add(new("destination:upload_service", 10, "the page is a known file-sharing / upload service"));
        else if (destination.Host is null)
            f.Add(new("destination:unknown", 5, "the page could not be identified"));

        if (decision.Reason == BrowserUploadDecisionReasons.BlockedFileCategory)
            f.Add(new("file:blocked_category", 15, "the file type is blocked by policy"));
        if (file.ExtensionMismatch)
            f.Add(new("file:extension_mismatch", 10, "the file's content does not match its extension"));
        if (file.ScanIncomplete)
            f.Add(new("scan:incomplete", 5, "the content was not fully scanned"));

        var score = Math.Clamp(f.Sum(x => x.Points), 0, 100);
        return new BrowserUploadRisk(score, Band(score), f);
    }

    public static string Band(int score) => score >= 75 ? "critical" : score >= 50 ? "high" : score >= 25 ? "medium" : "low";
}

// ---------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------

public static class BrowserUploadEventBuilder
{
    public static BrowserUploadEventItem Build(
        BrowserFileDialogDetection detection,
        BrowserUploadDestinationInfo destination,
        BrowserUploadFileAnalysis file,
        BrowserUploadDecision decision,
        BrowserUploadRisk risk,
        BrowserUploadPolicySnapshot snapshot,
        bool reportFullPath,
        DateTime evaluatedAtUtc,
        string? eventId = null)
    {
        var knownService = destination.Category == "known_upload_service";
        var confidence = knownService ? BrowserUploadConfidence.High : BrowserUploadConfidence.Medium;

        var notes = new StringBuilder("A file was selected in a browser file-picker dialog (the dialog may have been cancelled; ");
        notes.Append("whether the file was uploaded is not known).");
        if (destination.Host is not null)
        {
            notes.Append(CultureInfo.InvariantCulture, $" The browser was showing {destination.Host}");
            notes.Append(knownService ? ", a known file-sharing / upload service." : ".");
        }
        else
        {
            notes.Append(" The page could not be identified.");
        }
        if (decision.EnforcementStatus == BrowserUploadEnforcement.BlockNotSupported)
        {
            notes.Append(' ').Append(BrowserUploadEnforcement.BlockNotSupportedDetail);
        }

        var evidence = new List<string> { BrowserUploadEvidence.ObservedFileSelection };
        if (destination.Host is not null) evidence.Add(BrowserUploadEvidence.BrowserPageObserved);
        if (knownService) evidence.Add(BrowserUploadEvidence.DestinationInferred);

        var alert = snapshot.Active
            ? decision.EffectiveAction == BrowserUploadActions.Warn || risk.Score >= snapshot.Settings.AlertMinRisk
            : confidence is BrowserUploadConfidence.Medium or BrowserUploadConfidence.High; // pre-Phase 1 behavior without a policy

        var fileName = detection.SelectedFilePath is null ? null : SafeFileName(detection.SelectedFilePath);

        return new BrowserUploadEventItem(
            BrowserProcessName: detection.BrowserProcessName,
            BrowserProcessId: detection.BrowserProcessId,
            SelectedFilePath: reportFullPath ? detection.SelectedFilePath : null,
            SelectedFileName: fileName,
            SelectedFileExtension: detection.SelectedFileExtension?.ToLowerInvariant(),
            Confidence: confidence,
            Notes: notes.ToString(),
            OccurredAt: detection.TimestampUtc.ToString("O"),
            CorroboratingDomain: knownService ? destination.Host : null)
        {
            EventId = eventId ?? Guid.NewGuid().ToString(),
            SchemaVersion = BrowserUploadSchema.Version,
            BrowserFamily = BrowserUploadDestination.BrowserFamily(detection.BrowserProcessName),
            Evidence = evidence,
            UploadStatus = BrowserUploadEvidence.UploadStatusUnknown,
            DestinationHost = destination.Host,
            DestinationSource = destination.Source,
            DestinationConfidence = destination.Confidence,
            DestinationCategory = destination.Category,
            PathHash = file.PathHash,
            FileLocation = file.FileLocation,
            FileSize = file.Size,
            FileModifiedAt = file.ModifiedUtc?.ToString("O"),
            DetectedFormat = file.DetectedFormat,
            FileCategory = file.FileCategory,
            FileCategorySource = file.FileCategorySource,
            ExtensionMismatch = file.ExtensionMismatch,
            MonitoredExtension = file.ClassificationEvidence.Any(e => e.StartsWith("extension:", StringComparison.Ordinal)),
            IsLink = file.IsLink,
            MetadataStatus = file.MetadataStatus,
            HashAlgorithm = "sha256",
            Sha256 = file.Sha256,
            HashStatus = file.HashStatus,
            HashSkipReason = file.HashSkipReason,
            ContentScanStatus = file.ContentScanStatus,
            ContentScanDetail = Truncate(file.ContentScanDetail, 200),
            ContentSource = file.ContentSource,
            ScanAttempts = file.ScanAttempts,
            ScannedAt = file.ScannedAtUtc.ToString("O"),
            Classification = file.Classification,
            ClassificationBasis = file.ClassificationBasis,
            ClassificationEvidence = file.ClassificationEvidence.ToList(),
            PiiScanStatus = file.PiiScanStatus,
            PiiFindings = file.PiiFindings.ToList(),
            PiiTotal = file.PiiTotal,
            PolicySource = decision.PolicySource,
            PolicyId = decision.PolicyId,
            PolicyVersion = decision.PolicyVersion,
            PolicyHash = snapshot.ResolvedHash is null ? null : Truncate(snapshot.ResolvedHash, 128),
            ConfiguredAction = decision.ConfiguredAction,
            PolicyDecision = decision.Decision,
            DecisionReason = decision.Reason,
            MatchedRule = Truncate(decision.MatchedRule, 100),
            EffectiveAction = decision.EffectiveAction,
            EnforcementStatus = decision.EnforcementStatus,
            EvaluatedAt = evaluatedAtUtc.ToString("O"),
            RiskScore = risk.Score,
            RiskBand = risk.Band,
            RiskFactors = risk.Factors.ToList(),
            Alert = alert,
        };
    }

    private static string? SafeFileName(string path)
    {
        try
        {
            var name = Path.GetFileName(path);
            return string.IsNullOrEmpty(name) ? null : Truncate(name, 255);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static string? Truncate(string? s, int max) => s is null || s.Length <= max ? s : s[..max];
}
