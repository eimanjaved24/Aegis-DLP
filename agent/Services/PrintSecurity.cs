using System.Globalization;
using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services.Policy;

namespace EndpointDlp.Agent.Services;

// Print security: policy snapshot and settings, printer/destination
// classification, policy evaluation and risk scoring. Everything here is
// pure and deterministic (no Windows calls), so it is unit-tested without a
// printer; WindowsPrintSpooler and PrintJobMonitor feed it real spooler data.
//
// Three policy types configure printing, and nothing else does:
//   monitor_printing          watch every job, log allowed and blocked jobs
//   block_sensitive_printing  decide each job (rules, content, risk) and
//                             delete the ones the decision blocks
//   block_printing (legacy)   delete every job, exactly as before 0038
// Detection (seeing jobs), inspection (reading spool content) and
// enforcement (pausing/deleting) are separate switches -- see
// PrintPolicySnapshot.

public static class PrintPolicyTypes
{
    public const string MonitorPrinting = "monitor_printing";
    public const string BlockSensitivePrinting = "block_sensitive_printing";
    public const string LegacyBlockPrinting = "block_printing";
}

public static class PrintDestinations
{
    public const string LocalPhysical = "local_physical";
    public const string Network = "network";
    public const string File = "file";
    public const string PdfVirtual = "pdf_virtual";
    public const string XpsVirtual = "xps_virtual";
    public const string OtherVirtual = "other_virtual";
    public const string Unknown = "unknown";

    public static readonly IReadOnlyList<string> All = new[] { LocalPhysical, Network, File, PdfVirtual, XpsVirtual, OtherVirtual, Unknown };
}

public static class PrintActions
{
    public const string Allow = "allow";
    public const string Block = "block";

    public static readonly IReadOnlyList<string> All = new[] { Allow, Block };
}

public static class PrintInspectionStatuses
{
    public const string Inspected = "inspected";
    public const string PartiallyInspected = "partially_inspected";
    public const string UnsupportedFormat = "unsupported_format";
    public const string SourceUnavailable = "source_unavailable";
    public const string InspectionFailed = "inspection_failed";
    public const string NotEnabled = "not_enabled";

    public static readonly IReadOnlyList<string> All = new[] { Inspected, PartiallyInspected, UnsupportedFormat, SourceUnavailable, InspectionFailed, NotEnabled };
}

// What the content says about the job, given the policy's thresholds.
public static class PrintVerdicts
{
    public const string Sensitive = "sensitive";       // findings, risk >= block_min_risk
    public const string Suspicious = "suspicious";     // findings, alert_min_risk <= risk < block_min_risk
    public const string LowRisk = "low_risk";          // findings below alert_min_risk
    public const string Clean = "clean";               // fully inspected, nothing found
    public const string Unclassified = "unclassified"; // content not (fully) inspected and nothing found

    public static readonly IReadOnlyList<string> All = new[] { Sensitive, Suspicious, LowRisk, Clean, Unclassified };
}

public static class PrintDecisionReasons
{
    public const string LegacyBlockAll = "legacy_block_all";
    public const string BlockedPrinter = "blocked_printer";
    public const string BlockedUser = "blocked_user";
    public const string BlockedApp = "blocked_app";
    public const string BlockedDestination = "blocked_destination";
    public const string SensitiveContent = "sensitive_content";
    public const string SuspiciousContent = "suspicious_content";
    public const string UnclassifiedContent = "unclassified_content";
    public const string AllowedPrinter = "allowed_printer";
    public const string AllowedUser = "allowed_user";
    public const string AllowedApp = "allowed_app";
    public const string AllowedDestination = "allowed_destination";
    public const string DefaultAllow = "default_allow";
    public const string DefaultBlock = "default_block";

    public static readonly IReadOnlyList<string> All = new[]
    {
        LegacyBlockAll, BlockedPrinter, BlockedUser, BlockedApp, BlockedDestination, SensitiveContent, SuspiciousContent,
        UnclassifiedContent, AllowedPrinter, AllowedUser, AllowedApp, AllowedDestination, DefaultAllow, DefaultBlock,
    };
}

public static class PrintEnforcementResults
{
    public const string NotRequested = "not_requested"; // allowed (or would-block while enforcement is off)
    public const string Succeeded = "succeeded";        // deleted, confirmed, never seen printing
    public const string Failed = "failed";              // SetJob refused (access denied, spooler error); job still there
    public const string Unconfirmed = "unconfirmed";    // SetJob accepted but the job is still listed without a deleting flag
    public const string TooLate = "too_late";           // job already gone, or it had started printing before deletion

    public static readonly IReadOnlyList<string> All = new[] { NotRequested, Succeeded, Failed, Unconfirmed, TooLate };
}

// Whether the agent paused the job while deciding, and how that ended.
public static class PrintHoldResults
{
    public const string None = "none";
    public const string Released = "released";         // paused, then resumed (allowed)
    public const string ReleaseFailed = "release_failed"; // paused, resume failed: the job stays paused
    public const string HoldFailed = "hold_failed";    // pause refused; decided without a hold
    public const string Deleted = "deleted";           // paused, then deleted (blocked)

    public static readonly IReadOnlyList<string> All = new[] { None, Released, ReleaseFailed, HoldFailed, Deleted };
}

public static class PrintOutcomes
{
    public const string Allowed = "allowed";
    public const string Blocked = "blocked";     // deleted and confirmed
    public const string Attempted = "attempted"; // block decided, deletion failed / unconfirmed / too late
}

// Printer patterns ("\\printsrv\*", "Microsoft Print to PDF") and user
// patterns ("alice", "CORP\alice", "svc_*"): case-insensitive, '*' matches
// any run of characters. Users are compared by the user part only: the
// spooler reports job owners without a domain.
public sealed class PrintRuleList
{
    private readonly (string Pattern, Regex Regex)[] _rules;

    public PrintRuleList(IEnumerable<string>? patterns, Func<string, string?> normalize)
    {
        _rules = (patterns ?? Array.Empty<string>())
            .Select(normalize).Where(p => !string.IsNullOrEmpty(p)).Select(p => p!)
            .Distinct(StringComparer.Ordinal).Take(PrintSecuritySettings.MaxListEntries)
            .Select(p => (p, new Regex("^" + Regex.Escape(p).Replace(@"\*", ".*") + "$",
                RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.Singleline, TimeSpan.FromMilliseconds(50))))
            .ToArray();
    }

    public IReadOnlyList<string> Patterns => _rules.Select(r => r.Pattern).ToList();

    public int Count => _rules.Length;

    // The first matching pattern, or null.
    public string? Match(string? value)
    {
        if (string.IsNullOrEmpty(value)) return null;
        foreach (var (pattern, regex) in _rules)
        {
            try
            {
                if (regex.IsMatch(value)) return pattern;
            }
            catch (RegexMatchTimeoutException)
            {
                // a pathological pattern simply doesn't match
            }
        }
        return null;
    }

    public static string? NormalizePrinter(string? raw)
    {
        var v = raw?.Trim();
        return string.IsNullOrEmpty(v) || v.Length > 260 || v.Any(char.IsControl) ? null : v.ToLowerInvariant();
    }

    public static string? NormalizeUser(string? raw)
    {
        var v = raw?.Trim();
        if (string.IsNullOrEmpty(v) || v.Any(char.IsControl)) return null;
        v = v[(v.LastIndexOf('\\') + 1)..];
        var at = v.IndexOf('@');
        if (at > 0) v = v[..at];
        return v.Length is 0 or > 104 ? null : v.ToLowerInvariant();
    }

    public static string? NormalizeApp(string? raw)
    {
        var v = ClipboardApplications.Normalize(raw);
        return v == ClipboardApplications.Unknown ? null : v;
    }
}

// The effective print settings (print_config with defaults filled in).
public sealed record PrintSecuritySettings(
    bool InspectContent,
    IReadOnlySet<string> Detectors,
    double MinConfidence,
    int BlockMinRisk,
    int AlertMinRisk,
    string SensitiveAction,
    string SuspiciousAction,
    string UnclassifiedAction,
    string DefaultAction,
    bool AllowRulesOverrideSensitive,
    PrintRuleList AllowedPrinters,
    PrintRuleList BlockedPrinters,
    PrintRuleList AllowedUsers,
    PrintRuleList BlockedUsers,
    PrintRuleList AllowedApps,
    PrintRuleList BlockedApps,
    IReadOnlySet<string> AllowedDestinations,
    IReadOnlySet<string> BlockedDestinations,
    bool HoldJobsForInspection,
    long MaxInspectBytes,
    int InspectTimeoutSeconds)
{
    public const int MaxListEntries = 200;

    // Application rules can be stored (e.g. written directly to the database)
    // but never apply: the spooler does not report the submitting process.
    public bool HasUnenforceableAppRules => AllowedApps.Patterns.Count > 0 || BlockedApps.Patterns.Count > 0;
    public const double DefaultMinConfidence = 0.6;
    public const int DefaultBlockMinRisk = 50;
    public const int DefaultAlertMinRisk = 25;
    public const int DefaultMaxInspectMb = 50;
    public const int DefaultInspectTimeoutSeconds = 30;

    public static readonly PrintSecuritySettings Default = From(null, null, inspectDefault: false);

    // Keys from the blocking policy's config win, then the monitoring
    // policy's, then the default. inspect_content defaults to ON when
    // block_sensitive_printing is enabled (it cannot judge content without
    // it) and OFF for monitoring alone (no content is read unless asked).
    public static PrintSecuritySettings From(PrintConfig? blocking, PrintConfig? monitoring, bool inspectDefault)
    {
        T Pick<T>(Func<PrintConfig, T?> get, T fallback) where T : struct =>
            (blocking is null ? null : get(blocking)) ?? (monitoring is null ? null : get(monitoring)) ?? fallback;
        string Action(Func<PrintConfig, string?> get, string fallback)
        {
            var v = (blocking is null ? null : get(blocking)) ?? (monitoring is null ? null : get(monitoring));
            return v is PrintActions.Allow or PrintActions.Block ? v : fallback;
        }
        List<string>? List(Func<PrintConfig, List<string>?> get) =>
            (blocking is null ? null : get(blocking)) ?? (monitoring is null ? null : get(monitoring));
        IReadOnlySet<string> Destinations(Func<PrintConfig, List<string>?> get) =>
            (List(get) ?? new List<string>()).Where(PrintDestinations.All.Contains).ToHashSet(StringComparer.Ordinal);

        var detectors = List(c => c.Detectors) is { } d
            ? d.Where(PrintDetectors.All.Contains).ToHashSet(StringComparer.Ordinal)
            : PrintDetectors.All.ToHashSet(StringComparer.Ordinal);
        var minConfidence = Pick(c => c.MinConfidence, DefaultMinConfidence);

        return new PrintSecuritySettings(
            InspectContent: Pick(c => c.InspectContent, inspectDefault),
            Detectors: detectors,
            MinConfidence: double.IsFinite(minConfidence) ? Math.Clamp(minConfidence, 0, 1) : DefaultMinConfidence,
            BlockMinRisk: Math.Clamp(Pick(c => c.BlockMinRisk, DefaultBlockMinRisk), 0, 100),
            AlertMinRisk: Math.Clamp(Pick(c => c.AlertMinRisk, DefaultAlertMinRisk), 0, 100),
            SensitiveAction: Action(c => c.SensitiveAction, PrintActions.Block),
            SuspiciousAction: Action(c => c.SuspiciousAction, PrintActions.Allow),
            UnclassifiedAction: Action(c => c.UnclassifiedAction, PrintActions.Allow),
            DefaultAction: Action(c => c.DefaultAction, PrintActions.Allow),
            AllowRulesOverrideSensitive: Pick(c => c.AllowRulesOverrideSensitive, false),
            AllowedPrinters: new PrintRuleList(List(c => c.AllowedPrinters), PrintRuleList.NormalizePrinter),
            BlockedPrinters: new PrintRuleList(List(c => c.BlockedPrinters), PrintRuleList.NormalizePrinter),
            AllowedUsers: new PrintRuleList(List(c => c.AllowedUsers), PrintRuleList.NormalizeUser),
            BlockedUsers: new PrintRuleList(List(c => c.BlockedUsers), PrintRuleList.NormalizeUser),
            AllowedApps: new PrintRuleList(List(c => c.AllowedApps), PrintRuleList.NormalizeApp),
            BlockedApps: new PrintRuleList(List(c => c.BlockedApps), PrintRuleList.NormalizeApp),
            AllowedDestinations: Destinations(c => c.AllowedDestinations),
            BlockedDestinations: Destinations(c => c.BlockedDestinations),
            // Holding only matters for blocking: a monitoring policy's "don't
            // hold" must not let jobs print before the blocking policy decides.
            HoldJobsForInspection: (blocking is null ? monitoring?.HoldJobsForInspection : blocking.HoldJobsForInspection) ?? true,
            MaxInspectBytes: Math.Clamp(Pick(c => c.MaxInspectMb, DefaultMaxInspectMb), 1, 200) * 1024L * 1024L,
            InspectTimeoutSeconds: Math.Clamp(Pick(c => c.InspectTimeoutSeconds, DefaultInspectTimeoutSeconds), 5, 120));
    }

    public string Fingerprint => string.Join("|",
        InspectContent, string.Join(",", Detectors.OrderBy(x => x, StringComparer.Ordinal)),
        MinConfidence.ToString("0.00", CultureInfo.InvariantCulture), BlockMinRisk, AlertMinRisk,
        SensitiveAction, SuspiciousAction, UnclassifiedAction, DefaultAction, AllowRulesOverrideSensitive,
        string.Join(",", AllowedPrinters.Patterns), string.Join(",", BlockedPrinters.Patterns),
        string.Join(",", AllowedUsers.Patterns), string.Join(",", BlockedUsers.Patterns),
        string.Join(",", AllowedApps.Patterns), string.Join(",", BlockedApps.Patterns),
        string.Join(",", AllowedDestinations.OrderBy(x => x, StringComparer.Ordinal)),
        string.Join(",", BlockedDestinations.OrderBy(x => x, StringComparer.Ordinal)),
        HoldJobsForInspection, MaxInspectBytes, InspectTimeoutSeconds);
}

// One consistent view of the three print policies, applied atomically.
public sealed record PrintPolicySnapshot(
    bool MonitorPrinting,
    bool BlockSensitivePrinting,
    bool LegacyBlockPrinting,
    PrintSecuritySettings Settings,
    string? PolicyHash,
    string? MonitorPolicyId,
    string? BlockPolicyId,
    string? LegacyPolicyId,
    // Version and content hash of each policy (0059), for decision provenance.
    PolicyProvenance? MonitorProvenance = null,
    PolicyProvenance? BlockProvenance = null,
    PolicyProvenance? LegacyProvenance = null)
{
    public static readonly PrintPolicySnapshot Off = new(false, false, false, PrintSecuritySettings.Default, null, null, null, null);

    // The spooler is watched at all.
    public bool WatchingActive => MonitorPrinting || BlockSensitivePrinting || LegacyBlockPrinting;

    // Jobs may be paused/deleted.
    public bool EnforcementActive => BlockSensitivePrinting || LegacyBlockPrinting;

    // Allowed jobs are logged only by monitor_printing. Without it, the
    // enforcement policies report only the jobs they block (or fail to).
    public bool ReportAllowedJobs => MonitorPrinting;

    // Spool content is read only when print_config enables it, and never
    // for legacy block-all (every job is deleted regardless of content).
    public bool InspectionActive => Settings.InspectContent && (MonitorPrinting || BlockSensitivePrinting) && !LegacyBlockPrinting;

    public string? PolicyIdFor(string action) =>
        action == PrintActions.Block
            ? (LegacyBlockPrinting ? LegacyPolicyId : BlockPolicyId) ?? MonitorPolicyId
            : MonitorPolicyId ?? BlockPolicyId ?? LegacyPolicyId;

    // The provenance of the policy PolicyIdFor(action) names.
    public PolicyProvenance ProvenanceFor(string action) =>
        (action == PrintActions.Block
            ? (LegacyBlockPrinting ? LegacyProvenance : BlockProvenance) ?? MonitorProvenance
            : MonitorProvenance ?? BlockProvenance ?? LegacyProvenance)
        ?? PolicyProvenance.None with { ResolvedHash = PolicyHash };

    public string PolicySource =>
        LegacyBlockPrinting ? PrintPolicyTypes.LegacyBlockPrinting
        : BlockSensitivePrinting ? PrintPolicyTypes.BlockSensitivePrinting
        : PrintPolicyTypes.MonitorPrinting;

    public static PrintPolicySnapshot FromPolicies(IReadOnlyList<PolicyItem> policies, string? resolvedHash)
    {
        PolicyItem? Enabled(string type) => policies.FirstOrDefault(p => p.Type == type && p.Enabled);
        var monitor = Enabled(PrintPolicyTypes.MonitorPrinting);
        var block = Enabled(PrintPolicyTypes.BlockSensitivePrinting);
        var legacy = Enabled(PrintPolicyTypes.LegacyBlockPrinting);
        // A policy saved with every setting at its default has no print_config; it
        // is still the blocking policy, so From must not take it for absent.
        var blockConfig = block is null ? null : block.PrintConfig ?? new PrintConfig();
        var settings = PrintSecuritySettings.From(blockConfig, monitor?.PrintConfig, inspectDefault: block is not null);
        return new PrintPolicySnapshot(monitor is not null, block is not null, legacy is not null, settings, resolvedHash,
            monitor?.Id, block?.Id, legacy?.Id,
            monitor is null ? null : PolicyProvenance.Of(monitor, resolvedHash),
            block is null ? null : PolicyProvenance.Of(block, resolvedHash),
            legacy is null ? null : PolicyProvenance.Of(legacy, resolvedHash));
    }
}

// Holder read by the monitor's threads; replaced as a whole on policy sync.
public sealed class PrintPolicyState
{
    private volatile PrintPolicySnapshot _current = PrintPolicySnapshot.Off;

    public PrintPolicySnapshot Current => _current;

    public void Apply(PrintPolicySnapshot snapshot) => _current = snapshot;
}

// ------------------------------------------------------------------------------------------
// Printer / destination identification
// ------------------------------------------------------------------------------------------

// What the spooler reports for a printer (PRINTER_INFO_2 + the port's
// monitor from EnumPorts). Any field may be null when the API didn't
// provide it; MetadataStatus says how complete it is.
public sealed record PrinterInfo(
    string Name,
    string? ServerName,
    string? ShareName,
    string? PortName,
    string? DriverName,
    string? PortMonitor,
    string? PortDescription,
    string? Datatype,
    string? PrintProcessor,
    uint Attributes,
    string MetadataStatus,
    string? MetadataError = null)
{
    public const uint AttributeQueued = 0x1;   // "start printing after last page is spooled"
    public const uint AttributeShared = 0x8;
    public const uint AttributeNetwork = 0x10;
    public const uint AttributeLocal = 0x40;
    public const uint AttributeKeepPrinted = 0x100;
    public const uint AttributeWorkOffline = 0x400;

    public bool IsNetwork => (Attributes & AttributeNetwork) != 0 || Name.StartsWith(@"\\", StringComparison.Ordinal) || !string.IsNullOrEmpty(ServerName);
    public bool IsShared => (Attributes & AttributeShared) != 0;
    public bool IsLocal => (Attributes & AttributeLocal) != 0 && !IsNetwork;

    // Stable, normalized identifier: "\\srv\HR Laser" -> "srv/hr laser".
    public string PrinterId => Name.Trim().TrimStart('\\').Replace('\\', '/').ToLowerInvariant();

    public static PrinterInfo NameOnly(string name, string error) =>
        new(name, null, null, null, null, null, null, null, null, 0, "name_only", error);
}

public static class PrinterMetadataStatuses
{
    public const string Complete = "complete";
    public const string Partial = "partial";      // printer info read, port monitor unknown
    public const string NameOnly = "name_only";   // only the name (GetPrinter failed)
}

public sealed record PrintDestination(string Type, string Confidence, string Evidence);

public static class PrintDestinationClassifier
{
    private static readonly string[] KnownPdfDrivers =
    {
        "microsoft print to pdf", "adobe pdf converter", "pdfcreator", "cutepdf writer", "bullzip pdf printer",
        "foxit pdf printer driver", "foxit reader pdf printer driver", "nitro pdf driver", "pdf24", "doro pdf writer",
    };
    private static readonly Regex LocalPort = new(@"^(?:usb\d{3}|lpt\d:?|com\d:?|dot4_\d{3}|ne\d{2}:?)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex IpPort = new(@"^(?:ip_)?\d{1,3}(?:\.\d{1,3}){3}(?:_\d+)?(?::\d+)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex FilePathPort = new(@"^(?:[a-z]:\\|\\\\[^\\]+\\[^\\]+\\).*\.(?:prn|ps|pcl|txt|xps|oxps|pdf|bin|out)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // Uses the driver, port, port monitor and printer attributes -- never the
    // printer's display name (a queue called "HP LaserJet" may print to a file).
    public static PrintDestination Classify(PrinterInfo p)
    {
        var driver = (p.DriverName ?? "").Trim().ToLowerInvariant();
        var port = (p.PortName ?? "").Trim();
        var monitor = (p.PortMonitor ?? "").Trim().ToLowerInvariant();

        if (KnownPdfDrivers.Any(k => driver.StartsWith(k, StringComparison.Ordinal)))
            return new(PrintDestinations.PdfVirtual, "high", $"PDF printer driver ({p.DriverName})");
        if (driver.StartsWith("microsoft xps document writer", StringComparison.Ordinal) || port.Equals("XPSPort:", StringComparison.OrdinalIgnoreCase))
            return new(PrintDestinations.XpsVirtual, "high", $"XPS document writer ({p.DriverName ?? port})");
        if (driver.Contains("onenote", StringComparison.Ordinal) || port.Contains("onenote", StringComparison.OrdinalIgnoreCase))
            return new(PrintDestinations.OtherVirtual, "high", "OneNote virtual printer");
        if (driver == "microsoft shared fax driver" || port.Equals("SHRFAX:", StringComparison.OrdinalIgnoreCase))
            return new(PrintDestinations.OtherVirtual, "high", "fax printer");
        if (driver.Contains("pdf", StringComparison.Ordinal))
            return new(PrintDestinations.PdfVirtual, "medium", $"driver name mentions PDF ({p.DriverName})");
        if (driver == "microsoft software printer driver")
            return new(PrintDestinations.OtherVirtual, "medium", "Microsoft software (app) printer driver");
        if (port.Equals("nul:", StringComparison.OrdinalIgnoreCase) || port.Equals("nul", StringComparison.OrdinalIgnoreCase))
            return new(PrintDestinations.OtherVirtual, "medium", "NUL port (output discarded)");
        if (port.Equals("FILE:", StringComparison.OrdinalIgnoreCase) || port.Equals("PORTPROMPT:", StringComparison.OrdinalIgnoreCase))
            return new(PrintDestinations.File, "high", $"print-to-file port ({port})");
        if (FilePathPort.IsMatch(port))
            return new(PrintDestinations.File, "high", "port is a file path");

        if (p.IsNetwork)
            return new(PrintDestinations.Network, "high",
                string.IsNullOrEmpty(p.ServerName)
                    ? "network printer connection; the device behind the print server is not visible to this endpoint"
                    : $"printer connection on print server {p.ServerName}; the device behind the server is not visible to this endpoint");
        if (monitor.Contains("tcp/ip", StringComparison.Ordinal) || IpPort.IsMatch(port))
            return new(PrintDestinations.Network, "high", "standard TCP/IP port (network device)");
        if (monitor.Contains("wsd", StringComparison.Ordinal) || port.StartsWith("WSD", StringComparison.OrdinalIgnoreCase))
            return new(PrintDestinations.Network, "medium", "WSD port (network-discovered device)");
        if (monitor.Contains("ipp", StringComparison.Ordinal) || port.StartsWith("http", StringComparison.OrdinalIgnoreCase))
            return new(PrintDestinations.Network, "medium", "IPP/HTTP port");
        if (LocalPort.IsMatch(port))
            return new(PrintDestinations.LocalPhysical, "high", $"local device port ({port.ToUpperInvariant()})");

        return new(PrintDestinations.Unknown, "low",
            p.MetadataStatus == PrinterMetadataStatuses.NameOnly ? "printer metadata unavailable" : "port/driver not recognized");
    }
}

// ------------------------------------------------------------------------------------------
// Policy evaluation
// ------------------------------------------------------------------------------------------

// What evaluation knows about a job. App is null unless attribution is
// reliable (the spooler does not report the submitting process, so in
// practice it is null and app rules never match -- see PrintUserContext).
public sealed record PrintJobFacts(string PrinterName, string? UserName, string? AppName, bool AppAttributionReliable, string DestinationType);

public sealed record PrintDecision(string Action, string Reason, string? MatchedRule, string Verdict);

// What a print decision is made on: the job's facts and the content verdict.
public sealed record PrintEvaluationInput(PrintJobFacts Facts, string Verdict);

// Print rules as registered with the central evaluator; pure delegation to
// PrintPolicyEvaluator.
public sealed class PrintPolicyRuleSet : IPolicyRuleSet<PrintPolicySnapshot, PrintEvaluationInput, PrintDecision>
{
    public static readonly PrintPolicyRuleSet Instance = new();
    public string Module => "print";
    // Attributed like the event's policy_id: a block to the block (or legacy)
    // policy, anything else to the monitor policy.
    public PolicyProvenance ProvenanceOf(PrintPolicySnapshot s, PrintDecision? d) => s.ProvenanceFor(d?.Action ?? PrintActions.Allow);
    public bool Applies(PrintPolicySnapshot s) => s.WatchingActive;
    public string EnforcementModeOf(PrintPolicySnapshot s) => s.EnforcementActive ? PolicyEnforcementModes.Enforced : PolicyEnforcementModes.Observational;
    public PrintDecision Evaluate(PrintPolicySnapshot s, PrintEvaluationInput i) => PrintPolicyEvaluator.Evaluate(s, i.Facts, i.Verdict);
    public (string Action, string ModuleAction, string Reason, string Explanation, string? MatchedRule) Describe(PrintDecision d) => (
        d.Action == PrintActions.Block ? PolicyActions.Block : PolicyActions.Allow,
        d.Action, d.Reason, $"{d.Action} ({d.Reason}{(d.MatchedRule is null ? "" : ": " + d.MatchedRule)}; verdict {d.Verdict})", d.MatchedRule);
    // Print has no fail-open/fail-closed setting for its rules. When they
    // threw before, the job was released unjudged (PrintJobMonitor); the
    // processor rethrows into that same path.
    public PrintDecision? OnEvaluationFailure(PrintPolicySnapshot s, PrintEvaluationInput i, Exception e) => null;
}

public static class PrintPolicyEvaluator
{
    // Deterministic precedence (first match wins):
    //   1. legacy block_printing                    -> block (every job)
    //   2. explicit block rule (printer, user, app*, destination) -> block
    //   3. sensitive content, unless an allow rule matches AND
    //      allow_rules_override_sensitive is on      -> sensitive_action
    //   4. explicit allow rule                       -> allow
    //   5. suspicious content                        -> suspicious_action
    //   6. content not inspected (unclassified)      -> unclassified_action
    //   7. default_action (clean and low-risk jobs)
    // (*) app rules only when attribution is reliable.
    // Block rules always beat allow rules; an allow rule never exempts a job
    // from sensitive-content blocking unless the admin explicitly enabled
    // allow_rules_override_sensitive.
    public static PrintDecision Evaluate(PrintPolicySnapshot snapshot, PrintJobFacts job, string verdict)
    {
        var s = snapshot.Settings;
        if (snapshot.LegacyBlockPrinting)
            return new(PrintActions.Block, PrintDecisionReasons.LegacyBlockAll, "block_printing", verdict);

        var app = job.AppAttributionReliable ? job.AppName : null;
        if (s.BlockedPrinters.Match(job.PrinterName) is { } bp) return new(PrintActions.Block, PrintDecisionReasons.BlockedPrinter, "printer:" + bp, verdict);
        if (s.BlockedUsers.Match(PrintRuleList.NormalizeUser(job.UserName)) is { } bu) return new(PrintActions.Block, PrintDecisionReasons.BlockedUser, "user:" + bu, verdict);
        if (s.BlockedApps.Match(app) is { } ba) return new(PrintActions.Block, PrintDecisionReasons.BlockedApp, "app:" + ba, verdict);
        if (s.BlockedDestinations.Contains(job.DestinationType))
            return new(PrintActions.Block, PrintDecisionReasons.BlockedDestination, "destination:" + job.DestinationType, verdict);

        var allow =
            s.AllowedPrinters.Match(job.PrinterName) is { } ap ? (PrintDecisionReasons.AllowedPrinter, "printer:" + ap)
            : s.AllowedUsers.Match(PrintRuleList.NormalizeUser(job.UserName)) is { } au ? (PrintDecisionReasons.AllowedUser, "user:" + au)
            : s.AllowedApps.Match(app) is { } aa ? (PrintDecisionReasons.AllowedApp, "app:" + aa)
            : s.AllowedDestinations.Contains(job.DestinationType) ? (PrintDecisionReasons.AllowedDestination, "destination:" + job.DestinationType)
            : ((string Reason, string Rule)?)null;

        if (verdict == PrintVerdicts.Sensitive && !(allow is not null && s.AllowRulesOverrideSensitive))
            return new(s.SensitiveAction, PrintDecisionReasons.SensitiveContent, null, verdict);
        if (allow is { } a)
            return new(PrintActions.Allow, a.Reason, a.Rule, verdict);
        if (verdict == PrintVerdicts.Suspicious)
            return new(s.SuspiciousAction, PrintDecisionReasons.SuspiciousContent, null, verdict);
        if (verdict == PrintVerdicts.Unclassified)
            return new(s.UnclassifiedAction, PrintDecisionReasons.UnclassifiedContent, null, verdict);
        return s.DefaultAction == PrintActions.Block
            ? new(PrintActions.Block, PrintDecisionReasons.DefaultBlock, null, verdict)
            : new(PrintActions.Allow, PrintDecisionReasons.DefaultAllow, null, verdict);
    }

    // True when the decision depends on what the content turns out to be --
    // i.e. inspecting can change the outcome.
    public static bool DependsOnContent(PrintPolicySnapshot snapshot, PrintJobFacts job) =>
        PrintVerdicts.All.Select(v => Evaluate(snapshot, job, v).Action).Distinct().Count() > 1;

    public static string VerdictOf(string inspectionStatus, int findingCount, int riskScore, PrintSecuritySettings s)
    {
        if (findingCount > 0)
        {
            return riskScore >= s.BlockMinRisk ? PrintVerdicts.Sensitive
                : riskScore >= s.AlertMinRisk ? PrintVerdicts.Suspicious
                : PrintVerdicts.LowRisk;
        }
        // Nothing found only means "clean" when everything was read.
        return inspectionStatus == PrintInspectionStatuses.Inspected ? PrintVerdicts.Clean : PrintVerdicts.Unclassified;
    }
}

// ------------------------------------------------------------------------------------------
// Risk scoring (separate from policy: the same score is compared to the
// configured thresholds by VerdictOf)
// ------------------------------------------------------------------------------------------

public sealed record PrintRiskReason(string Code, int Points, string Description);

public sealed record PrintRiskResult(int Score, string Band, double Confidence, IReadOnlyList<PrintRiskReason> Reasons);

// Context the scorer may use. Missing values (null) add nothing.
public sealed record PrintRiskContext(string DestinationType, int? Pages, int? Copies, int RecentSensitiveJobsByUser);

public static class PrintRiskScorer
{
    public static string BandOf(int score) => score switch
    {
        >= 75 => "critical",
        >= 50 => "high",
        >= 25 => "medium",
        _ => "low",
    };

    public static int ContentBase(string detector) => detector switch
    {
        PrintDetectors.PrivateKey => 65,
        PrintDetectors.ApiKey or PrintDetectors.Secret or PrintDetectors.Jwt or PrintDetectors.BearerToken
            or PrintDetectors.Password or PrintDetectors.ConnectionString => 60,
        PrintDetectors.CardNumber => 55,
        PrintDetectors.Iban or PrintDetectors.BankAccount => 50,
        PrintDetectors.NationalId => 45,
        PrintDetectors.Phone or PrintDetectors.Email => 10,
        _ => 0,
    };

    // score = top finding (base x (0.5 + 0.5 x confidence))
    //       + breadth  (+5 per further distinct high-value detector, max +15)
    //       + volume   (+2 per further distinct value of a high-value detector, max +10)
    //       + destination (file/PDF/XPS/other virtual +10, network +5, unknown/local 0)
    //       + size     (>= 20 pages +5, >= 100 pages +10; >= 5 copies +5)
    //       + repeat   (2nd sensitive job by the user within an hour +5, 3rd+ +10)
    // capped at 100. Capped at 49 when the strongest finding's confidence is
    // below 0.6 and at 74 below 0.8: weak evidence never reaches critical.
    // Contact details (email/phone, base 10) never count toward breadth or
    // volume, so a letter with a signature stays low. No findings -> 0:
    // destination, size and history only ever add to a finding's risk, and
    // missing metadata adds nothing.
    public static PrintRiskResult Score(IReadOnlyList<PrintFinding> findings, PrintRiskContext context)
    {
        if (findings.Count == 0)
            return new PrintRiskResult(0, BandOf(0), 0, Array.Empty<PrintRiskReason>());

        var reasons = new List<PrintRiskReason>();
        var confidence = Math.Round(findings.Max(f => f.Confidence), 2);
        var top = findings.OrderByDescending(Weighted).ThenBy(f => f.Detector, StringComparer.Ordinal).First();
        reasons.Add(new($"content:{top.Detector}", (int)Math.Round(Weighted(top)),
            $"{PrintDetectors.Label(top.Detector)} found (confidence {top.Confidence.ToString("0.00", CultureInfo.InvariantCulture)})"));

        var highValue = findings.Where(f => ContentBase(f.Detector) >= 40).ToList();
        var otherDetectors = highValue.Select(f => f.Detector).Distinct().Count(d => d != top.Detector);
        if (otherDetectors > 0)
            reasons.Add(new("content:breadth", Math.Min(15, 5 * otherDetectors), $"{otherDetectors} more kind(s) of sensitive data"));
        var extraValues = highValue.Count - highValue.Select(f => f.Detector).Distinct().Count();
        if (extraValues > 0)
            reasons.Add(new("content:volume", Math.Min(10, 2 * extraValues), $"{extraValues} more distinct sensitive value(s)"));

        switch (context.DestinationType)
        {
            case PrintDestinations.File or PrintDestinations.PdfVirtual or PrintDestinations.XpsVirtual or PrintDestinations.OtherVirtual:
                reasons.Add(new($"destination:{context.DestinationType}", 10, "printed to a file or virtual printer (a portable copy)"));
                break;
            case PrintDestinations.Network:
                reasons.Add(new("destination:network", 5, "printed to a network printer"));
                break;
        }

        if (context.Pages is >= 100) reasons.Add(new("size:pages_100", 10, $"{context.Pages} pages"));
        else if (context.Pages is >= 20) reasons.Add(new("size:pages_20", 5, $"{context.Pages} pages"));
        if (context.Copies is >= 5) reasons.Add(new("size:copies", 5, $"{context.Copies} copies"));

        if (context.RecentSensitiveJobsByUser >= 2) reasons.Add(new("behavior:repeated", 10, $"{context.RecentSensitiveJobsByUser} earlier sensitive jobs by this user within an hour"));
        else if (context.RecentSensitiveJobsByUser == 1) reasons.Add(new("behavior:repeated", 5, "an earlier sensitive job by this user within an hour"));

        var score = Math.Clamp(reasons.Sum(r => r.Points), 0, 100);
        var topConfidence = top.Confidence;
        if (topConfidence < 0.6) score = Math.Min(score, 49);
        else if (topConfidence < 0.8) score = Math.Min(score, 74);
        return new PrintRiskResult(score, BandOf(score), confidence, reasons);

        static double Weighted(PrintFinding f) => ContentBase(f.Detector) * (0.5 + 0.5 * f.Confidence);
    }
}
