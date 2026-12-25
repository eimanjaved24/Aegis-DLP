using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services.Enforcement;
using EndpointDlp.Agent.Services.Policy;

namespace EndpointDlp.Agent.Services;

public interface IPrintEventSink
{
    void Enqueue(PrintEventItem item);
}

// A job seen for the first time, with what was done to it immediately.
public sealed class PendingPrintJob
{
    public required PrinterInfo Printer { get; init; }
    public required PrintDestination Destination { get; init; }
    public required SpoolJob Job { get; init; }
    public required string JobKey { get; init; }
    public required string EventId { get; init; }
    public required DateTimeOffset ObservedAt { get; init; }
    public required PrintPolicySnapshot Snapshot { get; init; }
    public required PrintJobFacts Facts { get; init; }
    public required PrintUserContext UserContext { get; init; }
    // Decided from metadata alone (content can't change it); null = needs content.
    public PrintDecision? PreDecision { get; init; }
    // The agent paused the job and must resume or delete it.
    public bool Held { get; set; }
    public string HoldResult { get; set; } = PrintHoldResults.None;
}

// Per job: hold (if enforcement may need it) -> wait for spooling -> inspect
// -> detect -> score -> evaluate -> delete or release -> one event. All
// Windows access goes through IPrintSpooler, so every branch here is
// unit-tested with a fake spooler.
public sealed class PrintJobProcessor
{
    public const string AppAttributionUnavailable = "unavailable: the print spooler does not report the submitting process";
    private static readonly TimeSpan RepeatWindow = TimeSpan.FromHours(1);

    private readonly IPrintSpooler _spooler;
    private readonly IPrintEventSink _sink;
    private readonly ILogger _logger;
    private readonly Func<DateTimeOffset> _now;
    private readonly TimeSpan _pollInterval;
    private readonly ConcurrentDictionary<string, List<DateTimeOffset>> _recentSensitive = new(StringComparer.Ordinal);

    private readonly IPolicyEvaluationService _evaluator;
    private readonly IEnforcementEngine _enforcement;

    public PrintJobProcessor(IPrintSpooler spooler, IPrintEventSink sink, ILogger logger, Func<DateTimeOffset>? now = null, TimeSpan? pollInterval = null,
        IPolicyEvaluationService? evaluator = null, IEnforcementEngine? enforcement = null)
    {
        _evaluator = evaluator ?? PolicyEvaluationService.Shared;
        // Job deletion runs through the Central Enforcement Engine: Enforce()
        // below is the adapter's operation, unchanged.
        _enforcement = enforcement ?? new EnforcementEngine();
        _enforcement.Register(new PrintJobAdapter(operand => Enforce((PendingPrintJob)operand)));
        _spooler = spooler;
        _sink = sink;
        _logger = logger;
        _now = now ?? (() => DateTimeOffset.UtcNow);
        _pollInterval = pollInterval ?? TimeSpan.FromMilliseconds(250);
    }

    public static string JobKeyOf(string printerName, SpoolJob job) =>
        string.Create(CultureInfo.InvariantCulture,
            $"{printerName.ToLowerInvariant()}|{job.JobId}|{job.Submitted?.ToUnixTimeMilliseconds() ?? 0}");

    // Deterministic per machine + job: the same job observed again (a
    // repeated notification after a restart) yields the same event id, which
    // the manager ingests at most once.
    public static string EventIdOf(string jobKey)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(Environment.MachineName.ToLowerInvariant() + "|" + jobKey));
        hash[6] = (byte)((hash[6] & 0x0F) | 0x50); // version 5-style
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80); // RFC 4122 variant
        return new Guid(hash.AsSpan(0, 16)).ToString();
    }

    // Called on the notification thread the moment a job is first seen:
    // nothing slow happens here. Pauses the job when enforcement might delete
    // it, so it can't print while it is being judged.
    public PendingPrintJob? Observe(PrinterInfo printer, SpoolJob job, PrintPolicySnapshot snapshot)
    {
        if (!snapshot.WatchingActive) return null;

        var destination = PrintDestinationClassifier.Classify(printer);
        var session = _spooler.ResolveSession(job.UserName, job.MachineName);
        var userContext = new PrintUserContext(job.UserName, job.MachineName?.TrimStart('\\'), session.SessionId, session.Status,
            Application: null, ApplicationAttribution: AppAttributionUnavailable);
        var facts = new PrintJobFacts(printer.Name, job.UserName, AppName: null, AppAttributionReliable: false, destination.Type);
        var preDecision = PrintPolicyEvaluator.DependsOnContent(snapshot, facts)
            ? null
            : Decide(snapshot, facts, PrintVerdicts.Unclassified).Detail;
        var key = JobKeyOf(printer.Name, job);
        var pending = new PendingPrintJob
        {
            Printer = printer,
            Destination = destination,
            Job = job,
            JobKey = key,
            EventId = EventIdOf(key),
            ObservedAt = _now(),
            Snapshot = snapshot,
            Facts = facts,
            UserContext = userContext,
            PreDecision = preDecision,
        };

        var mayBlock = preDecision?.Action == PrintActions.Block
            || (preDecision is null && snapshot.Settings.HoldJobsForInspection);
        if (snapshot.EnforcementActive && mayBlock && !job.IsPaused)
        {
            var paused = _spooler.ControlJob(printer.Name, job.JobId, PrintJobCommand.Pause);
            pending.Held = paused.Ok;
            pending.HoldResult = paused.Ok ? PrintHoldResults.None : PrintHoldResults.HoldFailed;
            if (!paused.Ok)
                _logger.LogWarning("[PRINT] Could not pause job {Job} on '{Printer}' while deciding (Win32 error {Error}).", job.JobId, printer.Name, paused.Win32Error);
        }
        return pending;
    }

    public PrintEventItem? Process(PendingPrintJob pending, CancellationToken ct)
    {
        var snapshot = pending.Snapshot;
        var s = snapshot.Settings;

        var inspection = Inspect(pending, ct);
        var findings = inspection.Status is PrintInspectionStatuses.Inspected or PrintInspectionStatuses.PartiallyInspected
            ? PrintSensitiveDetector.Detect(inspection.Text, s.Detectors, s.MinConfidence)
            : Array.Empty<PrintFinding>();
        // The text is not kept past this point.
        var userKey = PrintRuleList.NormalizeUser(pending.Job.UserName) ?? "";
        var job = pending.Job;
        var risk = PrintRiskScorer.Score(findings, new PrintRiskContext(
            pending.Destination.Type, job.TotalPages > 0 ? (int)job.TotalPages : null, job.Copies, RecentSensitive(userKey)));
        var verdict = PrintPolicyEvaluator.VerdictOf(inspection.Status, findings.Count, risk.Score, s);
        if (verdict is PrintVerdicts.Sensitive or PrintVerdicts.Suspicious) RecordSensitive(userKey);

        var verdictEnvelope = Decide(snapshot, pending.Facts, verdict);
        var decision = verdictEnvelope.Detail!;
        var enforce = decision.Action == PrintActions.Block && snapshot.EnforcementActive;

        string enforcementResult;
        string? enforcementDetail = null;
        bool possibleLeakage;
        if (enforce)
        {
            (enforcementResult, enforcementDetail, possibleLeakage) = EnforceThroughEngine(pending, verdictEnvelope);
        }
        else
        {
            enforcementResult = PrintEnforcementResults.NotRequested;
            possibleLeakage = false;
            Release(pending);
        }

        var outcome = enforcementResult switch
        {
            PrintEnforcementResults.NotRequested => PrintOutcomes.Allowed,
            PrintEnforcementResults.Succeeded => PrintOutcomes.Blocked,
            _ => PrintOutcomes.Attempted,
        };

        var latest = _spooler.GetJob(pending.Printer.Name, job.JobId, out _);
        var item = BuildEvent(pending, inspection, findings, risk, decision, outcome, enforcementResult, enforcementDetail, possibleLeakage,
            lifecycle: latest?.Lifecycle ?? "gone") with
        {
            // Provenance only for a versioned policy (0059+ manager), the same
            // policy the event's policy_id names.
            PolicyVersion = verdictEnvelope.Provenance.PolicyVersion,
            PolicyContentHash = verdictEnvelope.Provenance.PolicyVersion is null ? null : verdictEnvelope.Provenance.ContentHash,
            PolicyDecisionId = verdictEnvelope.Provenance.PolicyVersion is null ? null : verdictEnvelope.DecisionId,
        };

        LogDecision(pending, decision, outcome, enforcementResult, inspection, risk);
        // Monitoring logs every job; enforcement alone logs only what it acted on.
        if (snapshot.ReportAllowedJobs || enforce)
        {
            try
            {
                _sink.Enqueue(item);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[PRINT] Failed to queue the event for job {Job} on '{Printer}'.", job.JobId, pending.Printer.Name);
            }
            return item;
        }
        return null;
    }

    // Shutdown / overflow: a held job that will not be processed is resumed
    // rather than left paused forever.
    // Through the central evaluator. A rule failure is rethrown: the caller's
    // existing error path releases the job unjudged (PrintPolicyRuleSet).
    private PolicyDecision<PrintDecision> Decide(PrintPolicySnapshot snapshot, PrintJobFacts facts, string verdict)
    {
        var d = _evaluator.Evaluate(PrintPolicyRuleSet.Instance, snapshot, new PrintEvaluationInput(facts, verdict));
        return d.Detail is null ? throw new PolicyEvaluationFailedException(d.Module, d.Explanation) : d;
    }

    public void ReleaseUnprocessed(PendingPrintJob pending)
    {
        if (!pending.Held) return;
        _logger.LogWarning("[PRINT] Releasing held job {Job} on '{Printer}' without a decision (monitor stopping or overloaded).", pending.Job.JobId, pending.Printer.Name);
        Release(pending);
    }

    private void Release(PendingPrintJob pending)
    {
        if (!pending.Held) return;
        var resumed = _spooler.ControlJob(pending.Printer.Name, pending.Job.JobId, PrintJobCommand.Resume);
        if (resumed.Ok || resumed.Win32Error == SpoolerCallResult.ErrorInvalidParameter)
        {
            pending.HoldResult = PrintHoldResults.Released;
        }
        else
        {
            pending.HoldResult = PrintHoldResults.ReleaseFailed;
            _logger.LogError("[PRINT] Could not resume held job {Job} on '{Printer}' (Win32 error {Error}); it stays paused.",
                pending.Job.JobId, pending.Printer.Name, resumed.Win32Error);
        }
        pending.Held = false;
    }

    private PrintInspectionResult Inspect(PendingPrintJob pending, CancellationToken ct)
    {
        var snapshot = pending.Snapshot;
        if (snapshot.LegacyBlockPrinting)
            return PrintInspectionResult.NotEnabled("legacy block_printing deletes every job without reading it");
        if (!snapshot.InspectionActive)
            return PrintInspectionResult.NotEnabled("content inspection is off (print_config.inspect_content)");
        // Enforcement only, allowed by rule, and allowed jobs aren't logged:
        // reading it would collect content for nothing.
        if (!snapshot.ReportAllowedJobs && pending.PreDecision?.Action == PrintActions.Allow)
            return PrintInspectionResult.NotEnabled("not needed: allowed by rule and allowed jobs are not logged");

        var timeout = TimeSpan.FromSeconds(snapshot.Settings.InspectTimeoutSeconds);
        var deadline = _now() + timeout;
        var job = pending.Job;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var current = _spooler.GetJob(pending.Printer.Name, job.JobId, out var error);
            if (current is null)
                return PrintInspectionResult.Unavailable(error == SpoolerCallResult.ErrorInvalidParameter || error == 0
                    ? "the job left the queue before it could be inspected"
                    : $"the job could not be read (Win32 error {error})");
            if (!current.IsSpooling) break;
            if (_now() >= deadline)
                return PrintInspectionResult.Failed($"spooling did not finish within {timeout.TotalSeconds:0} s");
            Thread.Sleep(_pollInterval);
        }

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(timeout);
        return PrintContentInspector.Inspect(
            () => _spooler.OpenSpoolFile(pending.Printer.Name, job.JobId, snapshot.Settings.MaxInspectBytes),
            new PrintInspectionLimits(MaxSpoolBytes: snapshot.Settings.MaxInspectBytes, TimeBudget: timeout),
            budget.Token);
    }

    // Deletes the job and reports only what Windows confirms.
    private (string Result, string? Detail, bool PossibleLeakage) Enforce(PendingPrintJob pending)
    {
        var name = pending.Printer.Name;
        var id = pending.Job.JobId;
        var before = _spooler.GetJob(name, id, out _);
        if (before is null)
        {
            pending.Held = false;
            return (PrintEnforcementResults.TooLate, "the job left the queue before it could be deleted (it may have printed)", true);
        }
        var started = before.HasStartedPrinting;
        if (!pending.Held && !before.IsPaused) _spooler.ControlJob(name, id, PrintJobCommand.Pause);

        var deleted = _spooler.ControlJob(name, id, PrintJobCommand.Delete);
        if (!deleted.Ok)
        {
            if (deleted.Win32Error == SpoolerCallResult.ErrorInvalidParameter)
            {
                pending.Held = false;
                return (PrintEnforcementResults.TooLate, "the job left the queue before it could be deleted (it may have printed)", true);
            }
            // Can't delete: don't leave our own pause behind as a silent block.
            Release(pending);
            return (PrintEnforcementResults.Failed, $"SetJob(DELETE) failed (Win32 error {deleted.Win32Error})", true);
        }

        var confirmed = false;
        for (var i = 0; i < 5 && !confirmed; i++)
        {
            var after = _spooler.GetJob(name, id, out _);
            confirmed = after is null || after.IsDeleting;
            if (!confirmed) Thread.Sleep(_pollInterval);
        }
        if (pending.Held) pending.HoldResult = PrintHoldResults.Deleted;
        pending.Held = false;
        if (!confirmed)
            return (PrintEnforcementResults.Unconfirmed, "SetJob(DELETE) returned success but the job is still queued", true);
        return started
            ? (PrintEnforcementResults.TooLate, "deleted, but the job had already started printing -- some output may have reached the printer", true)
            : (PrintEnforcementResults.Succeeded, pending.HoldResult == PrintHoldResults.Deleted ? "paused on arrival, then deleted" : "deleted", false);
    }

    private (string Result, string? Detail, bool PossibleLeakage) EnforceThroughEngine(PendingPrintJob pending, PolicyDecision<PrintDecision> verdict)
    {
        var p = verdict.Provenance;
        var result = _enforcement.Execute(new EnforcementRequest
        {
            RequestId = Guid.NewGuid().ToString(),
            Origin = EnforcementOrigins.LocalPolicy,
            SourceModule = "print",
            Action = EnforcementActions.Block,
            TargetType = EnforcementTargetTypes.PrintJob,
            TargetId = string.Create(CultureInfo.InvariantCulture, $"{pending.Printer.Name}|{pending.Job.JobId}"),
            Policy = new EnforcementPolicyRef(verdict.DecisionId, p.PolicyId, p.PolicyVersion, p.PolicyVersion is null ? null : p.ContentHash, verdict.Detail?.Reason),
            ReasonCode = verdict.Detail?.Reason,
            RequestedAt = _now(),
            LocalOperand = pending,
        });
        if (result.Data.TryGetValue(PrintJobAdapter.ResultKey, out var code))
        {
            result.Data.TryGetValue(PrintJobAdapter.DetailKey, out var detail);
            return (code, detail, result.Data.TryGetValue(PrintJobAdapter.LeakageKey, out var leak) && leak == "true");
        }
        // The engine did not run the adapter (rejected / unsupported / timed
        // out): never a silent block -- release the held job and say so.
        Release(pending);
        return (PrintEnforcementResults.Failed, "enforcement engine: " + result.ResultCode + " -- " + result.Explanation, true);
    }

    private int RecentSensitive(string user)
    {
        if (!_recentSensitive.TryGetValue(user, out var times)) return 0;
        lock (times)
        {
            times.RemoveAll(t => _now() - t > RepeatWindow);
            return times.Count;
        }
    }

    private void RecordSensitive(string user)
    {
        var times = _recentSensitive.GetOrAdd(user, _ => new List<DateTimeOffset>());
        lock (times)
        {
            times.Add(_now());
            if (times.Count > 100) times.RemoveRange(0, times.Count - 100);
        }
    }

    private PrintEventItem BuildEvent(
        PendingPrintJob p, PrintInspectionResult inspection, IReadOnlyList<PrintFinding> findings, PrintRiskResult risk, PrintDecision decision,
        string outcome, string enforcementResult, string? enforcementDetail, bool possibleLeakage, string lifecycle)
    {
        var job = p.Job;
        var printer = p.Printer;
        var snapshot = p.Snapshot;
        return new PrintEventItem(
            Outcome: outcome,
            DocumentName: Truncate(PrintTitleMasker.Mask(job.Document), 260),
            PrinterName: Truncate(printer.Name, 260)!,
            UserName: Truncate(job.UserName, 256),
            PageCount: job.TotalPages > 0 ? (int)job.TotalPages : null,
            OccurredAt: p.ObservedAt.ToString("O", CultureInfo.InvariantCulture),
            EventId: p.EventId,
            JobKey: Truncate(p.JobKey, 400),
            JobId: job.JobId,
            Lifecycle: lifecycle,
            Decision: decision.Action,
            DecisionReason: decision.Reason,
            MatchedRule: Truncate(decision.MatchedRule, 300),
            WouldBlock: decision.Action == PrintActions.Block && !snapshot.EnforcementActive,
            PolicySource: snapshot.PolicySource,
            PolicyHash: Truncate(snapshot.PolicyHash, 128),
            PolicyId: snapshot.PolicyIdFor(decision.Action),
            EnforcementResult: enforcementResult,
            EnforcementDetail: Truncate(enforcementDetail, 300),
            PossibleLeakage: possibleLeakage,
            HoldResult: p.HoldResult,
            DestinationType: p.Destination.Type,
            DestinationConfidence: p.Destination.Confidence,
            DestinationEvidence: Truncate(p.Destination.Evidence, 300),
            PrinterMeta: new PrintPrinterMeta(
                Truncate(printer.PrinterId, 260)!, Truncate(printer.ServerName, 260), Truncate(printer.ShareName, 260), Truncate(printer.PortName, 260),
                Truncate(printer.PortMonitor, 260), Truncate(printer.DriverName, 260), Truncate(printer.Datatype, 64),
                printer.IsNetwork, printer.IsShared, printer.IsLocal, (printer.Attributes & PrinterInfo.AttributeQueued) != 0,
                printer.MetadataStatus, Truncate(printer.MetadataError, 300)),
            DocumentMeta: new PrintDocumentMeta(
                job.Size > 0 ? job.Size : null, job.TotalPages > 0 ? (int)job.TotalPages : null, job.PagesPrinted > 0 ? (int)job.PagesPrinted : null,
                job.Copies, Truncate(job.Datatype, 64), inspection.SpoolFormat, SourcePathStatus: "not_provided_by_spooler",
                TitleAvailable: !string.IsNullOrEmpty(job.Document)),
            UserContext: p.UserContext with
            {
                UserName = Truncate(p.UserContext.UserName, 256),
                SubmittingMachine = Truncate(p.UserContext.SubmittingMachine, 260),
            },
            InspectionStatus: inspection.Status,
            InspectionDetail: Truncate(inspection.Detail, 300),
            Findings: findings.Select(f => new PrintFindingItem(f.Detector, f.Category, f.Confidence, Truncate(f.MaskedValue, 128)!, f.Count, Truncate(f.Reason, 160)!)).ToList(),
            Verdict: decision.Verdict,
            Confidence: risk.Confidence,
            RiskScore: risk.Score,
            RiskBand: risk.Band,
            RiskReasons: risk.Reasons.Select(r => new PrintRiskReasonItem(r.Code, r.Points, Truncate(r.Description, 160)!)).ToList(),
            SubmittedAt: job.Submitted?.ToString("O", CultureInfo.InvariantCulture),
            ObservedAt: p.ObservedAt.ToString("O", CultureInfo.InvariantCulture));
    }

    private void LogDecision(PendingPrintJob p, PrintDecision decision, string outcome, string enforcement, PrintInspectionResult inspection, PrintRiskResult risk)
    {
        // Metadata only: no document text, no finding values.
        var level = outcome == PrintOutcomes.Attempted ? LogLevel.Warning : LogLevel.Information;
        _logger.Log(level,
            "[PRINT] Job {Job} on '{Printer}' ({Destination}) by '{User}': {Decision} ({Reason}{Rule}) -> {Outcome}, enforcement {Enforcement}; inspection {Inspection}, verdict {Verdict}, risk {Risk} {Band}.",
            p.Job.JobId, p.Printer.Name, p.Destination.Type, p.Job.UserName ?? "unknown", decision.Action, decision.Reason,
            decision.MatchedRule is null ? "" : ", " + decision.MatchedRule, outcome, enforcement, inspection.Status, decision.Verdict, risk.Score, risk.Band);
    }

    private static string? Truncate(string? s, int max) => s is null ? null : s.Length <= max ? s : s[..max];
}
