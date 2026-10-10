using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using static EndpointDlp.Agent.Tests.PrintTestData;

namespace EndpointDlp.Agent.Tests;

// Per-job processing and the monitor's lifecycle, against a fake spooler:
// detection, monitoring vs. enforcement, inspection outcomes, enforcement
// results (success / failure / uncertainty / too late), deduplication,
// spooler restarts, printer changes and shutdown.
public class PrintJobProcessorTests
{
    private readonly FakeSpooler _spooler = new();
    private readonly ListSink _sink = new();
    private readonly PrinterInfo _printer = Printer();

    private PrintEventItem? Run(SpoolJob job, PrintPolicySnapshot snapshot) => PrintHarness.Run(_spooler, _sink, _printer, job, snapshot);

    private static readonly PrintConfig Inspect = new(InspectContent: true);

    private static byte[] SensitiveXps() => Xps(FixedPage("Customer form", $"Credit card: {CardGrouped} expiry 09/29"));

    private static byte[] BenignXps() => Xps(FixedPage("Team lunch on Friday", "Please bring a dish to share."));

    // ------------------------------------------------------------------
    // Monitoring vs. enforcement
    // ------------------------------------------------------------------

    [Fact]
    public void MonitoringOn_BlockingOff_DetectsAndQueuesAllowedJob_WithoutTouchingIt()
    {
        var job = Job();
        _spooler.Add(job, BenignXps());
        var e = Run(job, Snapshot(monitor: true, config: Inspect))!;

        Assert.Equal(PrintOutcomes.Allowed, e.Outcome);
        Assert.Equal(PrintActions.Allow, e.Decision);
        Assert.Equal(PrintEnforcementResults.NotRequested, e.EnforcementResult);
        Assert.Equal(PrintHoldResults.None, e.HoldResult);
        Assert.False(e.WouldBlock);
        Assert.Equal(PrintInspectionStatuses.Inspected, e.InspectionStatus);
        Assert.Equal(PrintVerdicts.Clean, e.Verdict);
        Assert.Empty(_spooler.Commands); // never paused, never deleted
        Assert.Single(_sink.Events);

        // Metadata recorded.
        Assert.Equal("Quarterly report.docx", e.DocumentName);
        Assert.Equal("alice", e.UserName);
        Assert.Equal(7, e.JobId);
        Assert.Equal(PrintDestinations.LocalPhysical, e.DestinationType);
        Assert.Equal("office laser", e.PrinterMeta!.PrinterId);
        Assert.Equal("USB001", e.PrinterMeta.PortName);
        Assert.Equal("not_provided_by_spooler", e.DocumentMeta!.SourcePathStatus);
        Assert.Equal(1, e.DocumentMeta.Copies);
        Assert.Equal(PrintSpoolFormats.Xps, e.DocumentMeta.SpoolFormat);
        Assert.Equal(3, e.UserContext!.SessionId);
        Assert.Null(e.UserContext.Application);
        Assert.StartsWith("unavailable", e.UserContext.ApplicationAttribution);
        Assert.Equal(PrintPolicyTypes.MonitorPrinting, e.PolicySource);
        Assert.Equal("11111111-1111-1111-1111-111111111111", e.PolicyId);
        Assert.Equal("hash-1", e.PolicyHash);
        Assert.Equal(PrintJobProcessor.EventIdOf(e.JobKey!), e.EventId);
    }

    [Fact]
    public void MonitoringOn_SensitiveJob_IsLoggedAsWouldBlock_ButAllowed()
    {
        var job = Job();
        _spooler.Add(job, SensitiveXps());
        var e = Run(job, Snapshot(monitor: true, config: Inspect))!;
        Assert.Equal(PrintOutcomes.Allowed, e.Outcome);
        Assert.Equal(PrintActions.Block, e.Decision);
        Assert.True(e.WouldBlock);
        Assert.Equal(PrintVerdicts.Sensitive, e.Verdict);
        Assert.Empty(_spooler.Commands);
    }

    [Fact]
    public void MonitoringOff_CollectsNothing()
    {
        var job = Job();
        _spooler.Add(job, SensitiveXps());
        var processor = PrintHarness.Processor(_spooler, _sink);
        Assert.Null(processor.Observe(_printer, job, PrintPolicySnapshot.Off));
        Assert.Equal(0, _spooler.ResolveSessionCalls);
        Assert.Equal(0, _spooler.SpoolOpens);
        Assert.Empty(_spooler.Commands);
        Assert.Empty(_sink.Events);
    }

    [Fact]
    public void MonitoringWithoutInspection_NeverReadsTheSpoolFile()
    {
        var job = Job();
        _spooler.Add(job, SensitiveXps());
        var e = Run(job, Snapshot(monitor: true))!;
        Assert.Equal(0, _spooler.SpoolOpens);
        Assert.Equal(PrintInspectionStatuses.NotEnabled, e.InspectionStatus);
        Assert.Equal(PrintVerdicts.Unclassified, e.Verdict);
        Assert.Empty(e.Findings!);
    }

    [Fact]
    public void BlockingOn_NoRuleApplies_JobIsHeldThenReleased()
    {
        var job = Job();
        _spooler.Add(job, BenignXps());
        var e = Run(job, Snapshot(monitor: true, block: true))!;
        Assert.Equal(PrintOutcomes.Allowed, e.Outcome);
        Assert.Equal(PrintDecisionReasons.DefaultAllow, e.DecisionReason);
        Assert.Equal(PrintHoldResults.Released, e.HoldResult);
        Assert.Equal(new[] { PrintJobCommand.Pause, PrintJobCommand.Resume }, _spooler.CommandsFor(7));
        Assert.False(_spooler.Jobs[(_printer.Name, 7)].IsPaused);
    }

    [Fact]
    public void BlockingOnly_AllowedJobsAreNotReported_AndAllowedByRuleIsNotRead()
    {
        var job = Job();
        _spooler.Add(job, BenignXps());
        Assert.Null(Run(job, Snapshot(block: true)));
        Assert.Empty(_sink.Events);
        Assert.Equal(1, _spooler.SpoolOpens); // inspected (the decision depended on it), but not logged

        var trusted = Job(id: 8);
        _spooler.Add(trusted, SensitiveXps());
        Assert.Null(Run(trusted, Snapshot(block: true, config: new PrintConfig(AllowedUsers: new() { "alice" }, AllowRulesOverrideSensitive: true))));
        Assert.Equal(1, _spooler.SpoolOpens); // allowed by rule, nothing logged: content never read
        Assert.Empty(_spooler.CommandsFor(8)); // and not held
    }

    // ------------------------------------------------------------------
    // Rules and content
    // ------------------------------------------------------------------

    [Fact]
    public void PrinterBlockRule_DeletesTheJob()
    {
        var job = Job();
        _spooler.Add(job);
        var e = Run(job, Snapshot(block: true, config: new PrintConfig(BlockedPrinters: new() { "office *" })))!;
        Assert.Equal(PrintOutcomes.Blocked, e.Outcome);
        Assert.Equal(PrintDecisionReasons.BlockedPrinter, e.DecisionReason);
        Assert.Equal("printer:office *", e.MatchedRule);
        Assert.Equal(PrintEnforcementResults.Succeeded, e.EnforcementResult);
        Assert.False(e.PossibleLeakage);
        Assert.Equal(PrintHoldResults.Deleted, e.HoldResult);
        Assert.Equal(new[] { PrintJobCommand.Pause, PrintJobCommand.Delete }, _spooler.CommandsFor(7));
        Assert.False(_spooler.Jobs.ContainsKey((_printer.Name, 7)));
        Assert.Equal("22222222-2222-2222-2222-222222222222", e.PolicyId);
    }

    [Fact]
    public void UserBlockRule_DeletesTheJob()
    {
        var job = Job(user: "bob");
        _spooler.Add(job);
        var e = Run(job, Snapshot(block: true, config: new PrintConfig(BlockedUsers: new() { @"CORP\bob" })))!;
        Assert.Equal((PrintOutcomes.Blocked, PrintDecisionReasons.BlockedUser), (e.Outcome, e.DecisionReason));
    }

    [Fact]
    public void AppRule_NeverMatches_BecauseTheSpoolerDoesNotAttributeTheApp()
    {
        var job = Job(document: "Microsoft Word - payroll.docx"); // a title is not attribution
        _spooler.Add(job, BenignXps());
        var e = Run(job, Snapshot(monitor: true, block: true, config: new PrintConfig(BlockedApps: new() { "winword.exe" })))!;
        Assert.Equal(PrintOutcomes.Allowed, e.Outcome);
        Assert.NotEqual(PrintDecisionReasons.BlockedApp, e.DecisionReason);
    }

    [Fact]
    public void SensitiveContent_IsBlocked_WithMaskedFindingsAndRisk()
    {
        var job = Job();
        _spooler.Add(job, SensitiveXps());
        var e = Run(job, Snapshot(monitor: true, block: true))!;
        Assert.Equal(PrintOutcomes.Blocked, e.Outcome);
        Assert.Equal(PrintDecisionReasons.SensitiveContent, e.DecisionReason);
        Assert.Equal(PrintVerdicts.Sensitive, e.Verdict);
        var f = Assert.Single(e.Findings!);
        Assert.Equal(("card_number", "**** **** **** 0366"), (f.Detector, f.MaskedValue));
        Assert.True(e.RiskScore >= 50);
        Assert.Equal("high", e.RiskBand);
        Assert.Contains(e.RiskReasons!, r => r.Code == "content:card_number");

        var json = System.Text.Json.JsonSerializer.Serialize(e);
        Assert.DoesNotContain(CardDigits, json);
        Assert.DoesNotContain(CardGrouped, json);
        Assert.DoesNotContain("Customer form", json); // no document text
    }

    [Fact]
    public void UnknownDestination_FollowsRulesNotAssumptions()
    {
        var unknown = new PrinterInfo("Mystery", null, null, "VPORT7", "Vendor X", null, null, null, null, 0, PrinterMetadataStatuses.Partial);
        var job = Job(printer: "Mystery");
        _spooler.Add(job, BenignXps());
        var allowed = PrintHarness.Run(_spooler, _sink, unknown, job, Snapshot(monitor: true, block: true))!;
        Assert.Equal((PrintDestinations.Unknown, "low", PrintOutcomes.Allowed), (allowed.DestinationType, allowed.DestinationConfidence, allowed.Outcome));

        var job2 = Job(id: 9, printer: "Mystery");
        _spooler.Add(job2, BenignXps());
        var blocked = PrintHarness.Run(_spooler, _sink, unknown, job2, Snapshot(monitor: true, block: true, config: new PrintConfig(BlockedDestinations: new() { "unknown" })))!;
        Assert.Equal((PrintOutcomes.Blocked, PrintDecisionReasons.BlockedDestination), (blocked.Outcome, blocked.DecisionReason));
    }

    [Fact]
    public void MissingSpoolFile_IsSourceUnavailable_AndTheUnclassifiedActionApplies()
    {
        var job = Job();
        _spooler.Add(job); // no spool data
        var allowed = Run(job, Snapshot(monitor: true, block: true))!;
        Assert.Equal(PrintInspectionStatuses.SourceUnavailable, allowed.InspectionStatus);
        Assert.Equal(PrintVerdicts.Unclassified, allowed.Verdict);
        Assert.Equal((PrintOutcomes.Allowed, PrintDecisionReasons.UnclassifiedContent), (allowed.Outcome, allowed.DecisionReason));
        Assert.Empty(allowed.Findings!);

        var job2 = Job(id: 8);
        _spooler.Add(job2);
        var blocked = Run(job2, Snapshot(monitor: true, block: true, config: new PrintConfig(UnclassifiedAction: "block")))!;
        Assert.Equal((PrintOutcomes.Blocked, PrintDecisionReasons.UnclassifiedContent), (blocked.Outcome, blocked.DecisionReason));
    }

    [Fact]
    public void UnsupportedFormat_IsNeverClaimedInspected()
    {
        var job = Job();
        _spooler.Add(job, System.Text.Encoding.Latin1.GetBytes("\u001bE\u001b&l0O PCL data " + CardGrouped));
        var e = Run(job, Snapshot(monitor: true, config: Inspect))!;
        Assert.Equal(PrintInspectionStatuses.UnsupportedFormat, e.InspectionStatus);
        Assert.Equal(PrintSpoolFormats.Pcl, e.DocumentMeta!.SpoolFormat);
        Assert.Equal(PrintVerdicts.Unclassified, e.Verdict);
        Assert.Empty(e.Findings!);

        _spooler.SpoolOpenError = new UnauthorizedAccessException();
        var job2 = Job(id: 8);
        _spooler.Add(job2, BenignXps());
        Assert.Equal(PrintInspectionStatuses.InspectionFailed, Run(job2, Snapshot(monitor: true, config: Inspect))!.InspectionStatus);
    }

    [Fact]
    public void SpoolingThatNeverFinishes_TimesOutAsInspectionFailed()
    {
        var job = Job(status: SpoolJob.StatusSpooling);
        _spooler.Add(job, BenignXps());
        var e = Run(job, Snapshot(monitor: true, config: new PrintConfig(InspectContent: true, InspectTimeoutSeconds: 5)))!;
        Assert.Equal(PrintInspectionStatuses.InspectionFailed, e.InspectionStatus);
        Assert.Contains("spooling did not finish", e.InspectionDetail);
    }

    [Fact]
    public void RepeatedSensitiveJobs_RaiseRisk()
    {
        var processor = PrintHarness.Processor(_spooler, _sink);
        var scores = new List<int>();
        for (uint i = 1; i <= 3; i++)
        {
            var job = Job(id: i);
            _spooler.Add(job, SensitiveXps());
            scores.Add(processor.Process(processor.Observe(_printer, job, Snapshot(monitor: true, config: Inspect))!, CancellationToken.None)!.RiskScore!.Value);
        }
        Assert.True(scores[1] > scores[0] && scores[2] > scores[1], string.Join(",", scores));
    }

    // ------------------------------------------------------------------
    // Enforcement outcomes are reported as Windows confirms them
    // ------------------------------------------------------------------

    private static PrintPolicySnapshot BlockAllByRule => Snapshot(monitor: true, block: true, config: new PrintConfig(BlockedUsers: new() { "alice" }));

    [Fact]
    public void DeleteRefused_IsAttemptedFailed_AndTheHeldJobIsReleased()
    {
        _spooler.CommandResults[PrintJobCommand.Delete] = new SpoolerCallResult(false, SpoolerCallResult.ErrorAccessDenied);
        var job = Job();
        _spooler.Add(job);
        var e = Run(job, BlockAllByRule)!;
        Assert.Equal(PrintOutcomes.Attempted, e.Outcome);
        Assert.Equal(PrintEnforcementResults.Failed, e.EnforcementResult);
        Assert.Contains("Win32 error 5", e.EnforcementDetail);
        Assert.True(e.PossibleLeakage);
        Assert.Equal(new[] { PrintJobCommand.Pause, PrintJobCommand.Delete, PrintJobCommand.Resume }, _spooler.CommandsFor(7));
    }

    [Fact]
    public void DeleteAcceptedButJobStillQueued_IsUnconfirmed_NotBlocked()
    {
        _spooler.DeleteHasNoEffect = true;
        var job = Job();
        _spooler.Add(job);
        var e = Run(job, BlockAllByRule)!;
        Assert.Equal((PrintOutcomes.Attempted, PrintEnforcementResults.Unconfirmed), (e.Outcome, e.EnforcementResult));
        Assert.True(e.PossibleLeakage);
    }

    [Fact]
    public void JobAlreadyGone_IsTooLate()
    {
        var job = Job(); // never added: the job printed before the decision
        var e = Run(job, BlockAllByRule)!;
        Assert.Equal((PrintOutcomes.Attempted, PrintEnforcementResults.TooLate), (e.Outcome, e.EnforcementResult));
        Assert.True(e.PossibleLeakage);
        Assert.Equal("gone", e.Lifecycle);
    }

    [Fact]
    public void JobAlreadyPrinting_IsDeletedButReportedTooLate()
    {
        var job = Job(status: SpoolJob.StatusPrinting, printed: 1);
        _spooler.Add(job);
        var e = Run(job, BlockAllByRule)!;
        Assert.Equal(PrintEnforcementResults.TooLate, e.EnforcementResult);
        Assert.Equal(PrintOutcomes.Attempted, e.Outcome);
        Assert.Contains("already started printing", e.EnforcementDetail);
        Assert.False(_spooler.Jobs.ContainsKey((_printer.Name, 7)));
    }

    [Fact]
    public void PauseRefused_IsRecorded_AndDeletionStillAttempted()
    {
        _spooler.CommandResults[PrintJobCommand.Pause] = new SpoolerCallResult(false, SpoolerCallResult.ErrorAccessDenied);
        var job = Job();
        _spooler.Add(job);
        var e = Run(job, BlockAllByRule)!;
        Assert.Equal(PrintHoldResults.HoldFailed, e.HoldResult);
        Assert.Equal(PrintOutcomes.Blocked, e.Outcome);
    }

    [Fact]
    public void JobPausedByTheUser_IsNotResumedByTheAgent()
    {
        var job = Job(status: SpoolJob.StatusPaused);
        _spooler.Add(job, BenignXps());
        var e = Run(job, Snapshot(monitor: true, block: true))!;
        Assert.Equal(PrintOutcomes.Allowed, e.Outcome);
        Assert.Empty(_spooler.CommandsFor(7));
    }

    [Fact]
    public void ResumeFailure_IsReported()
    {
        _spooler.CommandResults[PrintJobCommand.Resume] = new SpoolerCallResult(false, SpoolerCallResult.ErrorAccessDenied);
        var job = Job();
        _spooler.Add(job, BenignXps());
        Assert.Equal(PrintHoldResults.ReleaseFailed, Run(job, Snapshot(monitor: true, block: true))!.HoldResult);
    }

    // ------------------------------------------------------------------
    // Legacy block_printing
    // ------------------------------------------------------------------

    [Fact]
    public void LegacyBlockPrinting_DeletesEveryJobWithoutReadingIt()
    {
        var job = Job();
        _spooler.Add(job, BenignXps());
        var e = Run(job, Snapshot(legacy: true))!;
        Assert.Equal(PrintOutcomes.Blocked, e.Outcome);
        Assert.Equal(PrintDecisionReasons.LegacyBlockAll, e.DecisionReason);
        Assert.Equal(PrintPolicyTypes.LegacyBlockPrinting, e.PolicySource);
        Assert.Equal("33333333-3333-3333-3333-333333333333", e.PolicyId);
        Assert.Equal(PrintInspectionStatuses.NotEnabled, e.InspectionStatus);
        Assert.Equal(0, _spooler.SpoolOpens);
        // Same fields the pre-0038 event had.
        Assert.Equal(("Quarterly report.docx", "Office Laser", "alice", 2), (e.DocumentName, e.PrinterName, e.UserName, e.PageCount));
    }

    // ------------------------------------------------------------------
    // Monitor lifecycle
    // ------------------------------------------------------------------

    private PrintJobMonitor Monitor(PrintPolicyState? state = null) =>
        new(_spooler, PrintHarness.Processor(_spooler, _sink), state ?? new PrintPolicyState(), NullLogger.Instance, TimeSpan.FromHours(1));

    [Fact]
    public void Monitor_IsOffUntilAPrintPolicyIsOn()
    {
        _spooler.Printers.Add(_printer);
        using var monitor = Monitor();
        var r = monitor.Apply(PrintPolicySnapshot.Off);
        Assert.False(r.Changed);
        Assert.False(monitor.IsWatching);
        Assert.Equal(0, _spooler.OpenWatchCalls);
        Assert.Equal(0, _spooler.EnumJobsCalls);
    }

    [Fact]
    public void Monitor_DetectsAJobOnce_DespiteRepeatedNotifications()
    {
        _spooler.Printers.Add(_printer);
        using var monitor = Monitor();
        Assert.True(monitor.Apply(Snapshot(monitor: true)).Changed);
        Assert.True(monitor.IsWatching);
        var watch = _spooler.Watches[_printer.Name];

        _spooler.Add(Job());
        for (var i = 0; i < 5; i++) watch.Signal();
        Assert.True(PrintHarness.WaitUntil(() => _sink.Events.Count >= 1));
        monitor.RescanAndPoll(); // the periodic poll sees it again
        Thread.Sleep(200);
        Assert.Single(_sink.Events);
    }

    [Fact]
    public void Monitor_TurningBlockingOff_KeepsMonitoring()
    {
        _spooler.Printers.Add(_printer);
        using var monitor = Monitor();
        monitor.Apply(Snapshot(monitor: true, block: true));
        var r = monitor.Apply(Snapshot(monitor: true, block: false));
        Assert.False(r.Changed);
        Assert.True(monitor.IsWatching);
        _spooler.Add(Job());
        _spooler.Watches[_printer.Name].Signal();
        Assert.True(PrintHarness.WaitUntil(() => _sink.Events.Count == 1));
        Assert.Equal(PrintOutcomes.Allowed, _sink.Events[0].Outcome);
        Assert.Empty(_spooler.Commands);
    }

    [Fact]
    public void Monitor_PicksUpNewPrinters_AndReleasesRemovedOnes()
    {
        _spooler.Printers.Add(_printer);
        using var monitor = Monitor();
        monitor.Apply(Snapshot(monitor: true));
        var pdf = Printer(name: "Microsoft Print to PDF", port: "PORTPROMPT:", driver: "Microsoft Print To PDF");
        _spooler.Printers.Add(pdf);
        monitor.RescanAndPoll();
        Assert.Equal(2, monitor.WatchedPrinterCount);

        _spooler.Printers.Remove(_printer);
        var oldWatch = _spooler.Watches[_printer.Name];
        monitor.RescanAndPoll();
        Assert.True(oldWatch.Disposed);
        Assert.Equal(1, monitor.WatchedPrinterCount);

        // Driver/port change is picked up by the next rescan.
        _spooler.Printers[0] = pdf with { DriverName = "Generic / Text Only", PortName = "FILE:" };
        monitor.RescanAndPoll();
        _spooler.Add(Job(printer: pdf.Name));
        monitor.RescanAndPoll();
        Assert.True(PrintHarness.WaitUntil(() => _sink.Events.Count == 1));
        Assert.Equal(PrintDestinations.File, _sink.Events[0].DestinationType);
    }

    [Fact]
    public void Monitor_SpoolerRestart_ReattachesWithoutSpinning()
    {
        _spooler.Printers.Add(_printer);
        using var monitor = Monitor();
        monitor.Apply(Snapshot(monitor: true));
        var first = _spooler.Watches[_printer.Name];
        first.Fail(); // spooler went away: the wait fails
        Thread.Sleep(300);
        var waits = first.Waits;
        Thread.Sleep(300);
        Assert.Equal(waits, first.Waits); // the thread exited; no retry loop

        _spooler.EnumerationError = "EnumPrinters failed (Win32 error 1722)";
        monitor.RescanAndPoll(); // spooler still down: nothing breaks
        _spooler.EnumerationError = null;
        monitor.RescanAndPoll(); // spooler back: watch re-attached
        var second = _spooler.Watches[_printer.Name];
        Assert.NotSame(first, second);

        _spooler.Add(Job(id: 1)); // job ids restart after a spooler restart...
        second.Signal();
        Assert.True(PrintHarness.WaitUntil(() => _sink.Events.Count == 1));
        Assert.Equal(1, _sink.Events[0].JobId);
    }

    [Fact]
    public void Monitor_UnwatchablePrinter_IsStillPolled()
    {
        _spooler.Printers.Add(_printer);
        _spooler.UnwatchablePrinters.Add(_printer.Name);
        using var monitor = Monitor();
        monitor.Apply(Snapshot(monitor: true));
        _spooler.Add(Job());
        monitor.RescanAndPoll();
        Assert.True(PrintHarness.WaitUntil(() => _sink.Events.Count == 1));
    }

    [Fact]
    public void Monitor_Stop_ReleasesHeldJobsThatWereNotDecided()
    {
        _spooler.Printers.Add(_printer);
        using var monitor = Monitor();
        monitor.Apply(Snapshot(block: true, config: new PrintConfig(InspectTimeoutSeconds: 120)));
        _spooler.Add(Job(status: SpoolJob.StatusSpooling), BenignXps()); // waits for spooling to finish
        _spooler.Watches[_printer.Name].Signal();
        Assert.True(PrintHarness.WaitUntil(() => _spooler.CommandsFor(7).Contains(PrintJobCommand.Pause)));

        var r = monitor.Apply(PrintPolicySnapshot.Off);
        Assert.True(r.Changed);
        Assert.False(monitor.IsWatching);
        Assert.Contains(PrintJobCommand.Resume, _spooler.CommandsFor(7));
        Assert.False(_spooler.Jobs[(_printer.Name, 7)].IsPaused);
        Assert.True(_spooler.Watches[_printer.Name].Disposed);
    }

    [Fact]
    public void EventIds_AreStablePerJob_AndDistinctAcrossJobs()
    {
        var a = PrintJobProcessor.JobKeyOf("Office Laser", Job(id: 7));
        Assert.Equal(PrintJobProcessor.EventIdOf(a), PrintJobProcessor.EventIdOf(a));
        Assert.NotEqual(PrintJobProcessor.EventIdOf(a), PrintJobProcessor.EventIdOf(PrintJobProcessor.JobKeyOf("Office Laser", Job(id: 8))));
        // Same id after a spooler restart, different submission time: a different job.
        var restarted = Job(id: 7) with { Submitted = DateTimeOffset.UtcNow };
        Assert.NotEqual(a, PrintJobProcessor.JobKeyOf("Office Laser", restarted));
        Assert.True(Guid.TryParse(PrintJobProcessor.EventIdOf(a), out _));
    }
}
