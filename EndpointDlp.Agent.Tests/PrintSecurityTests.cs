using System.Text;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Xunit;
using static EndpointDlp.Agent.Tests.PrintTestData;

namespace EndpointDlp.Agent.Tests;

// Print security's pure components: settings and policy snapshot, printer /
// destination classification, policy evaluation and precedence, risk
// scoring, the print detector and the spool content inspector.
public class PrintSecurityTests
{
    private static readonly IReadOnlySet<string> AllDetectors = PrintDetectors.All.ToHashSet(StringComparer.Ordinal);

    private static PrintJobFacts Facts(string printer = "Office Laser", string? user = "alice", string destination = PrintDestinations.LocalPhysical,
        string? app = null, bool appReliable = false) => new(printer, user, app, appReliable, destination);

    // ------------------------------------------------------------------
    // Snapshot / settings
    // ------------------------------------------------------------------

    [Theory]
    [InlineData(null, false, true)]   // blocking left it at its default: monitoring can't switch the hold off
    [InlineData(false, true, false)]  // blocking says so itself
    [InlineData(true, false, true)]
    public void HoldForInspection_IsDecidedByTheBlockingPolicy(bool? blocking, bool? monitoring, bool expected)
    {
        var s = PrintSecuritySettings.From(new PrintConfig(HoldJobsForInspection: blocking), new PrintConfig(HoldJobsForInspection: monitoring), true);
        Assert.Equal(expected, s.HoldJobsForInspection);
    }

    [Fact]
    public void BlockingPolicySavedWithDefaults_HoldsAndBlocks_DespiteMonitoringThatDoesNotHold()
    {
        // An all-default policy is stored with no print_config at all.
        var snapshot = PrintPolicySnapshot.FromPolicies(new List<PolicyItem>
        {
            new("m", PrintPolicyTypes.MonitorPrinting, true, "2026-10-10T00:00:00Z", PrintConfig: new PrintConfig(HoldJobsForInspection: false)),
            new("b", PrintPolicyTypes.BlockSensitivePrinting, true, "2026-10-10T00:00:00Z", PrintConfig: null),
        }, "h");
        Assert.True(snapshot.Settings.HoldJobsForInspection);

        var spooler = new FakeSpooler();
        var job = Job();
        spooler.Add(job, Xps(FixedPage("Card on file: " + CardGrouped)));
        var e = PrintHarness.Run(spooler, new ListSink(), Printer(), job, snapshot)!;
        Assert.Equal(new[] { PrintJobCommand.Pause, PrintJobCommand.Delete }, spooler.CommandsFor(job.JobId));
        Assert.Equal((PrintOutcomes.Blocked, PrintHoldResults.Deleted), (e.Outcome, e.HoldResult));
    }

    [Theory]
    [InlineData("*4111 1111 1111 1111 - Notepad", "***** 1111 - Notepad")]
    [InlineData("Card 4532-0151-1283-0366.docx", "Card **** 0366.docx")]
    [InlineData("4532015112830366, 378282246310005", "**** 0366, **** 0005")]
    [InlineData("Invoice 4532015112830367.pdf", "Invoice 4532015112830367.pdf")] // not Luhn-valid
    [InlineData("12345678901234567890123", "12345678901234567890123")]
    [InlineData("Report 2026-12-23 v2", "Report 2026-12-23 v2")]
    [InlineData("*Hello, please use card 4532 0151 12 - Notepad", "*Hello, please use card **** - Notepad")]
    [InlineData("*Hi, my card number is 4532 0151 128 - Notepad", "*Hi, my card number is **** - Notepad")]
    [InlineData("Card 453201511283", "Card ****")]
    [InlineData("Card 4532-0151-1283-03… - Notepad", "Card ****… - Notepad")]
    [InlineData("Report 2026-12-23 1030", "Report 2026-12-23 1030")]
    [InlineData("Order 1234567890 - Notepad", "Order 1234567890 - Notepad")]
    [InlineData("Scan 453201511283.pdf", "Scan 453201511283.pdf")]
    [InlineData(null, null)]
    public void Titles_KeepOnlyTheLastFourDigitsOfACard(string? title, string? expected) => Assert.Equal(expected, PrintTitleMasker.Mask(title));

    [Fact]
    public void NoPrintPolicy_MeansNothingWatchedInspectedOrEnforced()
    {
        var s = PrintPolicySnapshot.FromPolicies(new List<PolicyItem>(), "h");
        Assert.False(s.WatchingActive);
        Assert.False(s.EnforcementActive);
        Assert.False(s.InspectionActive);
        Assert.False(s.ReportAllowedJobs);
    }

    [Fact]
    public void MonitoringOnly_WatchesAndReportsButNeverEnforces_AndInspectsOnlyWhenAsked()
    {
        var s = Snapshot(monitor: true);
        Assert.True(s.WatchingActive);
        Assert.True(s.ReportAllowedJobs);
        Assert.False(s.EnforcementActive);
        Assert.False(s.InspectionActive); // inspect_content defaults OFF for monitoring alone

        Assert.True(Snapshot(monitor: true, config: new PrintConfig(InspectContent: true)).InspectionActive);
    }

    [Fact]
    public void BlockingOnly_EnforcesAndInspectsByDefault_ButDoesNotReportAllowedJobs()
    {
        var s = Snapshot(block: true);
        Assert.True(s.WatchingActive);
        Assert.True(s.EnforcementActive);
        Assert.True(s.InspectionActive); // needed to judge content
        Assert.False(s.ReportAllowedJobs);
        Assert.False(Snapshot(block: true, config: new PrintConfig(InspectContent: false)).InspectionActive);
    }

    [Fact]
    public void TurningBlockingOff_NeverTurnsMonitoringOff()
    {
        var both = Snapshot(monitor: true, block: true);
        var monitorOnly = Snapshot(monitor: true, block: false);
        Assert.True(both.WatchingActive && both.ReportAllowedJobs);
        Assert.True(monitorOnly.WatchingActive && monitorOnly.ReportAllowedJobs);
        Assert.False(monitorOnly.EnforcementActive);
    }

    [Fact]
    public void LegacyBlockPrinting_BlocksEverythingWithoutInspection()
    {
        var s = Snapshot(legacy: true);
        Assert.True(s.EnforcementActive);
        Assert.False(s.InspectionActive);
        Assert.Equal(PrintPolicyTypes.LegacyBlockPrinting, s.PolicySource);
        var d = PrintPolicyEvaluator.Evaluate(s, Facts(), PrintVerdicts.Clean);
        Assert.Equal(PrintActions.Block, d.Action);
        Assert.Equal(PrintDecisionReasons.LegacyBlockAll, d.Reason);
        Assert.Equal("33333333-3333-3333-3333-333333333333", s.PolicyIdFor(PrintActions.Block));

        // Legacy keeps its posture even next to the new policies and allow rules.
        var mixed = Snapshot(monitor: true, block: true, legacy: true, config: new PrintConfig(AllowedPrinters: new() { "*" }));
        Assert.Equal(PrintDecisionReasons.LegacyBlockAll, PrintPolicyEvaluator.Evaluate(mixed, Facts(), PrintVerdicts.Clean).Reason);
        Assert.False(mixed.InspectionActive);
    }

    [Fact]
    public void Settings_DefaultsAndConfigMerge()
    {
        var d = PrintSecuritySettings.Default;
        Assert.Equal(0.6, d.MinConfidence);
        Assert.Equal(50, d.BlockMinRisk);
        Assert.Equal(25, d.AlertMinRisk);
        Assert.Equal(PrintActions.Block, d.SensitiveAction);
        Assert.Equal(PrintActions.Allow, d.SuspiciousAction);
        Assert.Equal(PrintActions.Allow, d.UnclassifiedAction);
        Assert.Equal(PrintActions.Allow, d.DefaultAction);
        Assert.False(d.AllowRulesOverrideSensitive);
        Assert.True(d.HoldJobsForInspection);
        Assert.Equal(PrintDetectors.All.Count, d.Detectors.Count);

        // Blocking policy's keys win, then monitoring's, then defaults; bad values are ignored.
        var merged = PrintSecuritySettings.From(
            new PrintConfig(BlockMinRisk: 70, SensitiveAction: "quarantine", Detectors: new() { "card_number", "not_a_detector" }),
            new PrintConfig(BlockMinRisk: 10, AlertMinRisk: 30, MaxInspectMb: 9999, InspectTimeoutSeconds: 1),
            inspectDefault: true);
        Assert.Equal(70, merged.BlockMinRisk);
        Assert.Equal(30, merged.AlertMinRisk);
        Assert.Equal(PrintActions.Block, merged.SensitiveAction);
        Assert.Equal(new[] { "card_number" }, merged.Detectors);
        Assert.Equal(200L * 1024 * 1024, merged.MaxInspectBytes);
        Assert.Equal(5, merged.InspectTimeoutSeconds);
    }

    // ------------------------------------------------------------------
    // Printer / destination identification
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("Microsoft Print to PDF", "Microsoft Print To PDF", "PORTPROMPT:", null, 0u, "pdf_virtual", "high")]
    [InlineData("Microsoft XPS Document Writer", "Microsoft XPS Document Writer v4", "PORTPROMPT:", null, 0u, "xps_virtual", "high")]
    [InlineData("OneNote for Windows 10", "Microsoft Software Printer Driver", "Microsoft.Office.OneNote_16001_x64__8wekyb3d8bbwe_microsoft.onenoteim_S-1-5-21", null, 0u, "other_virtual", "high")]
    [InlineData("Fax", "Microsoft Shared Fax Driver", "SHRFAX:", null, 0u, "other_virtual", "high")]
    [InlineData("Adobe PDF", "Adobe PDF Converter", "Documents\\*.pdf", null, 0u, "pdf_virtual", "high")]
    [InlineData("Some Converter", "Acme PDF Writer", "ACME:", null, 0u, "pdf_virtual", "medium")]
    [InlineData("Generic", "Generic / Text Only", "FILE:", null, 0u, "file", "high")]
    [InlineData("Dump", "Generic / Text Only", "C:\\temp\\out.prn", null, 0u, "file", "high")]
    [InlineData("Discard", "Generic / Text Only", "nul:", null, 0u, "other_virtual", "medium")]
    [InlineData("HP LaserJet 500", "HP LaserJet Enterprise 500 Color M551 PCL6 Class Driver", "DOT4_001", "Dot4 Print Monitor", PrinterInfo.AttributeLocal, "local_physical", "high")]
    [InlineData("Front desk", "HP Universal Printing PCL 6", "USB001", null, PrinterInfo.AttributeLocal, "local_physical", "high")]
    [InlineData("Floor 2", "HP Universal Printing PCL 6", "IP_10.0.0.25", "Standard TCP/IP Port", PrinterInfo.AttributeLocal, "network", "high")]
    [InlineData("Floor 3", "Brother Driver", "WSD-3c1d2e", "WSD Port", PrinterInfo.AttributeLocal, "network", "medium")]
    [InlineData(@"\\printsrv\HR Laser", "HP Universal Printing PCL 6", "IP_10.0.0.9", null, PrinterInfo.AttributeNetwork, "network", "high")]
    [InlineData("Mystery", "Vendor X", "VPORT7", null, 0u, "unknown", "low")]
    public void Destination_IsClassifiedFromDriverPortAndAttributes(string name, string driver, string port, string? monitor, uint attributes, string type, string confidence)
    {
        var d = PrintDestinationClassifier.Classify(new PrinterInfo(name, null, null, port, driver, monitor, null, null, null, attributes, PrinterMetadataStatuses.Complete));
        Assert.Equal(type, d.Type);
        Assert.Equal(confidence, d.Confidence);
        Assert.False(string.IsNullOrWhiteSpace(d.Evidence));
    }

    [Fact]
    public void Destination_NeverInferredFromTheDisplayName()
    {
        // Named like a hardware printer, but it prints to a file.
        var d = PrintDestinationClassifier.Classify(Printer(name: "HP LaserJet 4200 (Accounting)", port: "FILE:", driver: "Generic / Text Only", monitor: "Local Port"));
        Assert.Equal(PrintDestinations.File, d.Type);
        // Named like a PDF printer, but no evidence: unknown, not pdf.
        var u = PrintDestinationClassifier.Classify(new PrinterInfo("PDF printer", null, null, null, null, null, null, null, null, 0, PrinterMetadataStatuses.NameOnly, "GetPrinter failed"));
        Assert.Equal(PrintDestinations.Unknown, u.Type);
        Assert.Equal("printer metadata unavailable", u.Evidence);
    }

    [Fact]
    public void NetworkDestination_DoesNotClaimTheDeviceBehindAPrintServer()
    {
        var d = PrintDestinationClassifier.Classify(Printer(name: @"\\printsrv\HR", server: @"\\printsrv", attributes: PrinterInfo.AttributeNetwork, port: "IP_10.0.0.9"));
        Assert.Equal(PrintDestinations.Network, d.Type);
        Assert.Contains("not visible", d.Evidence);
        Assert.Equal("printsrv/hr", Printer(name: @"\\printsrv\HR").PrinterId);
    }

    // ------------------------------------------------------------------
    // Policy evaluation / precedence
    // ------------------------------------------------------------------

    [Fact]
    public void NoRulesBlockingOn_OrdinaryJobsAreAllowed()
    {
        var s = Snapshot(block: true);
        Assert.Equal(PrintDecisionReasons.DefaultAllow, PrintPolicyEvaluator.Evaluate(s, Facts(), PrintVerdicts.Clean).Reason);
        Assert.Equal(PrintActions.Allow, PrintPolicyEvaluator.Evaluate(s, Facts(), PrintVerdicts.LowRisk).Action);
        Assert.Equal(PrintActions.Allow, PrintPolicyEvaluator.Evaluate(s, Facts(), PrintVerdicts.Suspicious).Action);
        Assert.Equal(PrintActions.Allow, PrintPolicyEvaluator.Evaluate(s, Facts(), PrintVerdicts.Unclassified).Action);
        var sensitive = PrintPolicyEvaluator.Evaluate(s, Facts(), PrintVerdicts.Sensitive);
        Assert.Equal((PrintActions.Block, PrintDecisionReasons.SensitiveContent), (sensitive.Action, sensitive.Reason));
    }

    [Fact]
    public void PrinterBlockRule_MatchesCaseInsensitivelyWithWildcards()
    {
        var s = Snapshot(block: true, config: new PrintConfig(BlockedPrinters: new() { @"\\printsrv\*", "Microsoft Print to PDF" }));
        var d = PrintPolicyEvaluator.Evaluate(s, Facts(printer: @"\\PRINTSRV\HR Laser"), PrintVerdicts.Clean);
        Assert.Equal((PrintActions.Block, PrintDecisionReasons.BlockedPrinter, @"printer:\\printsrv\*"), (d.Action, d.Reason, d.MatchedRule));
        Assert.Equal(PrintActions.Block, PrintPolicyEvaluator.Evaluate(s, Facts(printer: "microsoft print to pdf"), PrintVerdicts.Clean).Action);
        Assert.Equal(PrintActions.Allow, PrintPolicyEvaluator.Evaluate(s, Facts(printer: @"\\otherserver\HR"), PrintVerdicts.Clean).Action);
    }

    [Fact]
    public void UserBlockRule_ComparesTheUserPartOnly()
    {
        var s = Snapshot(block: true, config: new PrintConfig(BlockedUsers: new() { @"CORP\Bob", "temp_*" }));
        var d = PrintPolicyEvaluator.Evaluate(s, Facts(user: "bob"), PrintVerdicts.Clean);
        Assert.Equal((PrintActions.Block, PrintDecisionReasons.BlockedUser, "user:bob"), (d.Action, d.Reason, d.MatchedRule));
        Assert.Equal(PrintActions.Block, PrintPolicyEvaluator.Evaluate(s, Facts(user: "TEMP_contractor"), PrintVerdicts.Clean).Action);
        Assert.Equal(PrintActions.Allow, PrintPolicyEvaluator.Evaluate(s, Facts(user: "alice"), PrintVerdicts.Clean).Action);
        Assert.Equal(PrintActions.Allow, PrintPolicyEvaluator.Evaluate(s, Facts(user: null), PrintVerdicts.Clean).Action);
    }

    [Fact]
    public void AppRules_ApplyOnlyWhenAttributionIsReliable()
    {
        var s = Snapshot(block: true, config: new PrintConfig(BlockedApps: new() { "WINWORD.EXE" }, AllowedApps: new() { "notepad.exe" }));
        // What the spooler gives today: no reliable attribution -> rules inert.
        Assert.Equal(PrintDecisionReasons.DefaultAllow, PrintPolicyEvaluator.Evaluate(s, Facts(app: "winword.exe", appReliable: false), PrintVerdicts.Clean).Reason);
        // With reliable attribution the rule applies.
        var d = PrintPolicyEvaluator.Evaluate(s, Facts(app: "winword.exe", appReliable: true), PrintVerdicts.Clean);
        Assert.Equal((PrintActions.Block, PrintDecisionReasons.BlockedApp, "app:winword.exe"), (d.Action, d.Reason, d.MatchedRule));
        Assert.Equal(PrintDecisionReasons.AllowedApp, PrintPolicyEvaluator.Evaluate(s, Facts(app: "notepad.exe", appReliable: true), PrintVerdicts.Unclassified).Reason);
        Assert.True(s.Settings.HasUnenforceableAppRules);
        Assert.False(Snapshot(block: true).Settings.HasUnenforceableAppRules);
    }

    [Fact]
    public void UnattributedApp_NeverMatchesAnAllowRule_OrEscapesBlocking()
    {
        var s = Snapshot(block: true, config: new PrintConfig(AllowedApps: new() { "*" }, UnclassifiedAction: PrintActions.Block,
            AllowRulesOverrideSensitive: true));
        foreach (var app in new string?[] { null, "notepad.exe", "unknown" })
        {
            var facts = Facts(app: app, appReliable: false);
            Assert.Equal(PrintDecisionReasons.SensitiveContent, PrintPolicyEvaluator.Evaluate(s, facts, PrintVerdicts.Sensitive).Reason);
            Assert.Equal(PrintDecisionReasons.UnclassifiedContent, PrintPolicyEvaluator.Evaluate(s, facts, PrintVerdicts.Unclassified).Reason);
            Assert.Null(PrintPolicyEvaluator.Evaluate(s, facts, PrintVerdicts.Clean).MatchedRule);
        }
    }

    [Fact]
    public void Precedence_IsDeterministic()
    {
        // 1. Block beats allow, whatever the order of the lists.
        var conflicting = Snapshot(block: true, config: new PrintConfig(AllowedUsers: new() { "alice" }, BlockedPrinters: new() { "Office Laser" }));
        Assert.Equal(PrintDecisionReasons.BlockedPrinter, PrintPolicyEvaluator.Evaluate(conflicting, Facts(), PrintVerdicts.Clean).Reason);
        var conflicting2 = Snapshot(block: true, config: new PrintConfig(AllowedPrinters: new() { "Office Laser" }, BlockedUsers: new() { "alice" }));
        Assert.Equal(PrintDecisionReasons.BlockedUser, PrintPolicyEvaluator.Evaluate(conflicting2, Facts(), PrintVerdicts.Clean).Reason);

        // 2. An allow rule does NOT exempt sensitive content (mandatory restriction)...
        var allowPrinter = Snapshot(block: true, config: new PrintConfig(AllowedPrinters: new() { "Office Laser" }, UnclassifiedAction: "block", SuspiciousAction: "block"));
        Assert.Equal(PrintDecisionReasons.SensitiveContent, PrintPolicyEvaluator.Evaluate(allowPrinter, Facts(), PrintVerdicts.Sensitive).Reason);
        // ...but does exempt suspicious and uninspectable content and the default.
        Assert.Equal(PrintDecisionReasons.AllowedPrinter, PrintPolicyEvaluator.Evaluate(allowPrinter, Facts(), PrintVerdicts.Suspicious).Reason);
        Assert.Equal(PrintDecisionReasons.AllowedPrinter, PrintPolicyEvaluator.Evaluate(allowPrinter, Facts(), PrintVerdicts.Unclassified).Reason);

        // 3. Only an explicit override lets an allow rule exempt sensitive content.
        var overriding = Snapshot(block: true, config: new PrintConfig(AllowedPrinters: new() { "Office Laser" }, AllowRulesOverrideSensitive: true));
        Assert.Equal(PrintDecisionReasons.AllowedPrinter, PrintPolicyEvaluator.Evaluate(overriding, Facts(), PrintVerdicts.Sensitive).Reason);

        // 4. Verdict actions, then the default.
        var strict = Snapshot(block: true, config: new PrintConfig(SuspiciousAction: "block", UnclassifiedAction: "block", DefaultAction: "block"));
        Assert.Equal(PrintDecisionReasons.SuspiciousContent, PrintPolicyEvaluator.Evaluate(strict, Facts(), PrintVerdicts.Suspicious).Reason);
        Assert.Equal(PrintDecisionReasons.UnclassifiedContent, PrintPolicyEvaluator.Evaluate(strict, Facts(), PrintVerdicts.Unclassified).Reason);
        Assert.Equal(PrintDecisionReasons.DefaultBlock, PrintPolicyEvaluator.Evaluate(strict, Facts(), PrintVerdicts.Clean).Reason);

        // Same input, same output.
        for (var i = 0; i < 20; i++)
            Assert.Equal(PrintPolicyEvaluator.Evaluate(conflicting, Facts(), PrintVerdicts.Sensitive), PrintPolicyEvaluator.Evaluate(conflicting, Facts(), PrintVerdicts.Sensitive));
    }

    [Fact]
    public void DestinationRules_IncludingVirtualAndUnknown()
    {
        var s = Snapshot(block: true, config: new PrintConfig(BlockedDestinations: new() { "pdf_virtual", "file", "unknown" }, AllowedDestinations: new() { "local_physical" }));
        Assert.Equal(PrintDecisionReasons.BlockedDestination, PrintPolicyEvaluator.Evaluate(s, Facts(destination: "pdf_virtual"), PrintVerdicts.Clean).Reason);
        Assert.Equal("destination:unknown", PrintPolicyEvaluator.Evaluate(s, Facts(destination: "unknown"), PrintVerdicts.Clean).MatchedRule);
        Assert.Equal(PrintDecisionReasons.AllowedDestination, PrintPolicyEvaluator.Evaluate(s, Facts(destination: "local_physical"), PrintVerdicts.Unclassified).Reason);
        // Unknown destination with no rule: just the defaults.
        Assert.Equal(PrintDecisionReasons.DefaultAllow, PrintPolicyEvaluator.Evaluate(Snapshot(block: true), Facts(destination: "unknown"), PrintVerdicts.Clean).Reason);
    }

    [Fact]
    public void DependsOnContent_OnlyWhenInspectionCouldChangeTheOutcome()
    {
        Assert.True(PrintPolicyEvaluator.DependsOnContent(Snapshot(block: true), Facts()));
        Assert.False(PrintPolicyEvaluator.DependsOnContent(Snapshot(legacy: true), Facts()));
        Assert.False(PrintPolicyEvaluator.DependsOnContent(Snapshot(block: true, config: new PrintConfig(BlockedUsers: new() { "alice" })), Facts()));
        Assert.False(PrintPolicyEvaluator.DependsOnContent(Snapshot(block: true, config: new PrintConfig(SensitiveAction: "allow")), Facts()));
    }

    [Theory]
    [InlineData("inspected", 0, 0, "clean")]
    [InlineData("partially_inspected", 0, 0, "unclassified")]
    [InlineData("unsupported_format", 0, 0, "unclassified")]
    [InlineData("source_unavailable", 0, 0, "unclassified")]
    [InlineData("not_enabled", 0, 0, "unclassified")]
    [InlineData("inspected", 1, 10, "low_risk")]
    [InlineData("inspected", 1, 30, "suspicious")]
    [InlineData("partially_inspected", 2, 60, "sensitive")]
    public void Verdict_NothingFoundIsCleanOnlyWhenFullyInspected(string status, int findings, int risk, string verdict) =>
        Assert.Equal(verdict, PrintPolicyEvaluator.VerdictOf(status, findings, risk, PrintSecuritySettings.Default));

    // ------------------------------------------------------------------
    // Risk scoring
    // ------------------------------------------------------------------

    private static PrintFinding F(string detector, double confidence, string masked = "****1234", int count = 1) =>
        new(detector, PrintDetectors.CategoryOf(detector), confidence, masked, count, "test");

    private static PrintRiskContext Ctx(string destination = PrintDestinations.LocalPhysical, int? pages = 2, int? copies = 1, int repeats = 0) =>
        new(destination, pages, copies, repeats);

    [Fact]
    public void Risk_NoFindingsIsZero_WhateverTheContext()
    {
        var r = PrintRiskScorer.Score(Array.Empty<PrintFinding>(), Ctx(PrintDestinations.PdfVirtual, 500, 50, 9));
        Assert.Equal((0, "low"), (r.Score, r.Band));
        Assert.Empty(r.Reasons);
    }

    [Fact]
    public void Risk_RepresentativeScenarios()
    {
        // One card number to a local printer.
        var card = PrintRiskScorer.Score(new[] { F(PrintDetectors.CardNumber, 0.95, "**** **** **** 0366") }, Ctx());
        Assert.Equal(54, card.Score);
        Assert.Equal("high", card.Band);
        Assert.Equal("content:card_number", card.Reasons.Single().Code);

        // Same card to a PDF printer (a portable copy).
        var pdf = PrintRiskScorer.Score(new[] { F(PrintDetectors.CardNumber, 0.95) }, Ctx(PrintDestinations.PdfVirtual));
        Assert.Equal(64, pdf.Score);

        // A private key + API key, repeated, 120 pages, to a file: critical.
        var bad = PrintRiskScorer.Score(new[] { F(PrintDetectors.PrivateKey, 0.99), F(PrintDetectors.ApiKey, 0.95) }, Ctx(PrintDestinations.File, 120, 1, 2));
        Assert.Equal("critical", bad.Band);
        Assert.Equal(100, bad.Score);
        Assert.Contains(bad.Reasons, r => r.Code == "content:breadth");
        Assert.Contains(bad.Reasons, r => r.Code == "behavior:repeated" && r.Points == 10);

        // A letter with an email address and phone number in the signature: low.
        var letter = PrintRiskScorer.Score(new[] { F(PrintDetectors.Email, 0.6, "a***@example.com"), F(PrintDetectors.Phone, 0.65, "+92*******67") }, Ctx());
        Assert.Equal("low", letter.Band);
        Assert.True(letter.Score < 25);
        Assert.DoesNotContain(letter.Reasons, r => r.Code == "content:breadth");
    }

    [Fact]
    public void Risk_LowConfidenceNeverBecomesCritical()
    {
        var weak = PrintRiskScorer.Score(new[] { F(PrintDetectors.PrivateKey, 0.55), F(PrintDetectors.ApiKey, 0.5), F(PrintDetectors.CardNumber, 0.55) },
            Ctx(PrintDestinations.File, 500, 20, 5));
        Assert.True(weak.Score <= 49, $"score {weak.Score}");
        var medium = PrintRiskScorer.Score(new[] { F(PrintDetectors.PrivateKey, 0.7), F(PrintDetectors.ApiKey, 0.7) }, Ctx(PrintDestinations.File, 500, 20, 5));
        Assert.True(medium.Score <= 74, $"score {medium.Score}");
        Assert.NotEqual("critical", medium.Band);
    }

    [Fact]
    public void Risk_DoesNotDoubleCountTheSameValue_AndMissingMetadataAddsNothing()
    {
        // One distinct card value printed 40 times is one finding (count=40): no volume points.
        var once = PrintRiskScorer.Score(new[] { F(PrintDetectors.CardNumber, 0.95, count: 40) }, Ctx(pages: null, copies: null));
        Assert.Single(once.Reasons);
        Assert.Equal(54, once.Score);
        // Missing pages/copies/destination: no points, no reasons.
        var unknown = PrintRiskScorer.Score(new[] { F(PrintDetectors.CardNumber, 0.95) }, Ctx(PrintDestinations.Unknown, null, null));
        Assert.Equal(once.Score, unknown.Score);
        // Stable: same input, same score and reasons.
        var a = PrintRiskScorer.Score(new[] { F(PrintDetectors.Iban, 0.95), F(PrintDetectors.CardNumber, 0.9) }, Ctx());
        var b = PrintRiskScorer.Score(new[] { F(PrintDetectors.CardNumber, 0.9), F(PrintDetectors.Iban, 0.95) }, Ctx());
        Assert.Equal(a.Score, b.Score);
        Assert.Equal(a.Reasons.Select(r => r.Code), b.Reasons.Select(r => r.Code));
        Assert.All(a.Reasons, r => Assert.False(string.IsNullOrWhiteSpace(r.Description)));
    }

    // ------------------------------------------------------------------
    // Detector
    // ------------------------------------------------------------------

    private static string SyntheticSensitiveDocument()
    {
        var awsKey = "AKIA" + "IOSFODNN7EXAMPL1";
        return string.Join("\n",
            "Customer payment form",
            $"Credit card: {CardGrouped}  Expiry 09/29",
            "IBAN: GB82 WEST 1234 5698 7654 32",
            "CNIC: 35202-1234567-1",
            "Contact: jane.doe@contoso-health.org",
            $"aws_access_key_id = {awsKey}",
            "-----BEGIN RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEA0Z" + new string('Q', 40),
            "-----END RSA PRIVATE KEY-----",
            $"Card on file again: {CardGrouped}");
    }

    [Fact]
    public void Detector_FindsSyntheticSensitiveData_MaskedOnly()
    {
        var text = SyntheticSensitiveDocument();
        var findings = PrintSensitiveDetector.Detect(text, AllDetectors, 0.6);
        var byDetector = findings.ToDictionary(f => f.Detector);

        Assert.Equal("**** **** **** 0366", byDetector[PrintDetectors.CardNumber].MaskedValue);
        Assert.Equal(2, byDetector[PrintDetectors.CardNumber].Count); // same value twice: one finding, count 2
        Assert.Equal(PrintCategories.Financial, byDetector[PrintDetectors.CardNumber].Category);
        var found = string.Join(" | ", findings.Select(f => f.Detector + "=" + f.MaskedValue));
        foreach (var expected in new[] { PrintDetectors.Iban, PrintDetectors.NationalId, PrintDetectors.Email, PrintDetectors.ApiKey, PrintDetectors.PrivateKey })
            Assert.True(byDetector.ContainsKey(expected), $"{expected} missing; found: {found}");

        foreach (var f in findings)
        {
            Assert.DoesNotContain(CardDigits, f.MaskedValue.Replace(" ", ""));
            Assert.DoesNotContain("IOSFODNN7EXAMPL1", f.MaskedValue);
            Assert.DoesNotContain("1234567", f.MaskedValue);
            Assert.True(f.MaskedValue.Contains('*') || f.MaskedValue.Contains("masked", StringComparison.OrdinalIgnoreCase), f.MaskedValue);
        }
        // Highest-value findings first.
        Assert.Equal(PrintDetectors.PrivateKey, findings[0].Detector);
    }

    [Fact]
    public void Detector_BenignDocumentsProduceNoFindings()
    {
        var benign = string.Join("\n",
            "Minutes of the facilities meeting, 3 October 2026",
            "Attendees: 12. Budget approved: 4,500,000 PKR for Q4.",
            "Order reference 2026-10-0042, invoice total 1,234.56.",
            "Version 10.0.19045.4529 rollout scheduled; ticket #4421337.",
            "Room 204, extension 5512. Password policy: minimum 12 characters.",
            "Use the sample card 4111 1111 1111 1111 for the payment demo.",
            "The quick brown fox jumps over the lazy dog.");
        Assert.Empty(PrintSensitiveDetector.Detect(benign, AllDetectors, 0.6));
    }

    [Fact]
    public void Detector_RespectsEnabledDetectorsAndMinConfidence()
    {
        var text = SyntheticSensitiveDocument();
        var onlyCards = PrintSensitiveDetector.Detect(text, new HashSet<string> { PrintDetectors.CardNumber }, 0.6);
        Assert.All(onlyCards, f => Assert.Equal(PrintDetectors.CardNumber, f.Detector));
        Assert.Empty(PrintSensitiveDetector.Detect(text, new HashSet<string>(), 0.6));
        Assert.DoesNotContain(PrintSensitiveDetector.Detect(text, AllDetectors, 0.99), f => f.Confidence < 0.99);
    }

    [Fact]
    public void Detector_ScansLongDocumentsAcrossWindows()
    {
        var filler = string.Concat(Enumerable.Repeat("Lorem ipsum dolor sit amet, consectetur adipiscing elit. ", 4000)); // > 100k chars
        var text = filler + $"\nCredit card {CardGrouped}\n" + filler;
        var f = Assert.Single(PrintSensitiveDetector.Detect(text, AllDetectors, 0.6));
        Assert.Equal(1, f.Count);
    }

    // ------------------------------------------------------------------
    // Content inspector
    // ------------------------------------------------------------------

    private static PrintInspectionResult Inspect(byte[] data, PrintInspectionLimits? limits = null) =>
        PrintContentInspector.Inspect(() => new MemoryStream(data, writable: false), limits ?? new PrintInspectionLimits());

    [Fact]
    public void Inspector_ReadsXpsGlyphText()
    {
        var r = Inspect(Xps(FixedPage("Payment form", $"Card {CardGrouped}"), FixedPage("Page two")));
        Assert.Equal(PrintInspectionStatuses.Inspected, r.Status);
        Assert.Equal(PrintSpoolFormats.Xps, r.SpoolFormat);
        Assert.Contains($"Card {CardGrouped}", r.Text);
        Assert.Contains("Page two", r.Text);
    }

    [Fact]
    public void Inspector_ReadsInterleavedXpsPieces()
    {
        var page = FixedPage("Interleaved", $"Card {CardGrouped}");
        var half = page.Length / 2;
        var data = Zip(new[]
        {
            ("Documents/1/Pages/1.fpage/[0].piece", page[..half]),
            ("Documents/1/Pages/1.fpage/[1].last.piece", page[half..]),
        });
        var r = Inspect(data);
        Assert.Equal(PrintInspectionStatuses.Inspected, r.Status);
        Assert.Contains(CardGrouped, r.Text);
    }

    [Fact]
    public void Inspector_XpsWithGlyphIndicesOrImages_IsNotClaimedFullyInspected()
    {
        var indicesOnly = Xps("<FixedPage xmlns=\"http://schemas.microsoft.com/xps/2005/06\"><Glyphs OriginY=\"10\" Indices=\"43;72;79\" /></FixedPage>");
        var r1 = Inspect(indicesOnly);
        Assert.Equal(PrintInspectionStatuses.UnsupportedFormat, r1.Status);
        Assert.Contains("glyph indices", r1.Detail);

        var withImage = Xps("<FixedPage xmlns=\"http://schemas.microsoft.com/xps/2005/06\"><Glyphs OriginY=\"10\" UnicodeString=\"Header\" /><Path><Path.Fill><ImageBrush ImageSource=\"/r/scan.png\" /></Path.Fill></Path></FixedPage>");
        var r2 = Inspect(withImage);
        Assert.Equal(PrintInspectionStatuses.PartiallyInspected, r2.Status);
        Assert.Contains("image", r2.Detail);
    }

    [Fact]
    public void Inspector_RefusesDtdsAndExternalEntities()
    {
        var hostile = Xps("<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///c:/windows/win.ini\">]><FixedPage><Glyphs UnicodeString=\"&e;\" /></FixedPage>");
        var r = Inspect(hostile);
        Assert.NotEqual(PrintInspectionStatuses.Inspected, r.Status);
        Assert.DoesNotContain("[fonts]", r.Text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Inspector_ReadsRealGdiEmfInsideAnEmfSpool()
    {
        var page1 = Emf(new[] { "Payroll export", $"Card {CardGrouped}" });
        var page2 = Emf(new[] { "Second page" });
        var r = Inspect(EmfSpool(page1, page2));
        Assert.Equal(PrintInspectionStatuses.Inspected, r.Status);
        Assert.Equal(PrintSpoolFormats.EmfSpool, r.SpoolFormat);
        Assert.Contains($"Card {CardGrouped}", r.Text);
        Assert.Contains("Second page", r.Text);

        var bare = Inspect(page1);
        Assert.Equal(PrintSpoolFormats.Emf, bare.SpoolFormat);
        Assert.Contains("Payroll export", bare.Text);
    }

    [Fact]
    public void Inspector_EmfGlyphIndexText_IsUnsupportedNotInspected()
    {
        var r = Inspect(EmfSpool(Emf(new[] { "secret text" }, glyphIndices: true)));
        Assert.Equal(PrintInspectionStatuses.UnsupportedFormat, r.Status);
        Assert.Equal("", r.Text);

        var mixed = Inspect(EmfSpool(Emf(new[] { "readable" }), Emf(new[] { "unreadable" }, glyphIndices: true)));
        Assert.Equal(PrintInspectionStatuses.PartiallyInspected, mixed.Status);
        Assert.Contains("glyph indices", mixed.Detail);
    }

    [Fact]
    public void Inspector_ReadsPdfAndPlainTextSpoolData()
    {
        var path = Path.Combine(Path.GetTempPath(), $"zz-print-{Guid.NewGuid():N}.pdf");
        try
        {
            TestDocuments.Pdf(path, $"Card {CardGrouped}");
            var r = Inspect(File.ReadAllBytes(path));
            Assert.Equal(PrintSpoolFormats.Pdf, r.SpoolFormat);
            Assert.Equal(PrintInspectionStatuses.Inspected, r.Status);
            Assert.Contains("0366", r.Text);
        }
        finally
        {
            File.Delete(path);
        }

        var text = Inspect(Encoding.UTF8.GetBytes($"Plain text job\r\nCard {CardGrouped}\r\n"));
        Assert.Equal(PrintSpoolFormats.Text, text.SpoolFormat);
        Assert.Equal(PrintInspectionStatuses.Inspected, text.Status);
    }

    [Theory]
    [InlineData("\u001bE\u001b&l0O\u001b(s0p12h", "pcl")]
    [InlineData("%!PS-Adobe-3.0\n%%Pages: 1\n", "postscript")]
    [InlineData("\u001b%-12345X@PJL JOB\r\n@PJL ENTER LANGUAGE=PCL\r\n", "pjl")]
    public void Inspector_PrinterLanguagesAreUnsupported_NeverReconstructed(string head, string format)
    {
        var r = Inspect(Encoding.Latin1.GetBytes(head + new string('x', 200)));
        Assert.Equal(PrintInspectionStatuses.UnsupportedFormat, r.Status);
        Assert.Equal(format, r.SpoolFormat);
        Assert.Equal("", r.Text);
    }

    [Fact]
    public void Inspector_MissingDeniedEmptyCorruptOrOversized_AreReportedNotCrashed()
    {
        Assert.Equal(PrintInspectionStatuses.SourceUnavailable,
            PrintContentInspector.Inspect(() => throw new FileNotFoundException(), new PrintInspectionLimits()).Status);
        var denied = PrintContentInspector.Inspect(() => throw new UnauthorizedAccessException(), new PrintInspectionLimits());
        Assert.Equal(PrintInspectionStatuses.InspectionFailed, denied.Status);
        Assert.Contains("LocalSystem", denied.Detail);
        Assert.Equal(PrintInspectionStatuses.SourceUnavailable, Inspect(Array.Empty<byte>()).Status);
        Assert.Equal(PrintInspectionStatuses.UnsupportedFormat, Inspect(new byte[] { 0, 1, 2, 3, 0xFF, 0xFE, 9, 9, 9 }).Status);

        var truncatedXps = Xps(FixedPage("x")).AsSpan(0, 60).ToArray();
        Assert.Equal(PrintInspectionStatuses.InspectionFailed, Inspect(truncatedXps).Status);

        var big = Xps(FixedPage(new string('a', 5000)));
        var oversized = Inspect(big, new PrintInspectionLimits(MaxSpoolBytes: 100));
        Assert.Equal(PrintInspectionStatuses.InspectionFailed, oversized.Status);
        Assert.Contains("inspection limit", oversized.Detail);

        var emfCut = Inspect(EmfSpool(Emf(new[] { "page one" }), Emf(new[] { "page two" })), new PrintInspectionLimits(MaxSpoolBytes: 400));
        Assert.Equal(PrintInspectionStatuses.PartiallyInspected, emfCut.Status);
    }
}
