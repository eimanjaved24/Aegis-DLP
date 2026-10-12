using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Browser upload security, Phase 2 (agent side): the extension protocol, the
// decision engine (path verification, file identity, policy, tokens), the
// attempt tracker (states, outcomes, verification, events) and the broker
// over a real named pipe. No browser here -- the real-browser tests are
// browser-extension/test/e2e.
public class BrowserUploadEnforcementTests : IDisposable
{
    private static readonly DateTime T = new(2026, 10, 12, 9, 0, 0, DateTimeKind.Utc);
    private const string Cnic = "35202-1234567-1";
    private const string ExtOrigin = "chrome-extension://bhkdnhmbcfdkgnibeekknmpkfhkdjgbn/";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisDlpBrowserP2_" + Guid.NewGuid());

    public BrowserUploadEnforcementTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* best effort */ }
    }

    private string WriteText(string name, string text)
    {
        var p = Path.Combine(_dir, name);
        File.WriteAllText(p, text);
        return p;
    }

    private static BrowserUploadPolicySnapshot Policy(BrowserUploadConfig? cfg = null, bool enabled = true) =>
        BrowserUploadPolicySnapshot.FromPolicies(new List<PolicyItem>
        {
            new("22222222-2222-4222-8222-222222222222", BrowserUploadPolicyTypes.MonitorBrowserUploads, enabled, "2026-10-12T00:00:00Z",
                BrowserUploadConfig: cfg ?? new BrowserUploadConfig(Enforcement: "extension")),
        }, "hash-p2");

    private static BrowserUploadConfig Enforce(string action = "block", string incomplete = "allow") =>
        new(Action: action, Enforcement: "extension", IncompleteScanAction: incomplete);

    private static BxFile FileOf(string path, string? sha = null)
    {
        var fi = new FileInfo(path);
        return new BxFile(fi.Name, fi.Length, new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeMilliseconds(), "text/plain", sha);
    }

    private static BxEvaluate Evaluate(IEnumerable<BxFile> files, string? origin = "https://upload.example", string mechanism = "file_input",
        List<List<string>>? candidates = null, string? top = null, string? id = null) =>
        new(id ?? Guid.NewGuid().ToString(), mechanism, top is null ? "top" : "subframe", origin, top, files.ToList(), T.ToString("O"), candidates);

    private static readonly BxHostHello Host = new("1.0.0", ExtOrigin, "edge", "155.0", "1.0.0");

    private static string Sha(string path) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();

    // ------------------------------------------------------------- protocol

    [Fact]
    public void Protocol_AcceptsWellFormedMessages_FromTheRightSender()
    {
        var ev = Evaluate(new[] { new BxFile("a.txt", 1, 1) });
        var parsed = BrowserExtensionProtocol.Parse(BrowserExtensionProtocol.Encode(ev), BrowserExtensionProtocol.Sender.Extension);
        Assert.IsType<BxEvaluate>(parsed);
        var cfg = new BxConfig(true, "extension", "fail_closed", 5000, "confirm", "v1");
        Assert.Null(new BxConfigMessage(cfg).Validate()); // regression: a valid config used to be reported invalid
        Assert.IsType<BxConfigMessage>(BrowserExtensionProtocol.Parse(BrowserExtensionProtocol.Encode(new BxConfigMessage(cfg)), BrowserExtensionProtocol.Sender.Agent));
        Assert.IsType<BxHostHello>(BrowserExtensionProtocol.Parse(BrowserExtensionProtocol.Encode(Host), BrowserExtensionProtocol.Sender.Host));
        using var doc = JsonDocument.Parse(BrowserExtensionProtocol.Encode(new BxPong("connected")));
        Assert.Equal("pong", doc.RootElement.GetProperty("type").GetString());
    }

    [Theory]
    [InlineData("{\"v\":1,\"type\":\"run\",\"cmd\":\"calc.exe\"}", "unknown or wrong-direction")]
    [InlineData("{\"v\":1,\"type\":\"decision\",\"id\":\"11111111-2222-4333-8444-555555555555\"}", "unknown or wrong-direction")]
    [InlineData("{\"v\":2,\"type\":\"ping\"}", "unsupported_version")]
    [InlineData("{\"v\":1,\"type\":\"ping\",\"extra\":1}", "invalid ping fields")]
    [InlineData("{\"v\":1,\"type\":\"evaluate\",\"id\":\"11111111-2222-4333-8444-555555555555\",\"mechanism\":\"file_input\",\"frame\":\"top\",\"origin\":\"https://a.example/x?token=1\",\"files\":[{\"name\":\"a\",\"size\":1,\"last_modified\":1}],\"observed_at\":\"2026-10-12T09:00:00Z\"}", "origin")]
    [InlineData("{\"v\":1,\"type\":\"evaluate\",\"id\":\"11111111-2222-4333-8444-555555555555\",\"mechanism\":\"file_input\",\"frame\":\"top\",\"origin\":\"https://a.example\",\"files\":[{\"name\":\"..\\\\..\\\\x\",\"size\":1,\"last_modified\":1}],\"observed_at\":\"2026-10-12T09:00:00Z\"}", "file name")]
    [InlineData("{\"v\":1,\"type\":\"evaluate\",\"id\":\"11111111-2222-4333-8444-555555555555\",\"mechanism\":\"file_input\",\"frame\":\"top\",\"origin\":\"https://a.example\",\"files\":[{\"name\":\"a\",\"size\":1,\"last_modified\":1}],\"observed_at\":\"2026-10-12T09:00:00Z\",\"candidates\":[[\"C:\\\\x\"]]}", "only be added by the native host")]
    [InlineData("{\"v\":1,\"type\":\"fallback_report\",\"id\":\"11111111-2222-4333-8444-555555555555\",\"mechanism\":\"file_input\",\"frame\":\"top\",\"origin\":\"https://a.example\",\"files\":[{\"name\":\"a\",\"size\":1,\"last_modified\":1}],\"observed_at\":\"2026-10-12T09:00:00Z\",\"reason\":\"decision_timeout\",\"fallback_mode\":\"fail_closed\",\"outcome\":\"released\",\"at\":\"2026-10-12T09:00:01Z\"}", "does not match fallback_mode")]
    [InlineData("not json", "malformed JSON")]
    public void Protocol_RefusesInvalidMessages(string json, string reason)
    {
        var ex = Assert.Throws<BrowserExtensionProtocolException>(() =>
            BrowserExtensionProtocol.Parse(Encoding.UTF8.GetBytes(json), BrowserExtensionProtocol.Sender.Extension));
        Assert.Contains(reason, ex.Message);
    }

    [Fact]
    public async Task Framing_RoundTrips_AndRefusesOversizedOrTruncatedFrames()
    {
        using var ms = new MemoryStream();
        await BrowserExtensionProtocol.WriteAsync(ms, new BxPing(), CancellationToken.None);
        ms.Position = 0;
        var frame = await BrowserExtensionProtocol.ReadFrameAsync(ms, CancellationToken.None);
        Assert.IsType<BxPing>(BrowserExtensionProtocol.Parse(frame!, BrowserExtensionProtocol.Sender.Extension));
        Assert.Null(await BrowserExtensionProtocol.ReadFrameAsync(ms, CancellationToken.None)); // clean end

        var big = new MemoryStream(BitConverter.GetBytes(BrowserExtensionProtocol.MaxMessageBytes + 1));
        await Assert.ThrowsAsync<BrowserExtensionProtocolException>(() => BrowserExtensionProtocol.ReadFrameAsync(big, CancellationToken.None));
        var truncated = new MemoryStream(BitConverter.GetBytes(10).Concat(new byte[] { 1, 2, 3 }).ToArray());
        await Assert.ThrowsAsync<BrowserExtensionProtocolException>(() => BrowserExtensionProtocol.ReadFrameAsync(truncated, CancellationToken.None));
        Assert.Throws<BrowserExtensionProtocolException>(() => BrowserExtensionProtocol.Encode(new BxError(null, "made_up_code", "x")));
    }

    // ------------------------------------------------------- decision engine

    [Fact]
    public void Decide_UsesAVerifiedDialogPath_AndBlocksSensitiveContent()
    {
        var path = WriteText("payroll.csv", $"name,cnic\nAyesha,{Cnic}\n");
        var engine = new BrowserUploadDecisionEngine(new BrowserUploadFileAnalyzer(), now: () => T);
        var d = engine.Decide(Evaluate(new[] { FileOf(path, Sha(path)) }, candidates: new() { new() { path } }), Policy(Enforce()), _ => true);
        var f = Assert.Single(d.Files);
        Assert.Equal(path, f.Path);
        Assert.Equal("verified_hash", f.Identity);
        Assert.Equal("confidential", f.Analysis.Classification);
        Assert.Equal(("block", "block"), (d.Decision, d.EffectiveAction));
        Assert.Contains("sensitive_content", d.Message!.Reasons);
        Assert.Contains("national id x1", d.Message.Message);
        Assert.DoesNotContain(Cnic, JsonSerializer.Serialize(d.Message));
        Assert.True(engine.VerifyToken(d, d.Message.Token));
        Assert.False(engine.VerifyToken(d, d.Message.Token[..^2] + "AA"));
        Assert.False(new BrowserUploadDecisionEngine(new BrowserUploadFileAnalyzer(), now: () => T).VerifyToken(d, d.Message.Token)); // another agent instance
        Assert.Equal(T + BrowserUploadDecisionEngine.DecisionValidity, d.ExpiresAt);
    }

    [Fact]
    public void Decide_IgnoresDialogHintsThatDoNotMatchTheBrowsersFile()
    {
        var path = WriteText("report.txt", $"CNIC {Cnic}");
        var other = WriteText("other.txt", "x");
        var file = FileOf(path);
        var engine = new BrowserUploadDecisionEngine(new BrowserUploadFileAnalyzer());
        foreach (var (candidates, canRead, label) in new (List<string>, bool, string)[]
        {
            (new() { other }, true, "different name"),
            (new() { path }, false, "the browser's user can't read it"),
            (new() { "report.txt" }, true, "not a full path"),
            (new() { @"\\.\C:\report.txt" }, true, "device path"),
        })
        {
            var d = engine.Decide(Evaluate(new[] { file }, candidates: new() { candidates }), Policy(Enforce(incomplete: "warn")), _ => canRead);
            Assert.True(d.Files[0].Path is null, label);
            Assert.Equal("unverified", d.Files[0].Identity);
            Assert.Equal("unknown", d.Files[0].Analysis.Classification); // never "clean" without content
        }
        // Size or time that differ from the browser's: not the same file.
        var wrongSize = file with { Size = file.Size + 1 };
        var wrongTime = file with { LastModified = file.LastModified - 60_000 };
        Assert.Null(engine.Decide(Evaluate(new[] { wrongSize }, candidates: new() { new() { path } }), Policy(Enforce()), _ => true).Files[0].Path);
        Assert.Null(engine.Decide(Evaluate(new[] { wrongTime }, candidates: new() { new() { path } }), Policy(Enforce()), _ => true).Files[0].Path);
    }

    [Fact]
    public void Decide_AHashMismatchMeansTheFileChanged_AndIsNeverDecidedOnStaleContent()
    {
        var path = WriteText("draft.txt", "harmless now");
        var engine = new BrowserUploadDecisionEngine(new BrowserUploadFileAnalyzer());
        var browserHash = new string('a', 64); // what the browser read before the file changed
        var d = engine.Decide(Evaluate(new[] { FileOf(path, browserHash) }, candidates: new() { new() { path } }),
            Policy(Enforce(incomplete: "block")), _ => true);
        var f = d.Files[0];
        Assert.Equal("mismatch", f.Identity);
        Assert.Equal("stale", f.Analysis.ContentScanStatus);
        Assert.Equal("unknown", f.Analysis.Classification);
        Assert.Equal(("block", "incomplete_scan"), (d.Decision, f.Decision.Reason));
    }

    [Fact]
    public void Decide_EffectiveActionFollowsEnforcementModeAndConfiguredAction()
    {
        var engine = new BrowserUploadDecisionEngine(new BrowserUploadFileAnalyzer());
        var ev = () => Evaluate(new[] { new BxFile("a.txt", 3, 1) }, origin: "https://blocked.example");
        BrowserUploadConfig Cfg(string action, string enforcement) => new(Action: action, Enforcement: enforcement, BlockedDestinations: new() { "blocked.example" });
        Assert.Equal("block", engine.Decide(ev(), Policy(Cfg("block", "extension")), _ => true).EffectiveAction);
        Assert.Equal("warn", engine.Decide(ev(), Policy(Cfg("warn", "extension")), _ => true).EffectiveAction);
        Assert.Equal("monitor", engine.Decide(ev(), Policy(Cfg("monitor", "extension")), _ => true).EffectiveAction);
        Assert.Equal("monitor", engine.Decide(ev(), Policy(Cfg("block", "off")), _ => true).EffectiveAction);
        Assert.Equal("monitor", engine.Decide(ev(), BrowserUploadPolicySnapshot.None, _ => true).EffectiveAction);
    }

    [Fact]
    public void Decide_ScopeSizeTopFrameAndOpaqueOrigins()
    {
        var engine = new BrowserUploadDecisionEngine(new BrowserUploadFileAnalyzer());
        var p = Policy(new BrowserUploadConfig(Action: "block", Enforcement: "extension", IncompleteScanAction: "allow", MaxFileSizeMb: 1,
            BlockedDestinations: new() { "evil.example" }, UnknownDestinationAction: "block"));
        // Out of scope (png is not a monitored extension): allowed without analysis.
        var png = engine.Decide(Evaluate(new[] { new BxFile("photo.png", 5, 1) }), p, _ => true);
        Assert.False(png.Files[0].InScope);
        Assert.Equal("allow", png.Decision);
        // Size rule.
        var big = engine.Decide(Evaluate(new[] { new BxFile("big.txt", 2L * 1024 * 1024, 1) }), p, _ => true);
        Assert.Equal(("block", "file_too_large"), (big.Decision, big.Files[0].Decision.Reason));
        // An upload widget framed by a blocked page.
        var framed = engine.Decide(Evaluate(new[] { new BxFile("a.txt", 3, 1) }, origin: "https://widget.example", top: "https://evil.example"), p, _ => true);
        Assert.Equal("blocked_destination", framed.Files[0].Decision.Reason);
        Assert.Equal("widget.example", framed.Destination.Host);
        Assert.Equal("evil.example", framed.TopHost);
        // Opaque origin (sandboxed frame): destination unknown -> its rule.
        var opaque = engine.Decide(Evaluate(new[] { new BxFile("a.txt", 3, 1) }, origin: null), p, _ => true);
        Assert.Equal(("block", "unknown_destination"), (opaque.Decision, opaque.Files[0].Decision.Reason));
        // Several files: the attempt takes the strictest decision.
        var mixed = engine.Decide(Evaluate(new[] { new BxFile("ok.txt", 3, 1), new BxFile("huge.txt", 5L * 1024 * 1024, 1) }), p, _ => true);
        Assert.Equal(new[] { "allow", "block" }, mixed.Files.Select(f => f.Decision.Decision));
        Assert.Equal("block", mixed.Decision);
    }

    // --------------------------------------------------------------- tracker

    private (BrowserUploadAttemptTracker Tracker, BrowserUploadDecisionEngine Engine, List<BrowserUploadEventItem> Events, Func<DateTime> Clock, Action<TimeSpan> Advance)
        NewTracker()
    {
        var now = T;
        var events = new List<BrowserUploadEventItem>();
        var analyzer = new BrowserUploadFileAnalyzer(now: () => now);
        var engine = new BrowserUploadDecisionEngine(analyzer, now: () => now);
        var tracker = new BrowserUploadAttemptTracker(engine, analyzer, events.Add, () => now);
        return (tracker, engine, events, () => now, d => now += d);
    }

    private static BrowserUploadAttemptDecision Run(BrowserUploadAttemptTracker t, BrowserUploadDecisionEngine e, BxEvaluate ev, BrowserUploadPolicySnapshot p)
    {
        Assert.True(t.DecisionRequested(ev, Host));
        var d = e.Decide(ev, p, _ => true);
        t.DecisionReturned(d);
        return d;
    }

    [Fact]
    public void Tracker_VerifiedWithhold_IsBlocked_AndPrevented()
    {
        var (t, e, events, clock, _) = NewTracker();
        var d = Run(t, e, Evaluate(new[] { new BxFile("a.txt", 3, 1) }, origin: "https://evil.example"),
            Policy(new BrowserUploadConfig(Action: "block", Enforcement: "extension", BlockedDestinations: new() { "evil.example" })));
        Assert.True(t.RecordOutcome(new BxOutcome(d.Evaluate.Id, d.Message!.Token, "withheld", null, clock().ToString("O"))));
        var ev = Assert.Single(events);
        Assert.Equal((3, "blocked", "upload_blocked", "prevented", true), (ev.SchemaVersion, ev.EnforcementStatus, ev.UploadState, ev.UploadStatus, ev.OutcomeVerified));
        Assert.Equal(new[] { "file_selected", "upload_attempt_observed", "decision_requested", "decision_returned", "upload_blocked" },
            ev.StateHistory!.Select(s => s.State));
        Assert.True(BrowserUploadStates.IsValidHistory(ev.StateHistory!.Select(s => s.State).ToList()));
        Assert.Equal(("extension", "high", "agent", "block"), (ev.DestinationSource, ev.DestinationConfidence, ev.DecisionSource, ev.EffectiveAction));
        Assert.True(ev.Alert);
        Assert.False(t.RecordOutcome(new BxOutcome(d.Evaluate.Id, d.Message.Token, "withheld", null, clock().ToString("O")))); // once only
    }

    [Theory]
    [InlineData("block", "withheld", false, "outcome_unverified", "upload_outcome_unknown")]
    [InlineData("block", "released", true, "enforcement_failed", "enforcement_failed")]
    [InlineData("block", "withhold_failed", true, "enforcement_failed", "enforcement_failed")]
    [InlineData("block", "user_proceeded", true, "enforcement_failed", "enforcement_failed")]
    [InlineData("warn", "user_proceeded", true, "warned_proceeded", "upload_outcome_unknown")]
    [InlineData("warn", "user_cancelled", true, "warned_cancelled", "upload_blocked")]
    [InlineData("warn", "released", true, "enforcement_failed", "enforcement_failed")] // confirm mode needs a choice
    [InlineData("allow", "released", true, "allowed", "upload_outcome_unknown")]
    [InlineData("allow", "release_failed", true, "enforcement_failed", "enforcement_failed")]
    [InlineData("allow", "superseded", true, "superseded", "upload_outcome_unknown")]
    [InlineData("monitor", "released", true, "monitor_only", "upload_outcome_unknown")]
    public void Tracker_OutcomesAreClassifiedAgainstTheAgentsOwnDecision(string action, string outcome, bool withToken, string status, string final)
    {
        var (t, e, events, clock, _) = NewTracker();
        var cfg = action == "allow"
            ? new BrowserUploadConfig(Enforcement: "extension", IncompleteScanAction: "allow")
            : new BrowserUploadConfig(Action: action, Enforcement: "extension", BlockedDestinations: new() { "evil.example" });
        var d = Run(t, e, Evaluate(new[] { new BxFile("a.txt", 3, 1) }, origin: "https://evil.example"), Policy(cfg));
        t.RecordOutcome(new BxOutcome(d.Evaluate.Id, withToken ? d.Message!.Token : null, outcome, null, clock().ToString("O")));
        var ev = Assert.Single(events);
        Assert.Equal((status, final), (ev.EnforcementStatus, ev.UploadState));
        Assert.Equal(final == "upload_blocked" ? "prevented" : "unknown", ev.UploadStatus);
        Assert.True(BrowserUploadStates.IsValidHistory(ev.StateHistory!.Select(s => s.State).ToList()));
        Assert.DoesNotContain(ev.StateHistory!, s => s.State == BrowserUploadStates.Completed);
        if (status == "blocked") Assert.True(ev.OutcomeVerified);
    }

    [Fact]
    public void Tracker_MissingOutcome_ReplayedAttempts_AndBounds()
    {
        var (t, e, events, clock, advance) = NewTracker();
        var d = Run(t, e, Evaluate(new[] { new BxFile("a.txt", 3, 1) }), Policy(Enforce()));
        Assert.False(t.DecisionRequested(d.Evaluate, Host)); // replayed id
        Assert.False(t.RecordOutcome(new BxOutcome(Guid.NewGuid().ToString(), null, "withheld", null, clock().ToString("O"))));
        advance(BrowserUploadAttemptTracker.OutcomeWindow + TimeSpan.FromSeconds(1));
        Assert.Equal(1, t.Sweep());
        var ev = Assert.Single(events);
        Assert.Equal(("outcome_not_reported", "upload_outcome_unknown", (string?)null), (ev.EnforcementStatus, ev.UploadState, ev.Outcome));

        for (var i = 0; i < BrowserUploadAttemptTracker.MaxAttempts; i++)
        {
            Assert.True(t.DecisionRequested(Evaluate(new[] { new BxFile("a.txt", 3, 1) }), Host));
        }
        Assert.False(t.DecisionRequested(Evaluate(new[] { new BxFile("a.txt", 3, 1) }), Host));
    }

    [Fact]
    public void Tracker_Fallbacks_AreRecordedAsFallbacks_WithTheRightTimeline()
    {
        var (t, e, events, clock, _) = NewTracker();
        // Agent never reached: enforcement_unavailable.
        var files = new List<BxFile> { new("a.txt", 3, 1) };
        t.RecordFallback(new BxFallbackReport(Guid.NewGuid().ToString(), "drag_drop", "top", "https://x.example", null, files, T.ToString("O"),
            "host_unavailable", "fail_closed", "withheld", T.ToString("O")), Host, Policy(Enforce()));
        // The agent decided, but too late for the extension: decision_timeout.
        var d = Run(t, e, Evaluate(files), Policy(Enforce()));
        t.RecordFallback(new BxFallbackReport(d.Evaluate.Id, "file_input", "top", "https://upload.example", null, files, T.ToString("O"),
            "decision_timeout", "fail_open", "released", T.ToString("O")), Host, Policy(Enforce()));
        Assert.Equal(2, events.Count);
        Assert.Equal(("fallback_blocked", "upload_blocked", "fallback", "unverified"), (events[0].EnforcementStatus, events[0].UploadState, events[0].DecisionSource, events[0].FileIdentity));
        Assert.Equal(new[] { "upload_attempt_observed", "enforcement_unavailable", "upload_blocked" }, events[0].StateHistory!.Select(s => s.State));
        Assert.Equal(("fallback_allowed", "upload_outcome_unknown"), (events[1].EnforcementStatus, events[1].UploadState));
        Assert.Equal(new[] { "file_selected", "upload_attempt_observed", "decision_requested", "decision_returned", "decision_timeout", "upload_allowed_to_proceed", "upload_outcome_unknown" },
            events[1].StateHistory!.Select(s => s.State));
        Assert.All(events, ev => Assert.Equal("decision_unavailable", ev.DecisionReason));
        Assert.Equal(("block", "allow"), (events[0].EffectiveAction, events[1].EffectiveAction));
    }

    [Fact]
    public void Tracker_ExtensionClockIsNeverTrustedForTheFuture()
    {
        var (t, e, events, clock, _) = NewTracker();
        var ev = Evaluate(new[] { new BxFile("a.txt", 3, 1) }) with { ObservedAt = T.AddDays(30).ToString("O") };
        var d = Run(t, e, ev, Policy(Enforce()));
        t.RecordOutcome(new BxOutcome(d.Evaluate.Id, d.Message!.Token, "released", null, T.AddYears(1).ToString("O")));
        Assert.All(events.Single().StateHistory!, s => Assert.True(DateTime.Parse(s.At, null, System.Globalization.DateTimeStyles.RoundtripKind) <= clock()));
    }

    // Regression: Phase 1 (schema 2) events must keep their exact wire shape,
    // or a manager would refuse them -- Phase 2 fields are omitted when null.
    [Fact]
    public void Phase1Events_CarryNoPhase2Fields()
    {
        var path = WriteText("plain.txt", "hello");
        var ev = new BrowserUploadObservationProcessor(new BrowserUploadFileAnalyzer()).Process(
            new BrowserFileDialogDetection
            {
                TimestampUtc = T, BrowserProcessName = "msedge", BrowserProcessId = 1, SelectedFilePath = path, SelectedFileExtension = "txt",
                Confidence = BrowserUploadConfidence.Medium, Notes = "x",
            },
            BrowserUploadDestinationInfo.None, Policy(), true, false, T);
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(ev));
        var names = doc.RootElement.EnumerateObject().Select(p => p.Name).ToHashSet();
        foreach (var k in new[] { "source", "attempt_id", "mechanism", "upload_state", "state_history", "outcome", "outcome_verified", "decision_source" })
        {
            Assert.DoesNotContain(k, names);
        }
        Assert.Equal(2, ev.SchemaVersion);
    }

    // Writes Phase 2 events produced by the real decision engine and tracker
    // to manager/server/test/fixtures/browser-upload-agent-phase2-events.json
    // (posted through the manager's real route and schema by its tests).
    [Fact]
    public void WritesThePhase2ContractFixture()
    {
        var (t, e, events, clock, advance) = NewTracker();
        var path = WriteText("payroll.csv", $"name,cnic\nAyesha,{Cnic}\n");
        var block = Policy(new BrowserUploadConfig(Action: "block", Enforcement: "extension", IncompleteScanAction: "allow"));
        var n = 0;
        string Id() => $"00000000-0000-4000-9000-{++n:D12}";

        var d1 = Run(t, e, Evaluate(new[] { FileOf(path, Sha(path)) }, candidates: new() { new() { path } }, id: Id()), block);
        t.RecordOutcome(new BxOutcome(d1.Evaluate.Id, d1.Message!.Token, "withheld", "files kept from the page", clock().ToString("O")));
        var d2 = Run(t, e, Evaluate(new[] { new BxFile("notes.txt", 10, 1) }, mechanism: "drag_drop", id: Id()), block);
        t.RecordOutcome(new BxOutcome(d2.Evaluate.Id, d2.Message!.Token, "released", null, clock().ToString("O")));
        var warn = Policy(new BrowserUploadConfig(Action: "warn", Enforcement: "extension", BlockedDestinations: new() { "upload.example" }));
        var d3 = Run(t, e, Evaluate(new[] { new BxFile("a.txt", 3, 1), new BxFile("b.txt", 4, 1) }, id: Id()), warn);
        t.RecordOutcome(new BxOutcome(d3.Evaluate.Id, d3.Message!.Token, "user_cancelled", null, clock().ToString("O")));
        var blockEvil = Policy(new BrowserUploadConfig(Action: "block", Enforcement: "extension", BlockedDestinations: new() { "evil.example" }));
        var d4 = Run(t, e, Evaluate(new[] { new BxFile("c.txt", 3, 1) }, id: Id(), origin: "https://evil.example"), blockEvil);
        t.RecordOutcome(new BxOutcome(d4.Evaluate.Id, null, "withheld", null, clock().ToString("O"))); // no token
        var d5 = Run(t, e, Evaluate(new[] { new BxFile("d.txt", 3, 1) }, id: Id(), origin: "https://evil.example"), blockEvil);
        t.RecordOutcome(new BxOutcome(d5.Evaluate.Id, d5.Message!.Token, "released", null, clock().ToString("O"))); // enforcement failed
        t.RecordFallback(new BxFallbackReport(Id(), "paste", "top", "https://chat.example", null, new() { new("p.txt", 3, 1) }, T.ToString("O"),
            "host_unavailable", "fail_closed", "withheld", T.ToString("O")), Host, block);
        Run(t, e, Evaluate(new[] { new BxFile("e.txt", 3, 1) }, id: Id()), block);
        advance(BrowserUploadAttemptTracker.OutcomeWindow + TimeSpan.FromSeconds(1));
        t.Sweep();

        var pinned = events.Select((ev, i) => ev with
        {
            EventId = $"00000000-0000-4000-a000-{i + 1:D12}",
            PathHash = ev.PathHash is null ? null : "p-" + new string('b', 32),
            FileLocation = ev.FileLocation == "unknown" ? "unknown" : "user_profile",
            FileModifiedAt = ev.FileModifiedAt is null ? null : T.ToString("O"),
        }).ToList();
        var json = JsonSerializer.Serialize(new { events = pinned }, new JsonSerializerOptions { WriteIndented = true });
        Assert.DoesNotContain(Cnic, json);
        Assert.DoesNotContain(_dir, json);
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !Directory.Exists(Path.Combine(root.FullName, "manager", "server", "test"))) root = root.Parent;
        File.WriteAllText(Path.Combine(root!.FullName, "manager", "server", "test", "fixtures", "browser-upload-agent-phase2-events.json"),
            json.Replace("\r\n", "\n") + "\n");
        Assert.Equal(new[] { "blocked", "allowed", "warned_cancelled", "warned_cancelled", "outcome_unverified", "enforcement_failed", "fallback_blocked", "outcome_not_reported" },
            pinned.Select(p => p.EnforcementStatus));
    }

    // ------------------------------------------------- broker (real pipe)

    private sealed class StaticOptions(AgentOptions value) : IOptionsMonitor<AgentOptions>
    {
        public AgentOptions CurrentValue => value;
        public AgentOptions Get(string? name) => value;
        public IDisposable? OnChange(Action<AgentOptions, string?> listener) => null;
    }

    private async Task<(BrowserExtensionBroker Broker, PolicyStore Store, string Pipe, CancellationTokenSource Cts)> StartBroker(string? allowedImage = null)
    {
        var pipe = $"AegisDlp.BrowserBroker.Test.{Guid.NewGuid():N}";
        var store = new DpapiSecureFileStore(new DpapiEncryptionService());
        var policyStore = new PolicyStore(_dir, store);
        policyStore.Save(new PolicyResponse(new List<PolicyItem>
        {
            new("22222222-2222-4222-8222-222222222222", BrowserUploadPolicyTypes.MonitorBrowserUploads, true, "2026-10-12T00:00:00Z",
                BrowserUploadConfig: new BrowserUploadConfig(Action: "block", Enforcement: "extension", BlockedDestinations: new() { "evil.example" })),
        }, "h1", 60));
        var options = new AgentOptions
        {
            ManagerBaseUrl = "http://127.0.0.1:1",
            BrowserBrokerPipeName = pipe,
            BrowserHostAllowedPaths = new[] { allowedImage ?? Environment.ProcessPath! },
        };
        var broker = new BrowserExtensionBroker(NullLogger<BrowserExtensionBroker>.Instance, policyStore, new ConfigStore(_dir), new ManagerApiClient(new HttpClient(), new StaticOptions(options)),
            new BrowserUploadEventQueue(_dir, store), new StaticOptions(options));
        var cts = new CancellationTokenSource();
        await broker.StartAsync(cts.Token);
        return (broker, policyStore, pipe, cts);
    }

    private static async Task<NamedPipeClientStream> Connect(string pipe)
    {
        var c = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
        await c.ConnectAsync(5000);
        return c;
    }

    private static async Task<BxMessage?> Read(Stream s, int timeoutMs = 10000)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        try
        {
            var f = await BrowserExtensionProtocol.ReadFrameAsync(s, cts.Token);
            return f is null ? null : BrowserExtensionProtocol.Parse(f, BrowserExtensionProtocol.Sender.Agent);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException)
        {
            return null;
        }
    }

    [Fact]
    public async Task Broker_ServesTheAllowlistedHost_AndDecidesOverARealPipe()
    {
        var (broker, policyStore, pipe, cts) = await StartBroker();
        try
        {
            await using var c = await Connect(pipe);
            await BrowserExtensionProtocol.WriteAsync(c, Host, CancellationToken.None);
            var ack = Assert.IsType<BxHelloAck>(await Read(c));
            Assert.Equal(("connected", "extension"), (ack.Agent, ack.Config!.Enforcement));

            var ids = Enumerable.Range(0, 4).Select(_ => Guid.NewGuid().ToString()).ToList();
            foreach (var id in ids) // concurrent attempts on one connection
            {
                await BrowserExtensionProtocol.WriteAsync(c, Evaluate(new[] { new BxFile("a.txt", 3, 1) }, origin: "https://evil.example", id: id) with { Candidates = new() { new() } }, CancellationToken.None);
            }
            var decisions = new List<BxDecision>();
            while (decisions.Count < ids.Count && await Read(c) is { } m)
            {
                if (m is BxDecision d) decisions.Add(d);
            }
            Assert.Equal(ids.OrderBy(x => x), decisions.Select(d => d.Id).OrderBy(x => x));
            Assert.All(decisions, d => Assert.Equal("block", d.EffectiveAction));

            // Dialog-path hints, as the native host attaches them: the broker
            // checks access by impersonating this pipe client, hashes the file,
            // scans it and decides on its content.
            var sensitive = WriteText("customers.csv", $"name,cnic\nAyesha,{Cnic}\n");
            var withPath = Evaluate(new[] { FileOf(sensitive, Sha(sensitive)) }, origin: "https://ok.example") with { Candidates = new() { new() { sensitive } } };
            await BrowserExtensionProtocol.WriteAsync(c, withPath, CancellationToken.None);
            BxDecision? content = null;
            for (var i = 0; i < 5 && content is null; i++)
            {
                if (await Read(c) is BxDecision d && d.Id == withPath.Id) content = d;
            }
            Assert.NotNull(content);
            Assert.Equal(("block", "verified_hash", "confidential"), (content.Decision, content.Files[0].FileIdentity, content.Files[0].Classification));
            Assert.Contains("sensitive_content", content.Reasons);
            Assert.Equal(new[] { ("national_id", 1) }, content.Files[0].Pii.Select(p => (p.Type, p.Count)));

            // A policy change is pushed to the connected host.
            policyStore.Save(new PolicyResponse(new List<PolicyItem>
            {
                new("22222222-2222-4222-8222-222222222222", BrowserUploadPolicyTypes.MonitorBrowserUploads, true, "2026-10-12T01:00:00Z",
                    BrowserUploadConfig: new BrowserUploadConfig(Enforcement: "extension", FallbackMode: "fail_closed")),
            }, "h2", 60));
            BxMessage? pushed = null;
            for (var i = 0; i < 5 && pushed is not BxConfigMessage; i++) pushed = await Read(c, 8000);
            var cfg = Assert.IsType<BxConfigMessage>(pushed).Config;
            Assert.Equal(("fail_closed", "2026-10-12T01:00:00Z"), (cfg.FallbackMode, cfg.PolicyVersion));
        }
        finally
        {
            cts.Cancel();
            await broker.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Broker_RefusesUnknownImages_AndExtensionsThatAreNotAllowlisted()
    {
        var (broker, _, pipe, cts) = await StartBroker(allowedImage: @"C:\Program Files\Aegis-DLP\EndpointDlp.Agent.exe");
        try
        {
            await using var c = await Connect(pipe);
            await BrowserExtensionProtocol.WriteAsync(c, Host, CancellationToken.None).ContinueWith(_ => { });
            Assert.Null(await Read(c, 3000)); // this test process is not the native host: dropped without an answer
        }
        finally
        {
            cts.Cancel();
            await broker.StopAsync(CancellationToken.None);
        }

        var (broker2, _, pipe2, cts2) = await StartBroker();
        try
        {
            await using var c = await Connect(pipe2);
            await BrowserExtensionProtocol.WriteAsync(c, Host with { ExtensionOrigin = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/" }, CancellationToken.None);
            Assert.Null(await Read(c, 3000));
        }
        finally
        {
            cts2.Cancel();
            await broker2.StopAsync(CancellationToken.None);
        }
    }
}
