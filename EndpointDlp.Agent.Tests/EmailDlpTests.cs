using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.EmailDlp;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Outbound email DLP (email_dlp): settings, trust, decisions, the sender
// notice, the pickup-folder worker and the uploader. Synthetic messages only;
// 4111 1111 1111 1111 is the standard Luhn-valid test card number.
public sealed class EmailDlpTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("aegis-email-dlp-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private const string PolicyId = "55555555-5555-5555-5555-555555555555";

    private static string Message(string to, string body, string? cc = null, string? bcc = null, string from = "alice@corp.example",
        string id = "<m1@corp.example>") =>
        $"From: Alice <{from}>\r\nTo: {to}\r\n" + (cc is null ? "" : $"Cc: {cc}\r\n") + (bcc is null ? "" : $"Bcc: {bcc}\r\n")
        + $"Subject: Quarterly figures\r\nMessage-ID: {id}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n";

    private const string CardBody = "Hi, the card number is 4111 1111 1111 1111 as discussed.";

    private static EmailDlpSettings Settings(EmailDlpConfig? c = null) => EmailDlpSettings.From(c);

    // --- settings ---------------------------------------------------------

    [Fact]
    public void Defaults_mirror_the_manager()
    {
        var s = EmailDlpSettings.Default;
        Assert.True(s.Quarantine);
        Assert.True(s.NotifySender);
        Assert.Equal(3, s.LearnTrustedAfter);
        Assert.Equal(0.7, s.MinConfidence);
        Assert.Equal(new[] { "bank_account", "card_number", "iban", "national_id", "passport_number" }, s.DetectionTypes.OrderBy(x => x));
    }

    [Fact]
    public void Settings_normalise_domains_and_drop_unknown_types()
    {
        var s = Settings(new EmailDlpConfig(Action: "alert", TrustedDomains: new() { " @Partner.Example. " },
            DetectionTypes: new() { "password", "iban" }, LearnTrustedAfter: 500));
        Assert.False(s.Quarantine);
        Assert.Contains("partner.example", s.TrustedDomains);
        Assert.Equal(new[] { "iban" }, s.DetectionTypes);
        Assert.Equal(100, s.LearnTrustedAfter);
    }

    [Fact]
    public void Snapshot_takes_the_first_enabled_email_dlp_policy()
    {
        var off = new PolicyItem(Id: "x", Type: "email_dlp", Enabled: false, UpdatedAt: "2026-12-22T00:00:00Z");
        var on = new PolicyItem(Id: PolicyId, Type: "email_dlp", Enabled: true, UpdatedAt: "2026-12-22T00:00:00Z", EmailDlpConfig: new EmailDlpConfig(NotifySender: false));
        Assert.False(EmailDlpPolicySnapshot.FromPolicies(new[] { off }).Enabled);
        var snap = EmailDlpPolicySnapshot.FromPolicies(new[] { off, on });
        Assert.True(snap.Enabled);
        Assert.Equal(PolicyId, snap.PolicyId);
        Assert.False(snap.Settings.NotifySender);
    }

    [Fact]
    public void Policy_item_reads_email_dlp_config_from_the_manager()
    {
        var item = JsonSerializer.Deserialize<PolicyItem>(
            """{"id":"p","type":"email_dlp","enabled":true,"target_type":"all","email_dlp_config":{"action":"alert","trusted_domains":["partner.example"],"learn_trusted_after":0}}""")!;
        Assert.Equal("alert", item.EmailDlpConfig!.Action);
        Assert.Equal(0, item.EmailDlpConfig.LearnTrustedAfter);
    }

    // --- trust and decisions -----------------------------------------------

    [Fact]
    public void Subdomains_of_internal_and_trusted_domains_are_trusted()
    {
        var s = Settings(new EmailDlpConfig(InternalDomains: new() { "corp.example" }, TrustedDomains: new() { "partner.example" }, LearnTrustedAfter: 0));
        var trust = new RecipientTrustStore(null);
        Assert.True(EmailDlpDecider.IsTrusted("corp.example", s, trust));
        Assert.True(EmailDlpDecider.IsTrusted("mail.partner.example", s, trust));
        Assert.False(EmailDlpDecider.IsTrusted("partner.example.evil.test", s, trust));
        Assert.False(EmailDlpDecider.IsTrusted("notpartner.example", s, trust));
    }

    [Fact]
    public void A_domain_is_learned_after_enough_clean_messages_and_persists()
    {
        var path = Path.Combine(_dir, "trust.json");
        var s = Settings(new EmailDlpConfig(LearnTrustedAfter: 2));
        var trust = new RecipientTrustStore(path);
        trust.RecordClean(new[] { "mail.test" });
        Assert.False(EmailDlpDecider.IsTrusted("mail.test", s, trust));
        trust.RecordClean(new[] { "mail.test", "mail.test" }); // one message, counted once
        Assert.True(EmailDlpDecider.IsTrusted("mail.test", s, trust));
        Assert.True(EmailDlpDecider.IsTrusted("mail.test", s, new RecipientTrustStore(path)));
        Assert.False(EmailDlpDecider.IsTrusted("mail.test", Settings(new EmailDlpConfig(LearnTrustedAfter: 0)), trust));
    }

    [Fact]
    public void The_unknown_placeholder_is_never_learned_or_trusted()
    {
        var trust = new RecipientTrustStore(null);
        for (var i = 0; i < 5; i++) trust.RecordClean(new[] { EmailDlpWorker.UnknownDomain });
        Assert.Equal(0, trust.CountFor(EmailDlpWorker.UnknownDomain));
        var s = Settings(new EmailDlpConfig(TrustedDomains: new() { "unknown.invalid" }));
        Assert.False(EmailDlpDecider.IsTrusted(EmailDlpWorker.UnknownDomain, s, trust));
    }

    [Theory]
    [InlineData("Mail.Test", "mail.test")]
    [InlineData("bücher.example", "xn--bcher-kva.example")]
    [InlineData("bad_domain.test", EmailDlpWorker.UnknownDomain)]
    [InlineData("", EmailDlpWorker.UnknownDomain)]
    [InlineData("localhost", EmailDlpWorker.UnknownDomain)]
    public void Reported_domains_match_the_manager_contract(string input, string expected) =>
        Assert.Equal(expected, EmailDlpWorker.ReportableDomain(input));

    [Fact]
    public void Decisions()
    {
        var trust = new RecipientTrustStore(null);
        var s = Settings(new EmailDlpConfig(InternalDomains: new() { "corp.example" }));
        var findings = new List<EmailDlpFinding> { new("card_number", 1, "****") };
        Assert.Null(EmailDlpDecider.Decide(new List<EmailDlpFinding>(), new[] { "mail.test" }, s, trust).Decision);
        Assert.Equal(EmailDlpDecisions.Released, EmailDlpDecider.Decide(findings, new[] { "corp.example" }, s, trust).Decision);
        var v = EmailDlpDecider.Decide(findings, new[] { "corp.example", "mail.test" }, s, trust);
        Assert.Equal(EmailDlpDecisions.Quarantined, v.Decision);
        Assert.Equal(new[] { "mail.test" }, v.UntrustedDomains);
        Assert.Equal(EmailDlpDecisions.Alerted,
            EmailDlpDecider.Decide(findings, new[] { "mail.test" }, Settings(new EmailDlpConfig(Action: "alert")), trust).Decision);
    }

    [Fact]
    public void Event_ids_are_stable_uuids()
    {
        var a = EmailDlpDecider.EventIdFor(new string('a', 64));
        Assert.Equal(a, EmailDlpDecider.EventIdFor(new string('a', 64)));
        Assert.NotEqual(a, EmailDlpDecider.EventIdFor(new string('b', 64)));
        Assert.Matches("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", a);
    }

    [Fact]
    public void The_notice_names_kinds_and_domains_but_no_content()
    {
        var v = new EmailDlpVerdict(new List<EmailDlpFinding> { new("card_number", 2, "************1111") }, new[] { "mail.test" },
            new[] { "mail.test" }, EmailDlpDecisions.Quarantined);
        var text = Encoding.UTF8.GetString(EmailDlpNotice.Build("alice@corp.example", "postmaster@corp.example", v, "Q-1.eml", DateTimeOffset.UnixEpoch));
        Assert.Contains("To: <alice@corp.example>", text);
        Assert.Contains("Auto-Submitted: auto-generated", text);
        Assert.Contains("card numbers (2)", text);
        Assert.Contains("mail.test", text);
        Assert.Contains("Reference: Q-1.eml", text);
        Assert.DoesNotContain("1111", text);
        Assert.Contains("has not been delivered", text);
    }

    // --- worker --------------------------------------------------------------

    private sealed record Harness(EmailDlpWorker Worker, EmailDlpPolicyState State, EmailDlpEventQueue Queue, string Out, string Release,
        string Quarantine, RecipientTrustStore Trust);

    private Harness Make(EmailDlpConfig? config = null, bool enabled = true, string noticeFrom = "")
    {
        var options = new TestOptionsMonitor<AgentOptions>(new AgentOptions
        {
            EmailDlpOutboundFolder = Path.Combine(_dir, "out"),
            EmailDlpReleaseFolder = Path.Combine(_dir, "release"),
            EmailDlpQuarantineFolder = Path.Combine(_dir, "quarantine"),
            EmailDlpNoticeFrom = noticeFrom,
        });
        Directory.CreateDirectory(options.CurrentValue.EmailDlpOutboundFolder);
        var state = new EmailDlpPolicyState();
        state.Apply(enabled ? new EmailDlpPolicySnapshot(true, EmailDlpSettings.From(config), PolicyId) : EmailDlpPolicySnapshot.Off);
        var queue = new EmailDlpEventQueue(_dir);
        var trust = new RecipientTrustStore(Path.Combine(_dir, "trust.json"));
        var worker = new EmailDlpWorker(NullLogger<EmailDlpWorker>.Instance, state, queue, trust, options)
        {
            Now = () => new DateTimeOffset(2026, 12, 22, 10, 0, 0, TimeSpan.Zero),
        };
        return new Harness(worker, state, queue, options.CurrentValue.EmailDlpOutboundFolder, options.CurrentValue.EmailDlpReleaseFolder,
            options.CurrentValue.EmailDlpQuarantineFolder, trust);
    }

    private static string[] Names(string folder) =>
        Directory.Exists(folder) ? Directory.GetFiles(folder).Select(Path.GetFileName).OrderBy(n => n).ToArray()! : Array.Empty<string>();

    [Fact]
    public void A_card_number_to_an_untrusted_domain_is_quarantined_reported_and_the_sender_told()
    {
        var h = Make(new EmailDlpConfig(InternalDomains: new() { "corp.example" }));
        File.WriteAllText(Path.Combine(h.Out, "m.eml"), Message("bob@mail.test", CardBody, cc: "carol@corp.example"));

        Assert.Equal(new string?[] { EmailDlpDecisions.Quarantined }, h.Worker.PollOnce());
        Assert.Empty(Names(h.Out));
        var held = Assert.Single(Names(h.Quarantine));
        Assert.Equal(Message("bob@mail.test", CardBody, cc: "carol@corp.example"), File.ReadAllText(Path.Combine(h.Quarantine, held)));
        var notice = Assert.Single(Names(h.Release));
        Assert.StartsWith("aegis-notice-", notice);
        Assert.Contains("From: Aegis-DLP <postmaster@corp.example>", File.ReadAllText(Path.Combine(h.Release, notice)));

        var e = Assert.Single(h.Queue.PeekBatch(10));
        Assert.Equal("quarantined", e.Decision);
        Assert.Equal("untrusted_recipient", e.DecisionReason);
        Assert.Equal(held, e.QuarantineId);
        Assert.Equal(new[] { "mail.test", "corp.example" }, e.RecipientDomains);
        Assert.Equal(new[] { "mail.test" }, e.UntrustedDomains);
        Assert.Equal(2, e.RecipientCount);
        Assert.Equal("card_number", Assert.Single(e.Findings).Type);
        Assert.DoesNotContain("4111 1111", e.Findings[0].Sample ?? "");
        Assert.True(e.SenderNotified);
        Assert.Equal(PolicyId, e.PolicyId);
        Assert.Equal("corp.example", e.SenderDomain);
        var json = JsonSerializer.Serialize(e);
        Assert.DoesNotContain("Quarterly", json);
        Assert.DoesNotContain("bob@", json);
    }

    [Fact]
    public void Bcc_and_envelope_recipients_are_judged_too()
    {
        var h = Make(new EmailDlpConfig(InternalDomains: new() { "corp.example" }));
        File.WriteAllText(Path.Combine(h.Out, "bcc.eml"), Message("carol@corp.example", CardBody, bcc: "eve@leak.test"));
        File.WriteAllText(Path.Combine(h.Out, "env.eml"), "X-Receiver: mallory@other.test\r\n" + Message("carol@corp.example", CardBody, id: "<m2@corp.example>"));
        Assert.Equal(new string?[] { EmailDlpDecisions.Quarantined, EmailDlpDecisions.Quarantined }, h.Worker.PollOnce().ToArray());
        var events = h.Queue.PeekBatch(10);
        Assert.Contains(events, e => e.UntrustedDomains.SequenceEqual(new[] { "leak.test" }));
        Assert.Contains(events, e => e.UntrustedDomains.SequenceEqual(new[] { "other.test" }));
    }

    [Fact]
    public void Alert_mode_releases_the_message_and_reports_it()
    {
        var h = Make(new EmailDlpConfig(Action: "alert", NotifySender: false));
        File.WriteAllText(Path.Combine(h.Out, "m.eml"), Message("bob@mail.test", CardBody));
        Assert.Equal(new string?[] { EmailDlpDecisions.Alerted }, h.Worker.PollOnce());
        Assert.Equal(new[] { "m.eml" }, Names(h.Release));
        Assert.Empty(Names(h.Quarantine));
        var e = Assert.Single(h.Queue.PeekBatch(10));
        Assert.Equal("alerted", e.Decision);
        Assert.Null(e.QuarantineId);
        Assert.False(e.SenderNotified);
    }

    [Fact]
    public void Findings_for_trusted_recipients_only_are_released_and_recorded_without_a_notice()
    {
        var h = Make(new EmailDlpConfig(TrustedDomains: new() { "partner.example" }));
        File.WriteAllText(Path.Combine(h.Out, "m.eml"), Message("bob@partner.example", CardBody));
        Assert.Equal(new string?[] { EmailDlpDecisions.Released }, h.Worker.PollOnce());
        Assert.Equal(new[] { "m.eml" }, Names(h.Release));
        var e = Assert.Single(h.Queue.PeekBatch(10));
        Assert.Equal("trusted_recipients", e.DecisionReason);
        Assert.Empty(e.UntrustedDomains);
        Assert.False(e.SenderNotified);
    }

    [Fact]
    public void Clean_mail_is_released_unreported_and_teaches_trust()
    {
        var h = Make(new EmailDlpConfig(LearnTrustedAfter: 2));
        for (var i = 0; i < 2; i++)
        {
            File.WriteAllText(Path.Combine(h.Out, $"c{i}.eml"), Message("bob@mail.test", "Lunch at noon?", id: $"<c{i}@corp.example>"));
            Assert.Equal(new string?[] { null }, h.Worker.PollOnce());
        }
        Assert.Equal(0, h.Queue.Count());
        Assert.Equal(2, h.Trust.CountFor("mail.test"));
        // now trusted: the same data goes out, recorded as a trusted release
        File.WriteAllText(Path.Combine(h.Out, "d.eml"), Message("bob@mail.test", CardBody, id: "<d@corp.example>"));
        Assert.Equal(new string?[] { EmailDlpDecisions.Released }, h.Worker.PollOnce());
    }

    [Fact]
    public void Sensitive_mail_never_teaches_trust()
    {
        var h = Make(new EmailDlpConfig(LearnTrustedAfter: 1));
        File.WriteAllText(Path.Combine(h.Out, "m.eml"), Message("bob@mail.test", CardBody));
        h.Worker.PollOnce();
        Assert.Equal(0, h.Trust.CountFor("mail.test"));
    }

    [Fact]
    public void Types_the_policy_did_not_select_are_ignored()
    {
        var h = Make(new EmailDlpConfig(DetectionTypes: new() { "iban" }));
        File.WriteAllText(Path.Combine(h.Out, "m.eml"), Message("bob@mail.test", CardBody));
        Assert.Equal(new string?[] { null }, h.Worker.PollOnce());
        Assert.Equal(new[] { "m.eml" }, Names(h.Release));
    }

    [Fact]
    public void With_the_policy_off_mail_passes_through_unread()
    {
        var h = Make(enabled: false);
        File.WriteAllText(Path.Combine(h.Out, "m.eml"), Message("bob@mail.test", CardBody));
        Assert.Equal(new string?[] { null }, h.Worker.PollOnce());
        Assert.Equal(new[] { "m.eml" }, Names(h.Release));
        Assert.Equal(0, h.Queue.Count());
    }

    [Fact]
    public void A_message_still_being_written_is_left_for_the_next_poll()
    {
        var h = Make();
        var path = Path.Combine(h.Out, "m.eml");
        File.WriteAllText(path, Message("bob@mail.test", CardBody));
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.Empty(h.Worker.PollOnce());
        }
        Assert.Equal(new[] { "m.eml" }, Names(h.Out));
        Assert.Equal(new string?[] { EmailDlpDecisions.Quarantined }, h.Worker.PollOnce());
    }

    [Fact]
    public void Released_names_never_overwrite()
    {
        var h = Make();
        Directory.CreateDirectory(h.Release);
        File.WriteAllText(Path.Combine(h.Release, "m.eml"), "earlier");
        File.WriteAllText(Path.Combine(h.Out, "m.eml"), Message("bob@mail.test", "hello"));
        h.Worker.PollOnce();
        Assert.Equal(new[] { "m-1.eml", "m.eml" }, Names(h.Release));
        Assert.Equal("earlier", File.ReadAllText(Path.Combine(h.Release, "m.eml")));
    }

    [Fact]
    public void A_message_without_recipients_is_held()
    {
        var h = Make();
        File.WriteAllText(Path.Combine(h.Out, "m.eml"), "From: alice@corp.example\r\nSubject: x\r\n\r\nbody\r\n");
        Assert.Equal(new string?[] { EmailDlpDecisions.Quarantined }, h.Worker.PollOnce());
        Assert.Single(Names(h.Quarantine));
        Assert.Equal(0, h.Queue.Count());
    }

    [Fact]
    public void An_odd_sender_address_gets_no_notice()
    {
        var h = Make();
        File.WriteAllText(Path.Combine(h.Out, "m.eml"), Message("bob@mail.test", CardBody, from: "\"a b\"@corp.example"));
        h.Worker.PollOnce();
        Assert.False(Assert.Single(h.Queue.PeekBatch(10)).SenderNotified);
        Assert.Empty(Names(h.Release));
    }

    // --- uploader ------------------------------------------------------------

    private sealed class FakeManager : HttpMessageHandler
    {
        public readonly List<JsonElement> Events = new();
        public string? Path;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Path = request.RequestUri!.AbsolutePath;
            var body = await request.Content!.ReadAsByteArrayAsync(ct);
            Events.AddRange(JsonDocument.Parse(body).RootElement.GetProperty("events").EnumerateArray().Select(e => e.Clone()));
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { ok = true, inserted = Events.Count }) };
        }
    }

    [Fact]
    public async Task The_uploader_sends_the_queue_in_the_manager_format_and_drains_it()
    {
        var h = Make();
        File.WriteAllText(Path.Combine(h.Out, "m.eml"), Message("bob@mail.test", CardBody));
        h.Worker.PollOnce();
        var options = new TestOptionsMonitor<AgentOptions>(new AgentOptions { ManagerBaseUrl = "http://manager.test" });
        var manager = new FakeManager();
        var configStore = new ConfigStore(_dir);
        configStore.Save(new AgentIdentity("d", "t", "e"));
        var uploader = new EmailDlpEventUploader(new ManagerApiClient(new HttpClient(manager), options), configStore, h.Queue, options,
            NullLogger<EmailDlpEventUploader>.Instance);
        await uploader.FlushOnceAsync(CancellationToken.None);
        Assert.Equal("/api/agents/email-dlp-events", manager.Path);
        var e = Assert.Single(manager.Events);
        var keys = e.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToArray();
        Assert.Equal(new[] { "attachment_count", "decision", "decision_reason", "event_id", "findings", "message_hash", "occurred_at",
            "policy_id", "quarantine_id", "recipient_count", "recipient_domains", "sender_domain", "sender_notified", "untrusted_domains" }, keys);
        Assert.Equal(0, h.Queue.Count());
    }
}
