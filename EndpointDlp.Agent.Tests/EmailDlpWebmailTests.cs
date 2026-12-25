using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.EmailDlp;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Gmail pre-send check: the email_dlp policy's rules applied to a message the
// browser extension holds at Send. Only sensitive data for an untrusted
// recipient is blocked; synthetic data only (4111 1111 1111 1111 is the
// standard Luhn-valid test card number).
public sealed class EmailDlpWebmailTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("aegis-webmail-dlp-").FullName;
    private const string PolicyId = "55555555-5555-5555-5555-555555555555";
    private const string Id = "11111111-2222-4333-8444-555555555555";
    private const string CardBody = "Hi, the card number is 4111 1111 1111 1111 as discussed.";

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private (EmailDlpWebmailChecker Checker, EmailDlpEventQueue Queue, RecipientTrustStore Trust, EmailDlpPolicyState State) Make(
        EmailDlpConfig? config = null, bool enabled = true)
    {
        var state = new EmailDlpPolicyState();
        state.Apply(enabled ? new EmailDlpPolicySnapshot(true, EmailDlpSettings.From(config), PolicyId) : EmailDlpPolicySnapshot.Off);
        var queue = new EmailDlpEventQueue(_dir);
        var trust = new RecipientTrustStore(Path.Combine(_dir, "trust.json"));
        var checker = new EmailDlpWebmailChecker(NullLogger<EmailDlpWebmailChecker>.Instance, state, trust, queue)
        {
            Now = () => new DateTimeOffset(2026, 12, 23, 10, 0, 0, TimeSpan.Zero),
        };
        return (checker, queue, trust, state);
    }

    private static BxEmailCheck Mail(string body, params string[] to) =>
        new(Id, "https://mail.google.com", to.ToList(), "Quarterly figures", body, 0, "2026-12-23T10:00:00Z");

    [Fact]
    public void Sensitive_data_to_an_untrusted_domain_is_blocked_and_reported_without_content()
    {
        var h = Make(new EmailDlpConfig(InternalDomains: new() { "corp.example" }));
        var v = h.Checker.Check(Mail(CardBody, "bob@mail.test", "carol@corp.example"));

        Assert.Equal("block", v.Decision);
        Assert.Equal(Id, v.Id);
        Assert.Equal(new[] { "card_number" }, v.Types);
        Assert.Contains("card numbers", v.Message);
        Assert.Contains("mail.test", v.Message);
        Assert.DoesNotContain("4111", v.Message);
        Assert.Null(v.Validate());

        var e = Assert.Single(h.Queue.PeekBatch(10));
        Assert.Equal("blocked", e.Decision);
        Assert.Equal("untrusted_recipient", e.DecisionReason);
        Assert.Equal("gmail_web", e.Channel);
        Assert.Null(e.QuarantineId);
        Assert.False(e.SenderNotified);
        Assert.Equal(new[] { "mail.test", "corp.example" }, e.RecipientDomains);
        Assert.Equal(new[] { "mail.test" }, e.UntrustedDomains);
        Assert.Equal(2, e.RecipientCount);
        Assert.Equal(PolicyId, e.PolicyId);
        var json = JsonSerializer.Serialize(e);
        Assert.DoesNotContain("Quarterly", json);
        Assert.DoesNotContain("bob@", json);
        Assert.DoesNotContain("4111 1111", json);
    }

    private sealed class FakeAttributor(ProcessAttribution? answer) : IProcessAttributor
    {
        public int? Asked { get; private set; }
        public ProcessAttribution? Attribute(int processId) { Asked = processId; return answer; }
    }

    [Fact]
    public void A_gmail_event_names_the_account_that_runs_the_browser()
    {
        var state = new EmailDlpPolicyState();
        state.Apply(new EmailDlpPolicySnapshot(true, EmailDlpSettings.From(null), PolicyId));
        EmailDlpEventItem Run(FakeAttributor who, string dir)
        {
            var queue = new EmailDlpEventQueue(Path.Combine(_dir, dir));
            new EmailDlpWebmailChecker(NullLogger<EmailDlpWebmailChecker>.Instance, state,
                new RecipientTrustStore(Path.Combine(_dir, dir + ".json")), queue) { Attributor = who }
                .Check(Mail(CardBody, "bob@mail.test"), 4242);
            Assert.Equal(4242, who.Asked);
            return Assert.Single(queue.PeekBatch(10));
        }
        var known = Run(new FakeAttributor(new ProcessAttribution("process_token", @"CORP\alice", "S-1-5-21-1-2-3-1001", 2)), "a");
        Assert.Equal(("process_token", @"CORP\alice", "S-1-5-21-1-2-3-1001", 2),
            (known.UserAttribution, known.UserName, known.UserSid, known.WindowsSessionId!.Value));
        // Attribution off (monitor_user_activity disabled): the fields are not sent at all.
        Assert.DoesNotContain("user_", JsonSerializer.Serialize(Run(new FakeAttributor(null), "b")));
    }

    [Fact]
    public void Clean_mail_is_allowed_unreported_and_teaches_trust()
    {
        var h = Make();
        var v = h.Checker.Check(Mail("Lunch at noon?", "bob@mail.test"));
        Assert.Equal("allow", v.Decision);
        Assert.Empty(v.Types);
        Assert.Empty(h.Queue.PeekBatch(10));
        Assert.Equal(1, h.Trust.CountFor("mail.test"));
    }

    [Fact]
    public void Sensitive_data_to_trusted_recipients_only_is_sent_and_recorded()
    {
        var h = Make(new EmailDlpConfig(TrustedDomains: new() { "partner.example" }));
        var v = h.Checker.Check(Mail(CardBody, "ann@billing.partner.example"));
        Assert.Equal("allow", v.Decision);
        var e = Assert.Single(h.Queue.PeekBatch(10));
        Assert.Equal("released", e.Decision);
        Assert.Equal("trusted_recipients", e.DecisionReason);
        Assert.Empty(e.UntrustedDomains);
        Assert.Equal(0, h.Trust.CountFor("billing.partner.example"));
    }

    [Fact]
    public void Action_alert_sends_and_reports()
    {
        var h = Make(new EmailDlpConfig(Action: "alert"));
        Assert.Equal("allow", h.Checker.Check(Mail(CardBody, "bob@mail.test")).Decision);
        Assert.Equal("alerted", Assert.Single(h.Queue.PeekBatch(10)).Decision);
    }

    [Fact]
    public void Policy_off_allows_without_scanning()
    {
        var off = Make(enabled: false);
        Assert.Equal("allow", off.Checker.Check(Mail(CardBody, "bob@mail.test")).Decision);
        Assert.Empty(off.Queue.PeekBatch(10));
    }

    [Fact]
    public void Unread_recipients_count_as_an_unknown_untrusted_domain()
    {
        var h = Make(new EmailDlpConfig(InternalDomains: new() { "corp.example" }));
        var v = h.Checker.Check(Mail(CardBody));
        Assert.Equal("block", v.Decision);
        Assert.Null(v.Validate());
        var e = Assert.Single(h.Queue.PeekBatch(10));
        Assert.Equal(new[] { "unknown.invalid" }, e.RecipientDomains);
        Assert.Equal(new[] { "unknown.invalid" }, e.UntrustedDomains);
        Assert.Equal(1, e.RecipientCount);

        // Clean mail with unread recipients is sent and teaches nothing.
        Assert.Equal("allow", h.Checker.Check(Mail("hello")).Decision);
        Assert.Equal(0, h.Trust.CountFor("unknown.invalid"));
    }

    [Fact]
    public void Learned_trust_comes_only_from_clean_mail_and_never_from_sensitive_mail()
    {
        var h = Make(new EmailDlpConfig(LearnTrustedAfter: 2));
        Assert.Equal("block", h.Checker.Check(Mail(CardBody, "bob@mail.test")).Decision);
        Assert.Equal("block", h.Checker.Check(Mail(CardBody, "bob@mail.test")).Decision);
        Assert.Equal(0, h.Trust.CountFor("mail.test"));
        h.Checker.Check(Mail("hello", "bob@mail.test"));
        h.Checker.Check(Mail("hello again", "bob@mail.test"));
        Assert.Equal("allow", h.Checker.Check(Mail(CardBody, "bob@mail.test")).Decision);
    }

    [Fact]
    public void An_unparseable_address_is_never_trusted()
    {
        var h = Make(new EmailDlpConfig(InternalDomains: new() { "corp.example" }));
        var v = h.Checker.Check(Mail(CardBody, "carol@corp.example", "not-an-address"));
        Assert.Equal("block", v.Decision);
        Assert.Contains("unknown.invalid", Assert.Single(h.Queue.PeekBatch(10)).UntrustedDomains);
    }

    [Fact]
    public void The_same_blocked_message_sent_twice_is_one_event_id()
    {
        var h = Make();
        h.Checker.Check(Mail(CardBody, "bob@mail.test"));
        h.Checker.Check(Mail(CardBody, "BOB@mail.test") with { Id = "22222222-2222-4333-8444-555555555555" });
        h.Checker.Check(Mail(CardBody + " (edited)", "bob@mail.test"));
        var ids = h.Queue.PeekBatch(10).Select(e => e.EventId).ToList();
        Assert.Equal(3, ids.Count);
        Assert.Equal(ids[0], ids[1]);
        Assert.NotEqual(ids[0], ids[2]);
    }

    [Fact]
    public void Block_message_stays_within_the_protocol_limit_for_many_domains()
    {
        var h = Make(new EmailDlpConfig(DetectionTypes: new() { "card_number", "iban", "email", "phone" }));
        var to = Enumerable.Range(1, 40).Select(i => $"x{i}@domain{i}.test").ToArray();
        var v = h.Checker.Check(Mail(CardBody + " Call +44 20 7946 0958, mail a@b.test", to));
        Assert.Equal("block", v.Decision);
        Assert.True(v.Message.Length <= 300);
        Assert.Contains("and 37 more", v.Message);
        Assert.Null(v.Validate());
    }

    [Fact]
    public void Pickup_folder_events_serialise_without_a_channel()
    {
        var e = new EmailDlpEventItem
        {
            EventId = Id, OccurredAt = "2026-12-23T10:00:00Z", Decision = "released", DecisionReason = "trusted_recipients",
            RecipientCount = 1, RecipientDomains = new() { "a.test" }, UntrustedDomains = new(), Findings = new(), MessageHash = new string('a', 64),
        };
        Assert.DoesNotContain("channel", JsonSerializer.Serialize(e));
    }

    [Fact]
    public void Protocol_round_trips_email_check_and_verdict_and_refuses_bad_ones()
    {
        var check = Mail("line one\nline two\ttabbed", "bob@mail.test");
        var parsed = Assert.IsType<BxEmailCheck>(BrowserExtensionProtocol.Parse(BrowserExtensionProtocol.Encode(check), BrowserExtensionProtocol.Sender.Extension));
        Assert.Equal(check.Body, parsed.Body);
        Assert.Equal(check.Recipients, parsed.Recipients);

        var verdict = new BxEmailVerdict(Id, "block", "blocked", new() { "card_number" });
        Assert.IsType<BxEmailVerdict>(BrowserExtensionProtocol.Parse(BrowserExtensionProtocol.Encode(verdict), BrowserExtensionProtocol.Sender.Agent));

        // a verdict never comes from the extension; a check never from the agent
        Assert.Throws<BrowserExtensionProtocolException>(() =>
            BrowserExtensionProtocol.Parse(BrowserExtensionProtocol.Encode(verdict), BrowserExtensionProtocol.Sender.Extension));
        Assert.Throws<BrowserExtensionProtocolException>(() =>
            BrowserExtensionProtocol.Parse(BrowserExtensionProtocol.Encode(check), BrowserExtensionProtocol.Sender.Agent));

        Assert.Equal("subject", (check with { Subject = "a\nb" }).Validate());
        Assert.Equal("body", (check with { Body = "a\u0001b" }).Validate());
        Assert.Equal("recipients", (check with { Recipients = Enumerable.Repeat("a@b.test", 101).ToList() }).Validate());
        Assert.Equal("body", (check with { Body = new string('x', BxEmailCheck.MaxEmailBodyChars + 1) }).Validate());
        Assert.Equal("decision", (verdict with { Decision = "maybe" }).Validate());
        var json = Encoding.UTF8.GetString(BrowserExtensionProtocol.Encode(check));
        Assert.Contains("\"attachment_count\":0", json);
        Assert.Contains("\"observed_at\":", json);
    }
}
