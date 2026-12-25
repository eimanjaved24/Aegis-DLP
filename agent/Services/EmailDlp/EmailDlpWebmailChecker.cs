using System.Security.Cryptography;
using System.Text;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;

namespace EndpointDlp.Agent.Services.EmailDlp;

// Webmail pre-send check: the browser extension holds Gmail's Send click and
// asks this checker whether the message may go. The email_dlp policy's rules
// are the outbox filter's (EmailDlpWorker.ScanFile): the same detection
// types, confidence, trusted / internal / learned domains. Only a message
// with sensitive data for an untrusted recipient is stopped, and only while
// the policy's action is quarantine; everything else is sent:
//
//   policy off, no findings                     allow (clean mail teaches trust)
//   findings, every recipient trusted           allow, recorded (released)
//   findings, untrusted recipient, action alert allow, reported (alerted)
//   findings, untrusted recipient, quarantine   block, reported (blocked)
//
// Events are metadata only, as for the outbox: no address, subject or body
// leaves the endpoint. The message hash covers the content, so pressing Send
// again on the same blocked message is the same event. A message whose
// recipients the extension could not read is judged as addressed to an
// unknown (never trusted) domain, so unreadable markup cannot let
// sensitive data out.
public sealed class EmailDlpWebmailChecker
{
    public const string Allow = "allow";
    public const string Block = "block";
    public const int MaxMessageChars = 300;

    private readonly ILogger<EmailDlpWebmailChecker> _logger;
    private readonly EmailDlpPolicyState _state;
    private readonly RecipientTrustStore _trust;
    private readonly EmailDlpEventQueue _queue;

    internal Func<DateTimeOffset> Now { get; set; } = () => DateTimeOffset.UtcNow;

    // Names the account that runs the browser; null = events carry no user.
    public IProcessAttributor? Attributor { get; init; }

    public EmailDlpWebmailChecker(ILogger<EmailDlpWebmailChecker> logger, EmailDlpPolicyState state,
        RecipientTrustStore trust, EmailDlpEventQueue queue)
    {
        _logger = logger;
        _state = state;
        _trust = trust;
        _queue = queue;
    }

    // clientProcessId: the verified native-messaging host the browser started,
    // which runs as the browser's own user. 0 = not known.
    public BxEmailVerdict Check(BxEmailCheck check, int clientProcessId = 0)
    {
        var policy = _state.Current;
        var recipients = check.Recipients.Select(a => a.Trim()).Where(a => a.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (!policy.Enabled) return Verdict(check.Id, Allow, "", []);

        var settings = policy.Settings;
        var findings = EmailDlpDecider.Group(
            PiiDiscoveryDetector.Scan(check.Subject + "\n" + check.Body, settings.DetectorConfig()), settings);
        var domains = recipients.Count == 0
            ? new List<string> { EmailDlpWorker.UnknownDomain }
            : recipients.Select(a => EmailDlpWorker.ReportableDomain(DomainOf(a)))
                .Distinct(StringComparer.Ordinal).Take(EmailDlpWorker.MaxRecipientDomains).ToList();
        var verdict = EmailDlpDecider.Decide(findings, domains, settings, _trust);
        _logger.LogInformation("[EMAIL-DLP] Webmail check: {Recipients} recipient(s), {Domains} domain(s), {Chars} chars, {Findings} finding type(s) -> {Decision}.",
            recipients.Count, domains.Count, check.Subject.Length + check.Body.Length, findings.Count, verdict.Decision ?? "clean");

        if (verdict.Decision is null)
        {
            // Clean: Gmail sends it, so it counts toward trusting the domains.
            _trust.RecordClean(domains);
            return Verdict(check.Id, Allow, "", []);
        }

        var decision = verdict.Decision == EmailDlpDecisions.Quarantined ? EmailDlpDecisions.Blocked : verdict.Decision;
        var hash = MessageHash(check, recipients);
        var user = Attributor?.Attribute(clientProcessId);
        var item = new EmailDlpEventItem
        {
            EventId = EmailDlpDecider.EventIdFor(hash),
            OccurredAt = Now().ToString("O"),
            Decision = decision,
            DecisionReason = decision == EmailDlpDecisions.Released ? "trusted_recipients" : "untrusted_recipient",
            SenderDomain = null,
            RecipientCount = Math.Clamp(recipients.Count, 1, 1000),
            RecipientDomains = verdict.RecipientDomains.ToList(),
            UntrustedDomains = verdict.UntrustedDomains.ToList(),
            Findings = verdict.Findings.ToList(),
            AttachmentCount = Math.Min(check.AttachmentCount, 50),
            MessageHash = hash,
            QuarantineId = null,
            SenderNotified = false,
            PolicyId = policy.PolicyId,
            Channel = EmailDlpChannels.GmailWeb,
            UserAttribution = user?.Attribution,
            UserName = user?.UserName,
            UserSid = user?.UserSid,
            WindowsSessionId = user?.SessionId,
        };
        try
        {
            _queue.Enqueue(item);
        }
        catch (Exception ex) when (ex is SecureStorageException or IOException or UnauthorizedAccessException)
        {
            _logger.LogError(ex, "[EMAIL-DLP] Could not queue a webmail DLP event.");
        }

        var types = verdict.Findings.Select(f => f.Type).Take(8).ToList();
        _logger.LogWarning("[EMAIL-DLP] Webmail message {Decision}: {Types} for {Untrusted}.", decision,
            string.Join(",", types),
            verdict.UntrustedDomains.Count > 0 ? string.Join(",", verdict.UntrustedDomains) : "trusted recipients only");

        return decision == EmailDlpDecisions.Blocked
            ? Verdict(check.Id, Block, BlockMessage(verdict), types)
            : Verdict(check.Id, Allow, "", types);
    }

    internal static string DomainOf(string address)
    {
        var a = address.Trim().Trim('<', '>');
        var at = a.LastIndexOf('@');
        return at < 0 || at == a.Length - 1 ? "" : a[(at + 1)..];
    }

    // Names the kinds of data and the untrusted domains: never the values.
    internal static string BlockMessage(EmailDlpVerdict v)
    {
        var kinds = string.Join(", ", v.Findings.Select(f => EmailDlpNotice.Label(f.Type)));
        var domains = v.UntrustedDomains.Count <= 3
            ? string.Join(", ", v.UntrustedDomains)
            : string.Join(", ", v.UntrustedDomains.Take(3)) + $" and {v.UntrustedDomains.Count - 3} more";
        var message = $"Aegis-DLP blocked this email: it contains {kinds} and is addressed to {domains}, "
            + "which your organisation does not trust. Remove the sensitive data or the external recipients, "
            + "or contact your security team.";
        return message.Length <= MaxMessageChars ? message : message[..(MaxMessageChars - 1)] + "~";
    }

    internal static string MessageHash(BxEmailCheck check, IEnumerable<string> recipients)
    {
        var sb = new StringBuilder("gmail-web\n").Append(check.Origin).Append('\n')
            .Append(string.Join(",", recipients.Select(r => r.ToLowerInvariant()).Order(StringComparer.Ordinal))).Append('\n')
            .Append(check.Subject).Append('\n').Append(check.Body);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()))).ToLowerInvariant();
    }

    private static BxEmailVerdict Verdict(string id, string decision, string message, List<string> types) =>
        new(id, decision, message, types);
}
