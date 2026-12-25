using System.Text;
using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services.EmailDlp;

public sealed class EmailDlpEventQueue : EncryptedEventQueue<EmailDlpEventItem>
{
    public const string FileName = "email-dlp-events-queue.jsonl";

    public EmailDlpEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null)
        : base(FileName, configDir, secureFileStore) { }
}

// Outbound email DLP as a pickup-folder filter. Aegis has no Gmail or
// Microsoft Graph integration, so outgoing mail reaches the agent the way a
// relay's pickup directory works: the relay (or a client add-in, or a script)
// writes each outgoing RFC 5322 message as an .eml file into the outbound
// folder, and delivers whatever appears in the release folder.
//
//   outbound   Agent:EmailDlpOutboundFolder    (default %ProgramData%\EndpointDLP\email-outbox)
//   release    Agent:EmailDlpReleaseFolder     (default %ProgramData%\EndpointDLP\email-release)
//   quarantine Agent:EmailDlpQuarantineFolder  (default %ProgramData%\EndpointDLP\email-quarantine)
//
// Per message: the subject and body are scanned with the PII detector for the
// types the policy selects (attachments are listed but not scanned). No
// findings: released, and every recipient domain counts one clean message
// toward being trusted. Findings, every recipient internal or trusted:
// released and recorded. Findings and an untrusted recipient: moved to the
// quarantine folder (never deleted) or, with action alert, released; both are
// reported, and the sender gets a notice through the release folder.
//
// With the policy off, messages are passed to the release folder unread, so
// switching the policy off never stops mail. A message that cannot be read
// yet (still being written) is retried on the next poll. Logs name domains
// and decisions only.
public sealed partial class EmailDlpWorker : BackgroundService
{
    public const int MaxMessagesPerPoll = 50;
    public const int MaxRecipientDomains = 50;

    private readonly ILogger<EmailDlpWorker> _logger;
    private readonly EmailDlpPolicyState _state;
    private readonly EmailDlpEventQueue _queue;
    private readonly RecipientTrustStore _trust;
    private readonly IOptionsMonitor<AgentOptions> _options;

    internal Func<DateTimeOffset> Now { get; set; } = () => DateTimeOffset.UtcNow;

    public EmailDlpWorker(ILogger<EmailDlpWorker> logger, EmailDlpPolicyState state, EmailDlpEventQueue queue,
        RecipientTrustStore trust, IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _state = state;
        _queue = queue;
        _trust = trust;
        _options = options;
    }

    private static string ProgramData(string name) => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP", name);

    private static string Or(string configured, string name) => string.IsNullOrWhiteSpace(configured) ? ProgramData(name) : configured;
    internal string OutboundFolder => Or(_options.CurrentValue.EmailDlpOutboundFolder, "email-outbox");
    internal string ReleaseFolder => Or(_options.CurrentValue.EmailDlpReleaseFolder, "email-release");
    internal string QuarantineFolder => Or(_options.CurrentValue.EmailDlpQuarantineFolder, "email-quarantine");

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Email DLP worker starting (scans the outbound folder while an email_dlp policy is enabled).");
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                PollOnce();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[EMAIL-DLP] Outbound poll failed; will retry next cycle.");
            }
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(2, _options.CurrentValue.EmailDlpPollIntervalSeconds)), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    // One pass over the outbound folder. Returns the decisions made (tests):
    // null for a clean or passed-through message.
    internal List<string?> PollOnce()
    {
        var results = new List<string?>();
        var folder = OutboundFolder;
        if (!Directory.Exists(folder)) return results; // nothing routed here
        var files = new DirectoryInfo(folder).EnumerateFiles("*.eml", SearchOption.TopDirectoryOnly)
            .Where(f => (f.Attributes & FileAttributes.ReparsePoint) == 0)
            .OrderBy(f => f.LastWriteTimeUtc)
            .Take(MaxMessagesPerPoll)
            .ToList();
        if (files.Count == 0) return results;
        Directory.CreateDirectory(ReleaseFolder);
        Directory.CreateDirectory(QuarantineFolder);
        var policy = _state.Current;
        foreach (var file in files)
        {
            if (!policy.Enabled)
            {
                if (MoveUnique(file.FullName, ReleaseFolder, file.Name) is not null) results.Add(null);
                continue;
            }
            if (ScanFile(file.FullName, policy, out var decision)) results.Add(decision);
        }
        return results;
    }

    // false = not handled this time (locked / still being written).
    internal bool ScanFile(string path, EmailDlpPolicySnapshot policy, out string? decision)
    {
        decision = null;
        byte[] raw;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
            var length = (int)Math.Min(stream.Length, EmailMessageParser.MaxMessageBytes);
            raw = new byte[length];
            stream.ReadExactly(raw, 0, length);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        var parsed = EmailMessageParser.Parse(raw);
        var recipients = Recipients(raw, parsed);
        var hash = EmailPhishingAnalyzer.MessageHash(parsed, raw);
        var name = Path.GetFileName(path);
        if (recipients.Count == 0)
        {
            // Undeliverable as written, and nothing to judge: hold it.
            MoveUnique(path, QuarantineFolder, QuarantineName(hash));
            _logger.LogWarning("[EMAIL-DLP] A message with no recipients was moved to quarantine.");
            decision = EmailDlpDecisions.Quarantined;
            return true;
        }

        var settings = policy.Settings;
        var text = parsed.Subject + "\n" + parsed.BodyText;
        var findings = EmailDlpDecider.Group(PiiDiscoveryDetector.Scan(text, settings.DetectorConfig()), settings);
        var domains = recipients.Select(r => ReportableDomain(r.Domain)).Distinct(StringComparer.Ordinal).Take(MaxRecipientDomains).ToList();
        var verdict = EmailDlpDecider.Decide(findings, domains, settings, _trust);
        decision = verdict.Decision;

        if (verdict.Decision is null)
        {
            if (MoveUnique(path, ReleaseFolder, name) is null) return false;
            _trust.RecordClean(domains);
            return true;
        }

        string? quarantineId = null;
        if (verdict.Decision == EmailDlpDecisions.Quarantined)
        {
            quarantineId = MoveUnique(path, QuarantineFolder, QuarantineName(hash));
            if (quarantineId is null) return false;
        }
        else if (MoveUnique(path, ReleaseFolder, name) is null)
        {
            return false;
        }

        var notified = verdict.Decision != EmailDlpDecisions.Released && settings.NotifySender && NotifySender(parsed, verdict, quarantineId);
        var item = new EmailDlpEventItem
        {
            EventId = EmailDlpDecider.EventIdFor(hash),
            OccurredAt = Now().ToString("O"),
            Decision = verdict.Decision,
            DecisionReason = verdict.Decision == EmailDlpDecisions.Released ? "trusted_recipients" : "untrusted_recipient",
            SenderDomain = parsed.From?.Domain is { Length: > 0 } sd && ReportableDomain(sd) is var rd && rd != UnknownDomain ? rd : null,
            RecipientCount = Math.Min(recipients.Count, 1000),
            RecipientDomains = verdict.RecipientDomains.ToList(),
            UntrustedDomains = verdict.UntrustedDomains.ToList(),
            Findings = verdict.Findings.ToList(),
            AttachmentCount = Math.Min(parsed.Attachments.Count, 50),
            MessageHash = hash,
            QuarantineId = quarantineId,
            SenderNotified = notified,
            PolicyId = policy.PolicyId,
        };
        try
        {
            _queue.Enqueue(item);
        }
        catch (Exception ex) when (ex is SecureStorageException or IOException or UnauthorizedAccessException)
        {
            _logger.LogError(ex, "[EMAIL-DLP] Could not queue an email DLP event.");
        }
        _logger.LogWarning("[EMAIL-DLP] Outbound message {Decision}: {Types} for {Untrusted}.", verdict.Decision,
            string.Join(",", verdict.Findings.Select(f => f.Type)),
            verdict.UntrustedDomains.Count > 0 ? string.Join(",", verdict.UntrustedDomains) : "trusted recipients only");
        return true;
    }

    // A domain the manager accepts (lowercase ASCII labels; IDNs as punycode).
    // Anything else is judged and reported as unknown.invalid, which is never
    // trusted, so an odd address can neither slip through nor stall uploads.
    public const string UnknownDomain = "unknown.invalid";

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")]
    private static partial Regex DomainShape();

    internal static string ReportableDomain(string? domain)
    {
        var d = EmailDlpSettings.NormalizeDomain(domain);
        try
        {
            if (d.Length > 0) d = new System.Globalization.IdnMapping().GetAscii(d).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return UnknownDomain;
        }
        return d.Length is > 0 and <= 253 && DomainShape().IsMatch(d) ? d : UnknownDomain;
    }

    private static string QuarantineName(string hash) =>
        $"{DateTime.UtcNow:yyyyMMddTHHmmssfffZ}-{hash[..12]}.eml";

    // Moves a file into a folder without overwriting; returns the new file
    // name, or null if the move failed (the file stays for the next poll).
    private string? MoveUnique(string path, string folder, string name)
    {
        var target = Path.Combine(folder, name);
        for (var i = 1; File.Exists(target) && i < 1000; i++)
        {
            target = Path.Combine(folder, $"{Path.GetFileNameWithoutExtension(name)}-{i}{Path.GetExtension(name)}");
        }
        try
        {
            File.Move(path, target);
            return Path.GetFileName(target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning("[EMAIL-DLP] Could not move a message ({Error}); it stays for the next poll.", ex.GetType().Name);
            return null;
        }
    }

    [GeneratedRegex(@"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$")]
    private static partial Regex SafeAddress();

    private bool NotifySender(ParsedEmail parsed, EmailDlpVerdict verdict, string? quarantineId)
    {
        var sender = parsed.From?.Address;
        if (sender is null || !SafeAddress().IsMatch(sender)) return false; // never build headers from an odd address
        var from = _options.CurrentValue.EmailDlpNoticeFrom;
        if (string.IsNullOrWhiteSpace(from) || !SafeAddress().IsMatch(from)) from = "postmaster@" + parsed.From!.Domain;
        try
        {
            var notice = EmailDlpNotice.Build(sender, from, verdict, quarantineId, Now());
            var path = Path.Combine(ReleaseFolder, $"aegis-notice-{Guid.NewGuid():N}.eml");
            File.WriteAllBytes(path, notice);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning("[EMAIL-DLP] Could not write the sender notice ({Error}).", ex.GetType().Name);
            return false;
        }
    }

    // Every recipient: To, Cc and Bcc headers, plus the envelope recipients a
    // pickup file may carry (X-Receiver, as IIS SMTP writes them). The
    // message parser keeps only To and a Cc count, so the headers are read here.
    internal static List<EmailAddressInfo> Recipients(byte[] raw, ParsedEmail parsed)
    {
        var all = new List<EmailAddressInfo>(parsed.To);
        foreach (var (name, value) in Headers(raw))
        {
            if (name is "cc" or "bcc" or "x-receiver" or "to")
            {
                all.AddRange(EmailMessageParser.ParseAddresses(EmailMessageParser.DecodeHeader(value)));
            }
        }
        return all.Where(a => a.Address.Contains('@'))
            .GroupBy(a => a.Address.ToLowerInvariant(), StringComparer.Ordinal).Select(g => g.First())
            .Take(EmailMessageParser.MaxRecipients).ToList();
    }

    private static IEnumerable<(string Name, string Value)> Headers(byte[] raw)
    {
        var limit = Math.Min(raw.Length, EmailMessageParser.MaxHeaderBytes);
        var text = Encoding.Latin1.GetString(raw, 0, limit);
        var end = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        if (end < 0) end = text.IndexOf("\n\n", StringComparison.Ordinal);
        if (end >= 0) text = text[..end];
        string? name = null;
        var value = new StringBuilder();
        foreach (var line in text.Split('\n'))
        {
            var l = line.TrimEnd('\r');
            if (l.Length > 0 && (l[0] == ' ' || l[0] == '\t'))
            {
                if (name is not null) value.Append(' ').Append(l.Trim());
                continue;
            }
            if (name is not null) yield return (name, value.ToString());
            var colon = l.IndexOf(':');
            name = colon > 0 ? l[..colon].Trim().ToLowerInvariant() : null;
            value.Clear();
            if (name is not null) value.Append(l[(colon + 1)..].Trim());
        }
        if (name is not null) yield return (name, value.ToString());
    }
}

// Drains EmailDlpEventQueue to POST /api/agents/email-dlp-events. Same
// offline-safe pattern as the other uploaders: peek, upload, remove only what
// the manager accepted.
public sealed class EmailDlpEventUploader : BackgroundService
{
    private const int MaxEventsPerBatch = 100;

    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly EmailDlpEventQueue _queue;
    private readonly IOptionsMonitor<AgentOptions> _options;
    private readonly ILogger<EmailDlpEventUploader> _logger;

    public EmailDlpEventUploader(ManagerApiClient api, ConfigStore configStore, EmailDlpEventQueue queue,
        IOptionsMonitor<AgentOptions> options, ILogger<EmailDlpEventUploader> logger)
    {
        _api = api;
        _configStore = configStore;
        _queue = queue;
        _options = options;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await FlushOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[EMAIL-DLP] Upload cycle failed ({Error}); events stay queued.", ex.GetType().Name);
            }
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(5, _options.CurrentValue.EmailDlpPollIntervalSeconds)), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    internal async Task FlushOnceAsync(CancellationToken ct)
    {
        if (_queue.Count() == 0) return;
        var identity = _configStore.Load();
        if (identity is null) return;
        var batch = _queue.PeekBatch(MaxEventsPerBatch);
        if (batch.Count == 0) return;
        try
        {
            var response = await _api.UploadEmailDlpEventsAsync(identity.ApiToken, new EmailDlpEventBatchRequest(batch), ct);
            _queue.RemoveFlushed(batch.Count);
            _logger.LogInformation("[EMAIL-DLP] Uploaded {Sent} event(s) ({Accepted} accepted, {Remaining} still queued).",
                batch.Count, response.Inserted, _queue.Count());
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning("[EMAIL-DLP] Upload failed ({Error}); {Remaining} event(s) stay queued.", ex.GetType().Name, _queue.Count());
        }
    }
}
