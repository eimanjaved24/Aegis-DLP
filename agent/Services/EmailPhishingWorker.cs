using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// Email phishing ingestion. Aegis has no mail-client integration, so email
// reaches the agent as RFC 5322 messages (.eml files) dropped into an
// agent-owned inbox folder (Agent:EmailDropFolder, default
// %ProgramData%\EndpointDLP\email-inbox). Anything that can save or export a
// message as .eml can feed it: a mail gateway's journaling/BCC export, a
// "report phishing" add-in or script, an admin submitting a suspicious mail.
//
// Policy-gated twice: nothing happens unless detect_phishing_url is enabled
// AND its phishing_config.email_scanning_enabled is true (default off). When
// off, files are not even read; they stay where they are.
//
// Per message: read at most EmailMessageParser.MaxMessageBytes, parse,
// analyze (EmailPhishingAnalyzer), queue one event on the existing phishing
// queue if it's a detection, then delete the file -- the drop folder is an
// inbox, not an archive, and raw mail is never retained by the agent. A
// file that can't be read yet (still being written, locked) is retried on
// the next poll. Only the sender domain and the verdict are logged, never
// the subject, addresses or body.
public sealed class EmailPhishingWorker : BackgroundService
{
    public const int MaxMessagesPerPoll = 50;

    private readonly ILogger<EmailPhishingWorker> _logger;
    private readonly PhishingDetectionState _state;
    private readonly EmailPhishingAnalyzer _analyzer;
    private readonly PhishingUrlEventQueue _queue;
    private readonly IOptionsMonitor<AgentOptions> _options;

    // Recently scanned message hashes (bounded): the same message dropped
    // twice is scanned once; the manager also de-duplicates by event id.
    private readonly Dictionary<string, DateTime> _recent = new(StringComparer.Ordinal);

    internal Func<DateTime> UtcNow { get; set; } = () => DateTime.UtcNow;

    public EmailPhishingWorker(
        ILogger<EmailPhishingWorker> logger,
        PhishingDetectionState state,
        EmailPhishingAnalyzer analyzer,
        PhishingUrlEventQueue queue,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _state = state;
        _analyzer = analyzer;
        _queue = queue;
        _options = options;
    }

    public static string DefaultDropFolder => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP", "email-inbox");

    private string DropFolder => string.IsNullOrWhiteSpace(_options.CurrentValue.EmailDropFolder)
        ? DefaultDropFolder
        : _options.CurrentValue.EmailDropFolder;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Email phishing worker starting (policy-gated -- does nothing until detect_phishing_url has email scanning enabled).");
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                PollOnce();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[EMAIL] Drop-folder poll failed; will retry next cycle.");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(5, _options.CurrentValue.EmailDropPollIntervalSeconds)), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    // One pass over the drop folder. Returns the analyses made (tests).
    internal List<EmailPhishingAnalysis> PollOnce()
    {
        var results = new List<EmailPhishingAnalysis>();
        var email = _state.EmailSettings;
        if (!_state.Enabled || !email.Enabled)
        {
            return results; // policy off: no file is read
        }

        var folder = DropFolder;
        try
        {
            Directory.CreateDirectory(folder);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning("[EMAIL] Drop folder is not available ({Error}).", ex.GetType().Name);
            return results;
        }

        var files = new DirectoryInfo(folder).EnumerateFiles("*.eml", SearchOption.TopDirectoryOnly)
            .Where(f => (f.Attributes & FileAttributes.ReparsePoint) == 0)
            .OrderBy(f => f.LastWriteTimeUtc)
            .Take(MaxMessagesPerPoll)
            .ToList();
        foreach (var file in files)
        {
            if (ScanFile(file.FullName, email) is { } analysis) results.Add(analysis);
        }
        return results;
    }

    internal EmailPhishingAnalysis? ScanFile(string path, EmailPhishingSettings email)
    {
        byte[] raw;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var length = (int)Math.Min(stream.Length, EmailMessageParser.MaxMessageBytes);
            raw = new byte[length];
            stream.ReadExactly(raw, 0, length);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null; // still being written / locked: next poll
        }

        try
        {
            return ScanMessage(raw, email);
        }
        finally
        {
            if (_options.CurrentValue.EmailDropDeleteAfterScan)
            {
                try { File.Delete(path); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    _logger.LogWarning("[EMAIL] Could not remove a scanned message from the drop folder ({Error}).", ex.GetType().Name);
                }
            }
        }
    }

    // Analyze one raw message and queue an event if it is a detection.
    internal EmailPhishingAnalysis? ScanMessage(byte[] raw, EmailPhishingSettings email)
    {
        var parsed = EmailMessageParser.Parse(raw);
        var hash = EmailPhishingAnalyzer.MessageHash(parsed, raw);
        var now = UtcNow();
        if (_recent.TryGetValue(hash, out var seen) && now - seen < TimeSpan.FromDays(1))
        {
            _logger.LogInformation("[EMAIL] Message already scanned in the last day; skipped.");
            return null;
        }
        if (_recent.Count > 10_000) _recent.Clear();
        _recent[hash] = now;

        var analysis = _analyzer.Analyze(parsed, hash, email, _state.Settings);
        if (!analysis.IsDetection)
        {
            _logger.LogInformation("[EMAIL] Message from {Domain}: no detection (confidence {Confidence:0.00}).",
                analysis.SenderDomain.Length > 0 ? analysis.SenderDomain : "(no sender)", analysis.Confidence);
            return analysis;
        }

        var primaryUrl = analysis.PrimaryUrl is { Confidence: >= 0.3 } p ? p.Url : null;
        var item = new PhishingUrlEventItem(
            Url: primaryUrl?.RedactedForStorage,
            Host: primaryUrl?.Host ?? (analysis.SenderDomain.Length > 0 ? analysis.SenderDomain : "unknown-sender"),
            BrowserProcessName: null,
            BrowserProcessId: null,
            MatchType: analysis.MatchType!.Value,
            BlocklistSource: analysis.BlocklistSource,
            MatchedBrand: analysis.MatchedBrand,
            Notes: analysis.Notes,
            OccurredAt: DateTimeOffset.UtcNow.ToString("O"),
            Confidence: analysis.Confidence,
            RiskScore: analysis.RiskScore,
            RiskBand: analysis.RiskBand,
            MlScore: analysis.UrlModelScore,
            ModelVersion: analysis.UrlModelVersion,
            FeatureVersion: EmailFeatureExtractor.FeatureVersion,
            Evidence: analysis.Evidence.ToList(),
            PolicyId: _state.PolicyId,
            EventId: EmailPhishingAnalyzer.EventIdFor(hash),
            Source: "email",
            EmailSenderDomain: analysis.SenderDomain.Length > 0 ? analysis.SenderDomain : null,
            EmailSubject: analysis.MaskedSubject,
            EmailMessageHash: hash,
            EmailModelScore: analysis.EmailModelScore,
            EmailModelVersion: analysis.EmailModelVersion,
            EmailUrlCount: analysis.UrlCount,
            EmailAttachments: analysis.Attachments.Select(a => new EmailAttachmentMetadata(
                a.FileName, a.Extension, a.Size, a.MimeType, EmailPhishingAnalyzer.DangerousExtensions.Contains(a.Extension))).ToList());

        try
        {
            _queue.Enqueue(item);
        }
        catch (Exception ex) when (ex is SecureStorageException or IOException or UnauthorizedAccessException)
        {
            _recent.Remove(hash); // not recorded: let a re-drop be scanned again
            _logger.LogError(ex, "[EMAIL] Could not queue a phishing email detection.");
            return analysis;
        }
        _logger.LogWarning("[EMAIL] Phishing email detected ({MatchType}) from {Domain}: confidence {Confidence:0.00}, risk {Risk} ({Band}).",
            item.MatchType, item.EmailSenderDomain ?? "(no sender)", analysis.Confidence, analysis.RiskScore, analysis.RiskBand);
        return analysis;
    }
}
