using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Email phishing analysis: one decision per message, built on the same
// scoring as browser URLs (PhishingAnalyzer) -- not a second system.
//
//   ParsedEmail
//     -> EmailFeatureExtractor + EmailMlModel (CEAS-trained classifier)
//     -> every URL in the message (body text and HTML links) through
//        PhishingAnalyzer: URLhaus / PhishTank / typosquat / URL model
//     -> deterministic email indicators the corpus can't teach (reply-to
//        mismatch, display-name brand impersonation, link text vs real
//        destination, credential-request language, hidden text, forms,
//        scripts, dangerous attachments by static metadata, look-alike
//        sender domain)
//     -> confidence: PhishingAnalyzer.ComputeConfidence over all of that
//        evidence (noisy-OR; a clearly benign email-model score damps
//        heuristic-only evidence)
//     -> risk: PhishingAnalyzer.ComputeRisk (same formula, same < 0.5 cap)
//
// Reported when:
//   * a URL in the message is a rule detection (feed listing, typosquat),
//     or the URL model's own ML-only detection fires;
//   * the sender's domain is a typosquat of a known brand;
//   * the email model scores at or above its validated threshold AND at
//     least one concrete phishing indicator is present -- the model alone
//     (about 1% false positives on independent legitimate mail) never
//     raises an event;
// then the policy's email minimum confidence applies. Many URLs in one
// message still make one event, with the strongest URL as its evidence.
public sealed record EmailPhishingSettings(bool Enabled, bool ModelEnabled, bool UrlChecksEnabled, double MinConfidence, int MinAlertRisk)
{
    // Email scanning is OFF by default: it reads message content, which
    // needs an explicit admin decision and an ingestion source (see
    // EmailPhishingWorker). Browser behaviour is unaffected either way.
    public static readonly EmailPhishingSettings Default = new(Enabled: false, ModelEnabled: true, UrlChecksEnabled: true, MinConfidence: 0, MinAlertRisk: 0);

    public static EmailPhishingSettings From(PhishingConfig? c) => c is null
        ? Default
        : new EmailPhishingSettings(
            c.EmailScanningEnabled ?? Default.Enabled,
            c.EmailModelEnabled ?? Default.ModelEnabled,
            c.EmailUrlChecksEnabled ?? Default.UrlChecksEnabled,
            c.EmailMinConfidence is { } mc && double.IsFinite(mc) ? Math.Clamp(mc, 0, 1) : Default.MinConfidence,
            c.EmailMinAlertRisk is { } mr ? Math.Clamp(mr, 0, 100) : Default.MinAlertRisk);
}

public sealed record EmailPhishingAnalysis(
    bool IsDetection,
    PhishingUrlMatchType? MatchType,
    string? BlocklistSource,
    string? MatchedBrand,
    double Confidence,
    int RiskScore,
    string RiskBand,
    double? EmailModelScore,
    string? EmailModelVersion,
    string EmailModelStatus,
    double? UrlModelScore,
    string? UrlModelVersion,
    IReadOnlyList<PhishingEvidence> Evidence,
    string Notes,
    string SenderDomain,
    string MaskedSubject,
    string MessageHash,
    int UrlCount,
    IReadOnlyList<EmailAttachmentInfo> Attachments,
    PhishingAnalysis? PrimaryUrl);

public sealed class EmailPhishingAnalyzer
{
    public const int MaxUrlsAnalyzed = 20;

    private readonly PhishingAnalyzer _urlAnalyzer;
    private readonly Func<EmailMlModel> _model;

    public EmailPhishingAnalyzer(PhishingAnalyzer urlAnalyzer, Func<EmailMlModel> model)
    {
        _urlAnalyzer = urlAnalyzer;
        _model = model;
    }

    // Executables, scripts, installers, disk images, shortcuts, HTML pages
    // (credential forms delivered as attachments) and macro documents.
    internal static readonly HashSet<string> DangerousExtensions = new(StringComparer.Ordinal)
    {
        "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "ps1", "hta", "jar", "msi", "msix",
        "lnk", "iso", "img", "vhd", "html", "htm", "shtml", "svg", "docm", "xlsm", "pptm", "dotm", "xlam", "one", "cpl", "reg",
    };
    internal static readonly HashSet<string> ArchiveExtensions = new(StringComparer.Ordinal) { "zip", "rar", "7z", "gz", "tar", "cab", "ace" };
    private static readonly string[] DecoyExtensions = { ".pdf.", ".doc.", ".docx.", ".xls.", ".xlsx.", ".jpg.", ".png.", ".txt.", ".invoice." };

    public EmailPhishingAnalysis Analyze(ParsedEmail email, string messageHash, EmailPhishingSettings settings, PhishingAnalysisSettings urlSettings)
    {
        var evidence = new List<PhishingEvidence>();
        var from = email.From;
        var senderDomain = from?.Domain ?? "";
        var senderRegistrable = senderDomain.Length == 0 ? "" : PhishingUrlParser.SplitRegistrable(senderDomain).Registrable;
        var features = EmailFeatureExtractor.Extract(new EmailFeatureInput(from?.Address, from?.DisplayName, email.Subject, email.BodyText));
        var subjectLower = email.Subject.ToLowerInvariant();
        var bodyLower = email.BodyText.ToLowerInvariant();

        // --- email model ---------------------------------------------------------
        var model = settings.ModelEnabled ? _model() : null;
        var modelStatus = !settings.ModelEnabled ? "disabled" : model!.IsLoaded ? "ok" : $"unavailable:{model.Status}";
        var prediction = model is { IsLoaded: true } ? model.Predict(features) : null;
        if (prediction is { Probability: >= 0.5 } p)
        {
            evidence.Add(new PhishingEvidence("email_model", Math.Round(PhishingAnalyzer.MlMaxStrength * (p.Probability - 0.5) / 0.5, 4),
                $"p={p.Probability:0.###}; top: {string.Join(", ", p.TopDenseContributions.Select(t => t.Feature))}"));
        }

        // --- deterministic email indicators -------------------------------------------
        void Add(bool when, string code, double weight, string? detail = null)
        {
            if (when) evidence.Add(new PhishingEvidence(code, weight, detail));
        }

        var replyTo = email.ReplyTo?.Domain;
        var replyRegistrable = string.IsNullOrEmpty(replyTo) ? "" : PhishingUrlParser.SplitRegistrable(replyTo).Registrable;
        var replyMismatch = replyRegistrable.Length > 0 && senderRegistrable.Length > 0 && replyRegistrable != senderRegistrable;
        Add(replyMismatch, "reply_to_mismatch", 0.30, $"from {senderRegistrable}, replies to {replyRegistrable}");

        var display = (from?.DisplayName ?? "").ToLowerInvariant();
        var displayBrand = PhishingFeatureExtractor.Brands
            .FirstOrDefault(b => b.Key.Length >= 5 && display.Contains(b.Key, StringComparison.Ordinal));
        var displayImpersonation = displayBrand.Key is not null && senderDomain.Length > 0
                                   && !displayBrand.Value.Any(d => senderDomain == d || senderDomain.EndsWith("." + d, StringComparison.Ordinal));
        Add(displayImpersonation, "display_name_impersonation", 0.40, $"\"{displayBrand.Key}\" sent from {senderRegistrable}");

        var senderTyposquat = senderDomain.Length > 0 ? TyposquatHeuristic.Check(senderDomain) : default;
        Add(senderTyposquat.IsMatch, "sender_lookalike", 0.65, $"sender domain resembles {senderTyposquat.MatchedBrand}");

        var linkMismatches = email.HtmlLinks.Count(LinkTextPointsElsewhere);
        Add(linkMismatches > 0, "link_text_mismatch", 0.45, $"{linkMismatches} link(s) show one domain and go to another");

        var credentialLanguage = EmailFeatureExtractor.Credential.Count(k => bodyLower.Contains(k, StringComparison.Ordinal))
                                 + EmailFeatureExtractor.Credential.Count(k => subjectLower.Contains(k, StringComparison.Ordinal));
        var callToAction = EmailFeatureExtractor.CallToAction.Count(k => bodyLower.Contains(k, StringComparison.Ordinal));
        var passwordReset = EmailFeatureExtractor.PasswordReset.Count(k => bodyLower.Contains(k, StringComparison.Ordinal) || subjectLower.Contains(k, StringComparison.Ordinal));
        var urgency = EmailFeatureExtractor.Urgency.Count(k => bodyLower.Contains(k, StringComparison.Ordinal) || subjectLower.Contains(k, StringComparison.Ordinal))
                      + EmailFeatureExtractor.Threat.Count(k => bodyLower.Contains(k, StringComparison.Ordinal));
        var financial = EmailFeatureExtractor.Financial.Count(k => k.Length > 1 && (bodyLower.Contains(k, StringComparison.Ordinal) || subjectLower.Contains(k, StringComparison.Ordinal)));

        var urls = CollectUrls(email, features);
        var credentialRequest = credentialLanguage > 0 && (callToAction > 0 || urls.Count > 0);
        Add(credentialRequest, "credential_request", 0.25, "asks for sign-in/account details with a link or call to action");
        Add(passwordReset > 0, "password_reset_language", 0.15);
        Add(urgency >= 2, "urgency_or_threat", 0.12, $"{urgency} urgency/threat phrase(s)");
        Add(financial >= 2, "financial_language", 0.10);
        Add(email.HiddenHtmlChars > 50, "hidden_text", 0.20, $"{email.HiddenHtmlChars} hidden characters");
        Add(email.HtmlForms > 0, "html_form", 0.25, "form inside the message");
        Add(email.HtmlScripts > 0, "script_in_email", 0.15);

        var dangerous = email.Attachments.Where(a => DangerousExtensions.Contains(a.Extension)).ToList();
        var decoy = email.Attachments.Where(a => DangerousExtensions.Contains(a.Extension)
                                                  && DecoyExtensions.Any(d => a.FileName.ToLowerInvariant().Contains(d, StringComparison.Ordinal))).ToList();
        var archives = email.Attachments.Count(a => ArchiveExtensions.Contains(a.Extension));
        Add(dangerous.Count > 0, "dangerous_attachment", 0.35, string.Join(",", dangerous.Select(a => "." + a.Extension).Distinct()));
        Add(decoy.Count > 0, "double_extension_attachment", 0.50, string.Join(",", decoy.Select(a => a.FileName).Take(3)));
        Add(archives > 0, "archive_attachment", 0.10);

        // --- URLs: the existing URL pipeline --------------------------------------------
        var urlAnalyses = new List<PhishingAnalysis>();
        if (settings.UrlChecksEnabled)
        {
            var perUrl = urlSettings with { MinConfidence = 0 };
            foreach (var raw in urls.Take(MaxUrlsAnalyzed))
            {
                if (PhishingUrlParser.TryParse(raw) is { } u) urlAnalyses.Add(_urlAnalyzer.Analyze(u, perUrl));
            }
        }
        var primary = urlAnalyses.OrderByDescending(a => a.IsDetection).ThenByDescending(a => a.Confidence).FirstOrDefault();
        var feedListed = urlAnalyses.Any(a => a.MatchType == PhishingUrlMatchType.Blocklist && a.IsDetection);
        if (primary is not null && primary.Confidence >= 0.3)
        {
            foreach (var e in primary.Evidence.Take(6))
            {
                // Feed listings keep their code; the rest are marked as URL evidence.
                evidence.Add(e.Code.StartsWith("threat_feed:", StringComparison.Ordinal) ? e : e with { Code = "url_" + e.Code.Replace(':', '_') });
            }
        }
        Add(urlAnalyses.Count(a => a.IsDetection) > 1, "multiple_suspicious_urls", 0.15, $"{urlAnalyses.Count(a => a.IsDetection)} suspicious URLs");

        // --- scores --------------------------------------------------------------------
        var confidence = PhishingAnalyzer.ComputeConfidence(evidence, prediction?.Probability, feedListed);
        var risk = PhishingAnalyzer.ComputeRisk(
            confidence,
            feedListed,
            credentialHarvesting: credentialRequest || passwordReset > 0 || displayImpersonation || senderTyposquat.IsMatch || linkMismatches > 0
                                  || (primary?.MatchType == PhishingUrlMatchType.Typosquat && primary.IsDetection),
            financial: financial >= 2 || PhishingAnalyzer.IsFinancialBrand(displayBrand.Key),
            download: dangerous.Count > 0 || (primary?.Features.ExecutableDownload ?? false),
            repeat: false);

        // --- decision ----------------------------------------------------------------------
        PhishingUrlMatchType? matchType = null;
        string? source = null, brand = null;
        // Attribution order: a URL rule (feed listing, typosquat), a look-alike
        // sender, the email classifier with a concrete indicator, and only
        // then a URL that the URL classifier alone flagged.
        var urlRule = urlAnalyses.Where(a => a.IsDetection && a.MatchType is PhishingUrlMatchType.Blocklist or PhishingUrlMatchType.Typosquat)
            .OrderByDescending(a => a.Confidence).FirstOrDefault();
        var urlModelOnly = urlAnalyses.Where(a => a.IsDetection && a.MatchType == PhishingUrlMatchType.Ml)
            .OrderByDescending(a => a.Confidence).FirstOrDefault();
        var concreteIndicator = replyMismatch || displayImpersonation || linkMismatches > 0 || credentialRequest || passwordReset > 0
                                || email.HiddenHtmlChars > 50 || email.HtmlForms > 0 || dangerous.Count > 0
                                || urlAnalyses.Any(a => a.Confidence >= 0.5);
        if (urlRule is not null)
        {
            matchType = urlRule.MatchType;
            source = urlRule.BlocklistSource;
            brand = urlRule.MatchedBrand;
        }
        else if (senderTyposquat.IsMatch)
        {
            matchType = PhishingUrlMatchType.Typosquat;
            brand = senderTyposquat.MatchedBrand;
        }
        else if (prediction is not null && prediction.Probability >= model!.DetectionThreshold && concreteIndicator)
        {
            matchType = PhishingUrlMatchType.EmailModel;
            brand = displayImpersonation ? displayBrand.Key : null;
        }
        else if (urlModelOnly is not null)
        {
            matchType = PhishingUrlMatchType.Ml;
            brand = urlModelOnly.MatchedBrand;
        }
        var isDetection = matchType is not null && confidence >= settings.MinConfidence;

        var band = PhishingRiskBands.For(risk);
        var reasons = evidence.OrderByDescending(e => e.Weight).Take(4).Select(e => e.Code).ToList();
        var notes = $"Email from {(senderDomain.Length > 0 ? senderDomain : "(no sender)")}" +
                    (isDetection ? $" looks like phishing: {string.Join(", ", reasons)}." : $": no detection ({(reasons.Count > 0 ? string.Join(", ", reasons) : "no indicators")}).") +
                    $" Confidence {confidence:0.00}, risk {risk} ({band}).";

        return new EmailPhishingAnalysis(
            isDetection, matchType, source, brand, confidence, risk, band,
            prediction?.Probability, model?.ModelVersion, modelStatus,
            urlAnalyses.Select(a => a.MlScore).Where(s => s is not null).DefaultIfEmpty(null).Max(),
            urlAnalyses.Select(a => a.ModelVersion).FirstOrDefault(v => v is not null),
            evidence.OrderByDescending(e => e.Weight).ThenBy(e => e.Code, StringComparer.Ordinal).Take(PhishingAnalyzer.MaxEvidence)
                .Select(e => e with { Detail = CapDetail(e.Detail) }).ToList(),
            notes, senderDomain, MaskSubject(email.Subject), messageHash, urls.Count, email.Attachments, primary);
    }

    // Body-text URLs plus HTML link targets (http/https), deduplicated.
    private static List<string> CollectUrls(ParsedEmail email, EmailFeatures features)
    {
        var urls = new List<string>(features.UrlsInBody);
        foreach (var link in email.HtmlLinks)
        {
            if (link.Href.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || link.Href.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                if (!urls.Contains(link.Href)) urls.Add(link.Href);
            }
        }
        return urls;
    }

    // The visible text of a link names a domain, and the link goes to a
    // different registrable domain ("www.paypal.com" -> evil.example).
    internal static bool LinkTextPointsElsewhere(EmailLink link)
    {
        if (link.VisibleText is not { Length: > 3 } text) return false;
        var shown = Regex.Match(text, @"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,24})", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
        if (!shown.Success) return false;
        var target = PhishingUrlParser.TryParse(link.Href);
        if (target is null || target.HostKind != UrlHostKind.Dns && target.HostKind != UrlHostKind.IPv4) return false;
        var shownDomain = PhishingUrlParser.SplitRegistrable(shown.Groups[1].Value.ToLowerInvariant()).Registrable;
        return shownDomain.Contains('.') && shownDomain != target.RegistrableDomain;
    }

    // Subject metadata safe to store: e-mail addresses, URLs and digit runs
    // (account numbers, codes, amounts) masked, bounded length.
    internal static string MaskSubject(string subject)
    {
        var s = Regex.Replace(subject, @"[^\s@]+@[^\s@]+", "[email]", RegexOptions.None, TimeSpan.FromMilliseconds(100));
        s = Regex.Replace(s, @"(?:https?://|www\.)\S+", "[url]", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
        s = Regex.Replace(s, @"\d{3,}", m => new string('#', Math.Min(m.Length, 6)), RegexOptions.None, TimeSpan.FromMilliseconds(100));
        s = new string(s.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return s.Length > 150 ? s[..150] : s;
    }

    private static string? CapDetail(string? s) => s is null || s.Length <= PhishingAnalyzer.MaxEvidenceDetail ? s : s[..(PhishingAnalyzer.MaxEvidenceDetail - 1)] + "~";

    // Stable per message: the same message (same Message-ID, else same
    // bytes) always gets the same hash, so a re-submitted email is the same
    // event (idempotent upload).
    public static string MessageHash(ParsedEmail email, byte[] raw)
    {
        var id = email.MessageId?.Trim().Trim('<', '>').ToLowerInvariant();
        var bytes = string.IsNullOrEmpty(id) ? raw : Encoding.UTF8.GetBytes("message-id:" + id);
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    // A UUID derived from the message hash (version-4 layout bits set), so
    // the event id is the same however many times the message is scanned.
    public static string EventIdFor(string messageHash)
    {
        var b = SHA256.HashData(Encoding.UTF8.GetBytes("aegis-email-event|" + messageHash))[..16];
        b[6] = (byte)((b[6] & 0x0F) | 0x40);
        b[8] = (byte)((b[8] & 0x3F) | 0x80);
        var hex = Convert.ToHexString(b).ToLowerInvariant();
        return $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..]}";
    }
}
