using System.Text;
using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

// Email phishing features (email-v1) for the CEAS-trained email classifier
// (EmailMlModel). Computed from exactly what both the CEAS_08 corpus and a
// real parsed message have -- the sender address, the subject, the body as
// text, and the URLs written in that body -- so the offline trainer
// (tools/EmailPhishingModelTrainer, which calls this code) and the agent
// see the same inputs.
//
// Two parts:
//   * dense, named features: subject/body language (urgency, credential,
//     financial, threat, call-to-action), money amounts, capitalisation,
//     punctuation, sender shape, and URL signals from the existing
//     PhishingFeatureExtractor (one URL feature implementation, not two);
//   * hashed word presence: each distinct subject/body token is hashed
//     (FNV-1a) into HashBuckets bins. The model stores bin weights only, so
//     no corpus text ends up in the shipped artifact.
//
// Signals CEAS can't teach (no Reply-To, MIME, HTML structure or
// attachments in the corpus) are not model features; EmailPhishingAnalyzer
// uses them as deterministic evidence instead.
public sealed record EmailFeatureInput(string? SenderAddress, string? SenderDisplayName, string Subject, string Body);

public sealed record EmailFeatures(double[] Dense, int[] HashedTokens, IReadOnlyList<string> UrlsInBody, string SenderDomain);

public static class EmailFeatureExtractor
{
    public const string FeatureVersion = "email-v1";
    public const int HashBuckets = 4096;
    public const int MaxBodyChars = 100_000;
    public const int MaxTokens = 3000;
    public const int MaxUrls = 32;

    // Dense features describing the sender (the trainer neutralises them for
    // corpora that have no sender field).
    public static readonly IReadOnlyList<string> SenderFeatureNames = new[]
    {
        "sender_has_display_name", "sender_local_digit_ratio", "log_sender_local_length", "sender_suspicious_tld",
        "sender_freemail", "sender_display_brand_off_domain", "sender_domain_digit_ratio", "sender_domain_labels",
        "url_none_on_sender_domain",
    };

    public static readonly IReadOnlyList<string> DenseNames = new[]
    {
        "log_subject_length", "subject_caps_ratio", "subject_exclamations", "subject_reply_or_forward",
        "subject_urgency", "subject_credential", "subject_financial", "subject_security",
        "log_body_length", "body_caps_ratio", "log_body_exclamations", "body_urgency", "body_credential",
        "body_financial", "body_threat", "body_call_to_action", "body_money_amounts", "body_password_reset",
        "log_url_count", "url_distinct_domains", "url_ip_hosts", "url_shorteners", "url_suspicious_tlds",
        "url_brand_off_domain", "log_url_max_length", "url_credential_paths", "url_downloads",
        "url_none_on_sender_domain",
        "sender_has_display_name", "sender_local_digit_ratio", "log_sender_local_length",
        "sender_suspicious_tld", "sender_freemail", "sender_display_brand_off_domain", "sender_domain_digit_ratio",
        "sender_domain_labels",
    };

    // Language lists: phrases matched as lowercase substrings. Kept short
    // and generic -- the hashed tokens carry the long tail.
    internal static readonly string[] Urgency =
    {
        "urgent", "immediately", "within 24 hours", "within 48 hours", "as soon as possible", "act now", "final notice",
        "last warning", "expire", "expires", "expiring", "deadline", "today only", "right away", "limited time",
    };
    internal static readonly string[] Credential =
    {
        "password", "username", "login", "log in", "sign in", "signin", "verify your", "confirm your", "credentials",
        "account information", "security question", "pin number", "one-time code", "otp", "authenticate", "validate your",
    };
    internal static readonly string[] Financial =
    {
        "bank", "credit card", "debit card", "payment", "invoice", "wire transfer", "refund", "billing", "paypal",
        "account number", "routing number", "tax", "irs", "bitcoin", "wallet", "transaction", "$", "usd",
    };
    internal static readonly string[] Security =
    {
        "account", "security", "suspended", "unusual activity", "unauthorized", "locked", "verify", "alert",
        "compromised", "breach", "restricted",
    };
    internal static readonly string[] Threat =
    {
        "suspended", "terminated", "closed", "legal action", "penalty", "arrest", "will be deleted", "lose access",
        "permanently", "blocked", "fine", "lawsuit",
    };
    internal static readonly string[] CallToAction =
    {
        "click here", "click the link", "click below", "follow the link", "open the attachment", "download the",
        "update your", "verify now", "confirm now", "log in now", "reply with", "visit the link",
    };
    internal static readonly string[] PasswordReset =
    {
        "reset your password", "password reset", "change your password", "password will expire", "password expires",
        "reactivate", "re-activate", "unlock your account",
    };
    private static readonly HashSet<string> FreeMail = new(StringComparer.Ordinal)
    {
        "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "aol.com", "mail.com", "gmx.com",
        "gmx.de", "yandex.ru", "mail.ru", "icloud.com", "protonmail.com", "proton.me", "zoho.com", "qq.com", "163.com",
    };

    private static readonly Regex Token = new(@"[a-z0-9][a-z0-9'\-]{1,29}", RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
    private static readonly Regex Money = new(@"(?:[$£€]\s?\d[\d,.]*|\d[\d,.]*\s?(?:usd|dollars|eur|euros|gbp))", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    // Body URLs: http(s)/www like FreeTextUrlExtractor, without its host-only reduction.
    private static readonly Regex UrlPattern = new(@"(?:\bhttps?://|\bwww\.)[^\s<>""'`{}|\\^\[\]]{1,2048}", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    public static EmailFeatures Extract(EmailFeatureInput input)
    {
        var subject = input.Subject ?? "";
        var body = input.Body ?? "";
        if (body.Length > MaxBodyChars) body = body[..MaxBodyChars];
        var subjectLower = subject.ToLowerInvariant();
        var bodyLower = body.ToLowerInvariant();

        var urls = ExtractUrls(body);
        var parsedUrls = urls.Select(PhishingUrlParser.TryParse).Where(u => u is not null).Select(u => u!).ToList();
        var urlFeatures = parsedUrls.Select(PhishingFeatureExtractor.Extract).ToList();

        var sender = (input.SenderAddress ?? "").Trim().ToLowerInvariant();
        var at = sender.LastIndexOf('@');
        var local = at > 0 ? sender[..at] : "";
        var senderDomain = at > 0 ? sender[(at + 1)..].TrimEnd('.', '>') : "";
        var senderRegistrable = senderDomain.Length == 0 ? "" : PhishingUrlParser.SplitRegistrable(senderDomain).Registrable;
        var senderTld = senderDomain.Contains('.') ? senderDomain[(senderDomain.LastIndexOf('.') + 1)..] : "";
        var display = (input.SenderDisplayName ?? "").ToLowerInvariant();
        var displayBrand = PhishingFeatureExtractor.Brands.FirstOrDefault(b => b.Key.Length >= 5 && display.Contains(b.Key, StringComparison.Ordinal));
        var displayBrandOffDomain = displayBrand.Key is not null
                                    && !displayBrand.Value.Any(d => senderDomain == d || senderDomain.EndsWith("." + d, StringComparison.Ordinal));

        static double L(double v) => Math.Log(1 + Math.Max(0, v));
        static double B(bool v) => v ? 1 : 0;
        static double Ratio(int a, int b) => b == 0 ? 0 : (double)a / b;
        static double CapsRatio(string s)
        {
            var letters = s.Count(char.IsLetter);
            return letters < 4 ? 0 : (double)s.Count(char.IsUpper) / letters;
        }
        static int Count(string text, string[] phrases) => phrases.Count(p => text.Contains(p, StringComparison.Ordinal));

        int moneyCount;
        try { moneyCount = Math.Min(Money.Matches(body).Count, 50); }
        catch (RegexMatchTimeoutException) { moneyCount = 0; }

        var dense = new double[]
        {
            L(subject.Length), CapsRatio(subject), Math.Min(subject.Count(c => c == '!'), 10),
            B(Regex.IsMatch(subjectLower, @"^\s*(re|fw|fwd)\s*:", RegexOptions.None, TimeSpan.FromMilliseconds(100))),
            Count(subjectLower, Urgency), Count(subjectLower, Credential), Count(subjectLower, Financial), Count(subjectLower, Security),
            L(body.Length), CapsRatio(body), L(body.Count(c => c == '!')), Count(bodyLower, Urgency), Count(bodyLower, Credential),
            Count(bodyLower, Financial), Count(bodyLower, Threat), Count(bodyLower, CallToAction), moneyCount, Count(bodyLower, PasswordReset),
            L(urls.Count), Math.Min(parsedUrls.Select(u => u.RegistrableDomain).Distinct().Count(), 20),
            urlFeatures.Count(f => f.IsIPv4 || f.IsIPv6), urlFeatures.Count(f => f.IsShortener), urlFeatures.Count(f => f.SuspiciousTld),
            urlFeatures.Count(f => f.BrandMentioned is not null && !f.IsOfficialBrandDomain),
            L(urlFeatures.Count == 0 ? 0 : urlFeatures.Max(f => f.UrlLength)),
            urlFeatures.Count(f => f.CredentialKeywordCount > 0), urlFeatures.Count(f => f.ExecutableDownload || f.SuspiciousExtension),
            B(parsedUrls.Count > 0 && senderRegistrable.Length > 0 && parsedUrls.All(u => u.RegistrableDomain != senderRegistrable)),
            B(display.Length > 0), Ratio(local.Count(char.IsAsciiDigit), local.Length), L(local.Length),
            B(PhishingFeatureExtractor.IsSuspiciousTld(senderTld)), B(FreeMail.Contains(senderRegistrable)), B(displayBrandOffDomain),
            Ratio(senderDomain.Count(char.IsAsciiDigit), senderDomain.Length), Math.Min(senderDomain.Count(c => c == '.') + (senderDomain.Length > 0 ? 1 : 0), 8),
        };

        return new EmailFeatures(dense, HashTokens(subjectLower, bodyLower), urls, senderDomain);
    }

    internal static IReadOnlyList<string> ExtractUrls(string body)
    {
        var urls = new List<string>();
        try
        {
            foreach (Match m in UrlPattern.Matches(body))
            {
                var u = m.Value.TrimEnd('.', ',', ';', ':', '!', '?', ')', '\'', '"');
                if (!urls.Contains(u)) urls.Add(u);
                if (urls.Count >= MaxUrls) break;
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
        return urls;
    }

    // Distinct subject ("s:") and body ("b:") tokens -> sorted distinct bins.
    private static int[] HashTokens(string subjectLower, string bodyLower)
    {
        var bins = new SortedSet<int>();
        void Add(string prefix, string text)
        {
            var n = 0;
            try
            {
                foreach (Match m in Token.Matches(text))
                {
                    bins.Add(Bucket(prefix + m.Value));
                    if (++n >= MaxTokens) break;
                }
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }
        Add("s:", subjectLower);
        Add("b:", bodyLower);
        return bins.ToArray();
    }

    internal static int Bucket(string token)
    {
        // FNV-1a 32-bit over UTF-8: stable across runs, platforms and versions.
        uint hash = 2166136261;
        foreach (var b in Encoding.UTF8.GetBytes(token))
        {
            hash ^= b;
            hash *= 16777619;
        }
        return (int)(hash % HashBuckets);
    }
}
