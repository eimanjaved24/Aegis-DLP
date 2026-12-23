using System.Text.Json.Serialization;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// The one phishing-analysis pipeline. The browser address-bar detector
// (PhishingUrlDetector) and URLs found in clipboard / on-screen text
// (ClipboardScanHandler via PhishingHostClassifier) all call Analyze; there
// is no second algorithm anywhere.
//
//   URL -> PhishingUrlParser (normalize, registrable domain, punycode)
//       -> rule checks: threat feeds (URLhaus, PhishTank), TyposquatHeuristic
//       -> PhishingFeatureExtractor (lexical features)
//       -> PhishingMlModel (local logistic regression)
//       -> confidence (0-1) and risk (0-100) from structured evidence
//
// What makes a detection:
//   * Any rule match (feed listing, typosquat near-miss, brand + keyword),
//     exactly as before this pipeline existed -- these are never dropped by
//     a low ML score.
//   * Or, with no rule match, an ML probability at or above the model's
//     high-precision ML-only threshold, on a public host that is not one of
//     the known brands' own domains.
//   Lexical indicators alone never make a detection; they only shape the
//   scores.
// What makes a warning (IsSuspicious, never together with IsDetection):
//   * No rule match and an ML probability from SuspiciousMlThreshold (0.5) up
//     to the ML-only threshold, on the same kind of host, AND a concrete
//     sign in the address (HasConcreteSign). The score alone is not enough:
//     it is above 0.5 for about 9 in 10 ordinary home pages, because the
//     model learned from benign URLs with paths. Its risk is capped in the
//     low band. Only the browser detector records it; email analysis
//     and clipboard / on-screen URLs use detections alone.
// Then the policy's min_confidence can drop a detection (default 0 = keep
// every detection, the previous behavior).
//
// Detection/logging only: nothing here (or anywhere in the agent) blocks
// navigation.

public sealed record PhishingEvidence(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("weight")] double Weight,
    [property: JsonPropertyName("detail")] string? Detail);

// The detect_phishing_url policy's phishing_config (manager migration 0035),
// already defaulted/clamped: absent fields keep the previous behavior.
public sealed record PhishingAnalysisSettings(bool MlEnabled, bool PhishTankEnabled, double MinConfidence, int MinAlertRisk)
{
    public static readonly PhishingAnalysisSettings Default = new(MlEnabled: true, PhishTankEnabled: true, MinConfidence: 0, MinAlertRisk: 0);

    public static PhishingAnalysisSettings From(PhishingConfig? config) => config is null
        ? Default
        : new PhishingAnalysisSettings(
            config.MlEnabled ?? Default.MlEnabled,
            config.PhishTankEnabled ?? Default.PhishTankEnabled,
            config.MinConfidence is { } c && double.IsFinite(c) ? Math.Clamp(c, 0, 1) : Default.MinConfidence,
            config.MinAlertRisk is { } r ? Math.Clamp(r, 0, 100) : Default.MinAlertRisk);
}

public sealed record ThreatFeedMatch(string Source, string Kind, bool Stale);

public interface IPhishingThreatLookup
{
    IReadOnlyList<ThreatFeedMatch> Match(ParsedUrl url, PhishingAnalysisSettings settings);
}

// The agent's feeds, looked up locally (in-memory sets; see ThreatFeed).
public sealed class PhishingThreatFeeds : IPhishingThreatLookup
{
    // A list not refreshed for this long is still used, but marked stale in
    // the evidence.
    public static readonly TimeSpan StaleAfter = TimeSpan.FromHours(48);

    public PhishingThreatFeeds(PhishingBlocklistFeed urlhaus, PhishTankFeed phishTank)
    {
        Urlhaus = urlhaus;
        PhishTank = phishTank;
    }

    public PhishingBlocklistFeed Urlhaus { get; }
    public PhishTankFeed PhishTank { get; }

    public IReadOnlyList<ThreatFeedMatch> Match(ParsedUrl url, PhishingAnalysisSettings settings)
    {
        var now = DateTime.UtcNow;
        var matches = new List<ThreatFeedMatch>();
        if (settings.PhishTankEnabled && PhishTank.ContainsUrlKey(url.MatchKey))
        {
            matches.Add(new ThreatFeedMatch(PhishTankFeed.SourceName, "url", PhishTank.IsStale(StaleAfter, now)));
        }
        if (Urlhaus.ContainsHost(url.Host) || Urlhaus.ContainsHost(url.IdnHost))
        {
            matches.Add(new ThreatFeedMatch(PhishingBlocklistFeed.SourceName, "host", Urlhaus.IsStale(StaleAfter, now)));
        }
        if (settings.PhishTankEnabled && matches.All(m => m.Source != PhishTankFeed.SourceName) && PhishTank.ContainsHost(url.IdnHost))
        {
            matches.Add(new ThreatFeedMatch(PhishTankFeed.SourceName, "host", PhishTank.IsStale(StaleAfter, now)));
        }
        return matches;
    }
}

// A single host predicate (tests, and the legacy PhishingHostClassifier
// entry point) as a feed.
public sealed class HostPredicateThreatLookup : IPhishingThreatLookup
{
    private readonly Func<string, bool> _isKnownBad;
    private readonly string _source;

    public HostPredicateThreatLookup(Func<string, bool> isKnownBad, string source = PhishingBlocklistFeed.SourceName)
    {
        _isKnownBad = isKnownBad;
        _source = source;
    }

    public IReadOnlyList<ThreatFeedMatch> Match(ParsedUrl url, PhishingAnalysisSettings settings) =>
        _isKnownBad(url.Host) || (url.IdnHost != url.Host && _isKnownBad(url.IdnHost))
            ? new[] { new ThreatFeedMatch(_source, "host", Stale: false) }
            : Array.Empty<ThreatFeedMatch>();
}

public static class PhishingRiskBands
{
    public const string Low = "low";           //  0-24
    public const string Medium = "medium";     // 25-49
    public const string High = "high";         // 50-74
    public const string Critical = "critical"; // 75-100

    public static string For(int risk) => risk switch
    {
        >= 75 => Critical,
        >= 50 => High,
        >= 25 => Medium,
        _ => Low,
    };
}

public sealed record PhishingAnalysis(
    ParsedUrl Url,
    PhishingUrlFeatures Features,
    bool IsDetection,
    PhishingUrlMatchType? MatchType,
    string? BlocklistSource,
    string? MatchedBrand,
    double Confidence,
    int RiskScore,
    string RiskBand,
    double? MlScore,
    string? ModelVersion,
    string MlStatus,
    IReadOnlyList<PhishingEvidence> Evidence,
    string Notes,
    bool IsSuspicious = false);

public sealed class PhishingAnalyzer
{
    public const int MaxEvidence = 16;
    public const int MaxEvidenceDetail = 120;

    private readonly IPhishingThreatLookup _feeds;
    private readonly Func<PhishingMlModel> _model;

    // model is resolved lazily (and only once by the caller's Lazy) so a
    // missing/corrupt file costs nothing until the first analysis and never
    // throws.
    public PhishingAnalyzer(IPhishingThreatLookup feeds, Func<PhishingMlModel> model)
    {
        _feeds = feeds;
        _model = model;
    }

    // Evidence strengths for the confidence combination (see ComputeConfidence).
    internal const double FeedPhishTankUrl = 0.99;
    internal const double FeedUrlhausHost = 0.97;
    internal const double FeedPhishTankHost = 0.95;
    internal const double StaleFeedFactor = 0.9;
    internal const double TyposquatDistance1 = 0.80;
    internal const double TyposquatDistance2 = 0.65;
    internal const double BrandKeywordRule = 0.70;
    internal const double MlMaxStrength = 0.90;
    internal const double LowMlDamping = 0.85;

    // The classifier's normal decision point (92% precision, 86% recall on
    // the test set; docs/performance/phishing-evaluation.md).
    internal const double SuspiciousMlThreshold = 0.5;
    internal const int SuspiciousMaxRisk = 24; // top of the low band

    public PhishingAnalysis Analyze(ParsedUrl url, PhishingAnalysisSettings settings, int priorDetections = 0)
    {
        var evidence = new List<PhishingEvidence>();
        var features = PhishingFeatureExtractor.Extract(url);

        // --- rules (preserved exactly: any one of them is a detection) ---
        var feedMatches = _feeds.Match(url, settings);
        foreach (var m in feedMatches)
        {
            var strength = (m.Source, m.Kind) switch
            {
                (PhishTankFeed.SourceName, "url") => FeedPhishTankUrl,
                (PhishTankFeed.SourceName, _) => FeedPhishTankHost,
                _ => FeedUrlhausHost,
            } * (m.Stale ? StaleFeedFactor : 1);
            evidence.Add(new PhishingEvidence($"threat_feed:{m.Source}", strength,
                $"{(m.Kind == "url" ? "URL" : "host")} listed{(m.Stale ? " (list is stale)" : "")}"));
        }

        var typosquat = TyposquatHeuristic.Check(url.Host);
        if (typosquat.IsMatch)
        {
            var nearMiss = typosquat.Reason!.Contains("edit(s) away", StringComparison.Ordinal);
            var distance = nearMiss ? PhishingFeatureExtractor.Levenshtein(Registrable(url.Host), typosquat.MatchedBrand!, 3) : 0;
            evidence.Add(nearMiss
                ? new PhishingEvidence("typosquat", distance <= 1 ? TyposquatDistance1 : TyposquatDistance2,
                    $"{distance} edit(s) from {typosquat.MatchedBrand}")
                : new PhishingEvidence("brand_keyword", BrandKeywordRule, $"brand + credential keyword, not {typosquat.MatchedBrand}"));
        }

        // --- ML ---
        var model = settings.MlEnabled ? _model() : null;
        var mlStatus = !settings.MlEnabled ? "disabled" : model!.IsLoaded ? "ok" : $"unavailable:{model.Status}";
        PhishingMlPrediction? prediction = null;
        if (model is { IsLoaded: true } && !url.IsPrivateOrLocal)
        {
            prediction = model.Predict(features);
            if (prediction is { Probability: >= 0.5 } p)
            {
                var top = string.Join(", ", p.TopContributions.Select(t => t.Feature));
                evidence.Add(new PhishingEvidence("ml_score", Math.Round(MlMaxStrength * (p.Probability - 0.5) / 0.5, 4),
                    $"p={p.Probability:0.###}{(top.Length > 0 ? $"; top features: {top}" : "")}"));
            }
        }

        // --- lexical indicators (shape the scores; never a detection alone) ---
        if (!url.IsPrivateOrLocal)
        {
            AddLexicalEvidence(features, url, evidence);
        }

        var isRule = feedMatches.Count > 0 || typosquat.IsMatch;
        var officialHost = PhishingFeatureExtractor.IsOfficialBrandHost(url.IdnHost);
        var mlEligible = !isRule && prediction is not null && !officialHost;
        var mlOnly = mlEligible && prediction!.Probability >= model!.MlOnlyThreshold;
        var mlSuspicious = mlEligible && !mlOnly && prediction!.Probability >= SuspiciousMlThreshold
                           && HasConcreteSign(evidence, url);

        var confidence = ComputeConfidence(evidence, prediction?.Probability, feedMatches.Count > 0);
        var risk = ComputeRisk(confidence, features, feedMatches.Count > 0, typosquat.IsMatch, priorDetections);
        if (mlSuspicious) risk = Math.Min(risk, SuspiciousMaxRisk);
        var band = PhishingRiskBands.For(risk);

        PhishingUrlMatchType? matchType = null;
        string? source = null, brand = null;
        if (feedMatches.Count > 0)
        {
            matchType = PhishingUrlMatchType.Blocklist;
            source = feedMatches[0].Source;
        }
        else if (typosquat.IsMatch)
        {
            matchType = PhishingUrlMatchType.Typosquat;
            brand = typosquat.MatchedBrand;
        }
        else if (mlOnly || mlSuspicious)
        {
            matchType = mlOnly ? PhishingUrlMatchType.Ml : PhishingUrlMatchType.MlSuspicious;
            brand = features.BrandMentioned is not null && !features.IsOfficialBrandDomain ? features.BrandMentioned : null;
        }

        var reported = matchType is not null && confidence >= settings.MinConfidence;
        var isSuspicious = reported && mlSuspicious;
        var isDetection = reported && !mlSuspicious;
        var notes = BuildNotes(url, matchType, source, brand, typosquat, feedMatches, confidence, risk, band, prediction);

        return new PhishingAnalysis(
            url, features, isDetection, matchType, source, brand, confidence, risk, band,
            prediction?.Probability, model?.ModelVersion, mlStatus,
            evidence.OrderByDescending(e => e.Weight).ThenBy(e => e.Code, StringComparer.Ordinal).Take(MaxEvidence)
                .Select(e => e with { Detail = Cap(e.Detail) }).ToList(),
            notes, isSuspicious);
    }

    // Lexical signs that are rare on ordinary sites. Keywords in the path
    // (/login) are normal, so only a credential word in the host counts.
    private static readonly HashSet<string> ConcreteSigns = new(StringComparer.Ordinal)
    {
        "ip_host", "punycode_host", "userinfo_in_url", "suspicious_tld", "deep_subdomain", "encoded_characters",
        "non_standard_port", "executable_download", "double_extension", "brand_impersonation", "shared_hosting",
    };

    private static bool HasConcreteSign(List<PhishingEvidence> evidence, ParsedUrl url) =>
        evidence.Any(e => ConcreteSigns.Contains(e.Code))
        || PhishingFeatureExtractor.CredentialKeywords.Any(k => url.Host.Contains(k, StringComparison.Ordinal));

    private static void AddLexicalEvidence(PhishingUrlFeatures f, ParsedUrl url, List<PhishingEvidence> evidence)
    {
        void Add(bool when, string code, double weight, string? detail = null)
        {
            if (when) evidence.Add(new PhishingEvidence(code, weight, detail));
        }

        Add(f.IsIPv4 || f.IsIPv6, "ip_host", 0.25, "host is an IP address");
        Add(f.IsPunycode && !f.IsOfficialBrandDomain, "punycode_host", 0.20, url.IdnHost);
        Add(f.HasUserInfo, "userinfo_in_url", 0.35, "credentials/@ before the host");
        Add(!f.HasUserInfo && f.AtSymbolCount > 0, "at_symbol", 0.10);
        Add(f.SuspiciousTld, "suspicious_tld", 0.12, "." + f.Tld);
        Add(f.SubdomainDepth >= 4, "deep_subdomain", 0.10, $"{f.SubdomainDepth} subdomain levels");
        Add(f.HostEntropy >= 4.0, "high_entropy_host", 0.08, $"entropy {f.HostEntropy:0.00}");
        Add(f.UrlLength >= 150, "long_url", 0.05, $"{f.UrlLength} chars");
        Add(f.EncodedHostOrPath, "encoded_characters", 0.15);
        Add(f.NonStandardPort, "non_standard_port", 0.10, $"port {url.Port}");
        Add(f.RedirectParameter, "redirect_parameter", 0.10);
        Add(f.ExecutableDownload, "executable_download", 0.15);
        Add(f.SuspiciousExtension, "double_extension", 0.30);
        Add(f.IsShortener, "url_shortener", 0.05, f.RegistrableDomain);
        Add(f.BrandMentioned is not null && !f.IsOfficialBrandDomain, "brand_impersonation", 0.30, f.BrandMentioned);
        Add(f.CredentialKeywordCount > 0 && !f.IsOfficialBrandDomain, "credential_keywords", 0.08,
            string.Join(",", f.Keywords.Take(5)));
        Add(f.FinancialKeywordCount > 0 && !f.IsOfficialBrandDomain, "financial_keywords", 0.05);
        Add(f.SharedHosting, "shared_hosting", 0.08, f.RegistrableDomain);
    }

    // Noisy-OR over independent evidence: confidence = 1 - prod(1 - s_i).
    // A threat-feed listing alone gives ~0.97-0.99; several moderate
    // indicators plus a high ML score climb towards 0.9; one weak lexical
    // indicator stays low. A clearly benign ML verdict (p < 0.1) without a
    // feed listing damps the result by LowMlDamping -- disagreement between
    // the model and a heuristic is real doubt. Bounded to [0, 0.99], 2
    // decimals.
    internal static double ComputeConfidence(IReadOnlyList<PhishingEvidence> evidence, double? mlProbability, bool feedListed)
    {
        var notPhishing = 1.0;
        foreach (var e in evidence)
        {
            notPhishing *= 1 - Math.Clamp(e.Weight, 0, 0.999);
        }
        var c = 1 - notPhishing;
        if (!feedListed && mlProbability is < 0.1)
        {
            c *= LowMlDamping;
        }
        return Math.Round(Math.Clamp(c, 0, 0.99), 2);
    }

    // How dangerous the detection is (0-100), separate from how sure we are.
    //   base               confidence x 70
    //   + 15               confirmed by a threat feed
    //   + 10               credential harvesting (credential keywords, brand
    //                      impersonation, or a typosquat)
    //   +  8               financial (payment/bank/wallet terms or a bank /
    //                      payment brand)
    //   + 10               executable download or double extension
    //   +  5               the same site was already detected this session
    // Capped at 100, and at 49 (medium) while confidence is below 0.5, so a
    // low-confidence result can never be high or critical.
    internal static int ComputeRisk(double confidence, PhishingUrlFeatures f, bool feedListed, bool typosquat, int priorDetections)
    {
        var notOfficial = !f.IsOfficialBrandDomain;
        return ComputeRisk(
            confidence,
            feedListed,
            credentialHarvesting: typosquat || (notOfficial && (f.CredentialKeywordCount > 0 || f.BrandMentioned is not null)),
            financial: notOfficial && (f.FinancialKeywordCount > 0 || IsFinancialBrand(f.BrandMentioned)),
            download: f.ExecutableDownload || f.SuspiciousExtension,
            repeat: priorDetections > 0);
    }

    // The one risk formula (URL and email analysis both use it).
    internal static int ComputeRisk(double confidence, bool feedListed, bool credentialHarvesting, bool financial, bool download, bool repeat)
    {
        var risk = confidence * 70;
        if (feedListed) risk += 15;
        if (credentialHarvesting) risk += 10;
        if (financial) risk += 8;
        if (download) risk += 10;
        if (repeat) risk += 5;
        var cap = confidence < 0.5 ? 49 : 100;
        return (int)Math.Round(Math.Clamp(risk, 0, cap));
    }

    internal static bool IsFinancialBrand(string? brand) => brand is "paypal" or "chase" or "wellsfargo"
        or "bankofamerica" or "citibank" or "hsbc" or "barclays" or "coinbase" or "binance" or "meezan"
        or "easypaisa" or "jazzcash" or "hbl" or "ubl" or "metamask";

    private static string BuildNotes(ParsedUrl url, PhishingUrlMatchType? type, string? source, string? brand,
        TyposquatHeuristic.TyposquatResult typosquat, IReadOnlyList<ThreatFeedMatch> feeds,
        double confidence, int risk, string band, PhishingMlPrediction? prediction)
    {
        var why = type switch
        {
            PhishingUrlMatchType.Blocklist => $"Host '{url.Host}' matches the {source} live blocklist" +
                                              (feeds.Count > 1 ? $" (also: {string.Join(", ", feeds.Skip(1).Select(f => f.Source))})" : "") + ".",
            PhishingUrlMatchType.Typosquat => typosquat.Reason!,
            PhishingUrlMatchType.Ml => $"Phishing classifier score {prediction!.Probability:0.###} for '{url.Host}'" +
                                       (brand is not null ? $" (mentions '{brand}' off its own domain)" : "") + ".",
            PhishingUrlMatchType.MlSuspicious => $"Suspicious, not confirmed: phishing classifier score {prediction!.Probability:0.###} for '{url.Host}'" +
                                                 (brand is not null ? $" (mentions '{brand}' off its own domain)" : "") + ".",
            _ => $"No detection for '{url.Host}'.",
        };
        return $"{why} Confidence {confidence:0.00}, risk {risk} ({band}).";
    }

    private static string? Cap(string? s) =>
        s is null || s.Length <= MaxEvidenceDetail ? s : s[..(MaxEvidenceDetail - 1)] + "…";

    private static string Registrable(string host)
    {
        var labels = host.Split('.');
        return labels.Length <= 2 ? host : string.Join('.', labels[^2..]);
    }
}
