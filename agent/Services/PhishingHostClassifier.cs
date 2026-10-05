using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

public sealed record PhishingHostVerdict(
    string Host,
    PhishingUrlMatchType MatchType,
    string? BlocklistSource,
    string? MatchedBrand,
    string Reason,
    double? Confidence = null,
    int? RiskScore = null,
    PhishingAnalysis? Analysis = null);

// URLs found in free text (FreeTextUrlExtractor: clipboard, OCR output) go
// through the same PhishingAnalyzer as the browser's address bar -- same
// feeds, same typosquat rules, same features, same model, same scores. This
// class only adapts an extracted URL to it and keeps the host-only shape
// findings are reported in.
public static class PhishingHostClassifier
{
    // A single host predicate as the only feed (tests, legacy callers), with
    // the shipped model and default settings.
    public static PhishingHostVerdict? Classify(ExtractedUrlHost host, Func<string, bool> isKnownBad)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(isKnownBad);
        return Classify(host, new PhishingAnalyzer(new HostPredicateThreatLookup(isKnownBad), PhishingMlModel.Shared),
            PhishingAnalysisSettings.Default);
    }

    public static PhishingHostVerdict? Classify(ExtractedUrlHost host, PhishingAnalyzer analyzer, PhishingAnalysisSettings settings)
    {
        ArgumentNullException.ThrowIfNull(host);
        var url = PhishingUrlParser.TryParse(host.Url ?? "http://" + host.Host);
        if (url is null)
        {
            return null;
        }

        var analysis = analyzer.Analyze(url, settings);
        if (!analysis.IsDetection)
        {
            return null;
        }
        return new PhishingHostVerdict(host.Host, analysis.MatchType!.Value, analysis.BlocklistSource, analysis.MatchedBrand,
            analysis.Notes, analysis.Confidence, analysis.RiskScore, analysis);
    }
}
