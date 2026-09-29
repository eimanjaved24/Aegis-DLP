using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

public sealed record PhishingHostVerdict(
    string Host,
    PhishingUrlMatchType MatchType,
    string? BlocklistSource,
    string? MatchedBrand,
    string Reason);

// Runs a host from free text (FreeTextUrlExtractor) through the same two
// checks, in the same order, that PhishingUrlDetector applies to a
// browser's address bar: the live blocklist first, then the typosquat
// heuristic. No new rules and no new data source -- a host is only ever
// flagged here if the browser pipeline would flag it too.
//
// isKnownBad is PhishingBlocklistFeed.IsKnownBad in production; taken as a
// delegate so the caller owns the feed instance (and its refresh) and so
// tests don't need a network fetch.
public static class PhishingHostClassifier
{
    public static PhishingHostVerdict? Classify(ExtractedUrlHost host, Func<string, bool> isKnownBad)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(isKnownBad);

        // The feed stores hosts as Uri.Host produced them; an
        // internationalized host may be listed in either spelling.
        if (isKnownBad(host.Host) || (host.IdnHost != host.Host && isKnownBad(host.IdnHost)))
        {
            return new PhishingHostVerdict(
                host.Host,
                PhishingUrlMatchType.Blocklist,
                PhishingBlocklistFeed.SourceName,
                MatchedBrand: null,
                $"Host '{host.Host}' matches the {PhishingBlocklistFeed.SourceName} live blocklist.");
        }

        var typosquat = TyposquatHeuristic.Check(host.Host);
        if (typosquat.IsMatch)
        {
            return new PhishingHostVerdict(
                host.Host,
                PhishingUrlMatchType.Typosquat,
                BlocklistSource: null,
                typosquat.MatchedBrand,
                typosquat.Reason!);
        }

        return null;
    }
}
