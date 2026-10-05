namespace EndpointDlp.Agent.Services;

// The "real, maintained, updatable" reputation source PhishingUrlDetector
// checks a navigated host against -- abuse.ch's URLhaus text_online feed
// (https://urlhaus.abuse.ch/downloads/text_online/), a free, no-API-key,
// continuously-updated plaintext list of currently active malicious URLs
// (malware distribution and phishing infrastructure). One URL per line;
// this class fetches it, extracts each line's host, and keeps the
// resulting set in memory -- refreshed periodically (see
// AgentOptions.PhishingBlocklistRefreshIntervalSeconds), never baked into
// the repo as a static snapshot.
//
// Host-level matching, not exact-URL matching: URLhaus entries are
// specific malicious URLs (often throwaway domains or a specific path on
// compromised infrastructure), but the host itself is the more durable,
// reusable signal for "is this destination bad" -- a browser navigating
// to ANY page on a listed malicious host is worth flagging, not just the
// exact URLhaus-listed path. This is a real tradeoff, stated plainly: a
// large shared host that happens to have one malicious URL listed on it
// would over-match every other page on that host too. In practice
// URLhaus's own entries are overwhelmingly single-purpose
// domains/raw IPs, not large shared hosting -- but this is a heuristic
// choice, not a guarantee, and is documented as such in the root README.
//
// Fails soft: if the feed can't be fetched (no network, abuse.ch down),
// this keeps serving whatever it last successfully loaded (empty set if
// it has never succeeded yet) rather than throwing and taking
// PhishingUrlDetector's whole tick down with it.
//
// Now one ThreatFeed among others (see ThreatFeed for the shared download
// cap, validation, on-disk cache and fail-soft refresh). Hosts that are
// private/local addresses are rejected as poisoned entries.
public class PhishingBlocklistFeed : ThreatFeed
{
    public const string DefaultFeedUrl = "https://urlhaus.abuse.ch/downloads/text_online/";
    public const string SourceName = "urlhaus";

    public PhishingBlocklistFeed(ILogger<PhishingBlocklistFeed> logger, IHttpClientFactory httpClientFactory)
        : this(logger, CreateClient(httpClientFactory), DefaultCacheDirectory)
    {
    }

    internal PhishingBlocklistFeed(ILogger logger, HttpClient http, string? cacheDirectory)
        : base(SourceName, logger, http, cacheDirectory)
    {
    }

    private static HttpClient CreateClient(IHttpClientFactory factory)
    {
        var client = factory.CreateClient(nameof(PhishingBlocklistFeed));
        client.Timeout = TimeSpan.FromSeconds(30);
        return client;
    }

    public bool IsKnownBad(string host) => ContainsHost(host);

    // URLhaus's text_online format: one URL per line, blank lines, and a
    // leading '#'-prefixed comment header to skip. LineCount counts every
    // non-comment, non-blank line, parseable or not.
    public static (HashSet<string> Hosts, int LineCount) ParseHosts(string feedText)
    {
        var parsed = UrlhausFeedParser.Parse(feedText);
        return (parsed.Hosts, parsed.Lines);
    }

    protected override FeedEntries Parse(string feedText) => UrlhausFeedParser.Parse(feedText);
}
