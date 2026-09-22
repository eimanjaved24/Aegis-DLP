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
public class PhishingBlocklistFeed
{
    public const string DefaultFeedUrl = "https://urlhaus.abuse.ch/downloads/text_online/";
    public const string SourceName = "urlhaus";

    private readonly ILogger<PhishingBlocklistFeed> _logger;
    private readonly HttpClient _http;

    // Swapped atomically on each successful refresh -- readers (IsKnownBad)
    // never see a partially-populated set, and never need their own lock
    // since a reference read/write is already atomic in .NET.
    private volatile HashSet<string> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _lastSuccessfulRefreshUtc = DateTime.MinValue;
    private DateTime _lastAttemptUtc = DateTime.MinValue;

    public PhishingBlocklistFeed(ILogger<PhishingBlocklistFeed> logger, IHttpClientFactory httpClientFactory)
    {
        _logger = logger;
        _http = httpClientFactory.CreateClient(nameof(PhishingBlocklistFeed));
        _http.Timeout = TimeSpan.FromSeconds(30);
    }

    public bool HasEverLoaded => _lastSuccessfulRefreshUtc != DateTime.MinValue;
    public int HostCount => _hosts.Count;
    public DateTime LastSuccessfulRefreshUtc => _lastSuccessfulRefreshUtc;

    public bool IsKnownBad(string host) => _hosts.Contains(host);

    // Fetches and parses the feed, replacing the in-memory set only on
    // full success -- a failed or partial fetch leaves the previous set
    // (if any) untouched rather than clearing real data over a transient
    // network hiccup. Safe to call concurrently/repeatedly; PhishingUrlDetector
    // calls this on its own timer and awaits it, so in practice there is
    // only ever one refresh in flight at a time, but nothing here assumes
    // that.
    public async Task RefreshAsync(string feedUrl, CancellationToken ct)
    {
        _lastAttemptUtc = DateTime.UtcNow;
        try
        {
            using var response = await _http.GetAsync(feedUrl, ct);
            response.EnsureSuccessStatusCode();
            var text = await response.Content.ReadAsStringAsync(ct);

            var (hosts, lineCount) = ParseHosts(text);

            if (hosts.Count == 0)
            {
                _logger.LogWarning(
                    "[PHISHING] Blocklist refresh from {Url} parsed {Lines} line(s) but extracted zero hosts -- keeping the previous set ({PreviousCount} hosts) rather than replacing it with an empty one.",
                    feedUrl, lineCount, _hosts.Count);
                return;
            }

            _hosts = hosts;
            _lastSuccessfulRefreshUtc = DateTime.UtcNow;
            _logger.LogInformation(
                "[PHISHING] Blocklist refreshed from {Url}: {Lines} line(s), {Hosts} distinct host(s).",
                feedUrl, lineCount, hosts.Count);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "[PHISHING] Blocklist refresh from {Url} failed -- still serving the last successfully loaded set ({Count} hosts, last refreshed {LastRefresh}).",
                feedUrl, _hosts.Count, _lastSuccessfulRefreshUtc == DateTime.MinValue ? "never" : _lastSuccessfulRefreshUtc.ToString("O"));
        }
    }

    // Pure parsing logic, split out from RefreshAsync so it's testable
    // without a real network call (see EndpointDlp.Agent.Tests).
    // URLhaus's text_online format: one URL per line, blank lines, and a
    // leading '#'-prefixed comment header to skip.
    public static (HashSet<string> Hosts, int LineCount) ParseHosts(string feedText)
    {
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var lineCount = 0;

        foreach (var rawLine in feedText.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            lineCount++;
            if (Uri.TryCreate(line, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
            {
                hosts.Add(uri.Host);
            }
        }

        return (hosts, lineCount);
    }
}
