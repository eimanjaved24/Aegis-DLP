using System.Globalization;
using System.Text;

namespace EndpointDlp.Agent.Services;

// A downloadable threat-intelligence list (URLhaus, PhishTank, ...), kept
// in memory for lookups and cached on disk so the agent has a list after a
// restart before (or without) any network access. Every lookup is a local
// set lookup: no browser navigation ever waits on, or triggers, a download.
//
// Shared behaviour (each concrete feed only says how to parse its format):
//   * Download size-capped (MaxDownloadBytes) and entry-capped (MaxEntries)
//     -- a hostile or broken feed can't exhaust memory.
//   * Every entry is re-validated by the concrete parser (a real http(s)
//     URL / DNS host); garbage lines are counted and skipped.
//   * The in-memory set is replaced atomically, and only on a successful,
//     non-empty parse: a failed or empty refresh keeps serving the previous
//     set (fail-soft), never an empty one.
//   * The cache file is written to a temp file and moved into place, so a
//     crash mid-write never leaves a half-written cache; a cache that fails
//     validation on load is ignored, not trusted.
//   * IsStale(...) reports a list that hasn't refreshed for too long; the
//     analyzer still uses it but says so in the evidence.
public abstract class ThreatFeed
{
    public const long MaxDownloadBytes = 64L * 1024 * 1024;
    public const int MaxEntries = 2_000_000;
    private const string CacheHeader = "# aegis-threat-feed v1";

    private readonly ILogger _logger;
    private readonly HttpClient _http;
    private readonly string? _cacheDirectory;

    private volatile FeedSnapshot _snapshot = FeedSnapshot.Empty;

    public sealed record FeedEntries(HashSet<string> Hosts, HashSet<string> UrlKeys, int Lines, int Rejected);

    private sealed record FeedSnapshot(HashSet<string> Hosts, HashSet<string> UrlKeys, DateTime FetchedUtc)
    {
        public static readonly FeedSnapshot Empty = new(new(StringComparer.Ordinal), new(StringComparer.Ordinal), DateTime.MinValue);
    }

    protected ThreatFeed(string name, ILogger logger, HttpClient http, string? cacheDirectory)
    {
        Name = name;
        _logger = logger;
        _http = http;
        _cacheDirectory = cacheDirectory;
        LoadCache();
    }

    public static string DefaultCacheDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP", "threat-feeds");

    public string Name { get; }
    public bool HasEverLoaded => _snapshot.FetchedUtc != DateTime.MinValue;
    public int HostCount => _snapshot.Hosts.Count;
    public int UrlCount => _snapshot.UrlKeys.Count;
    public DateTime LastSuccessfulRefreshUtc => _snapshot.FetchedUtc;
    public DateTime LastAttemptUtc { get; private set; } = DateTime.MinValue;

    public bool IsStale(TimeSpan staleAfter, DateTime nowUtc) => !HasEverLoaded || nowUtc - LastSuccessfulRefreshUtc > staleAfter;

    public bool ContainsHost(string host) => host.Length > 0 && _snapshot.Hosts.Contains(host.ToLowerInvariant());

    public bool ContainsUrlKey(string key) => key.Length > 0 && _snapshot.UrlKeys.Contains(key);

    private string? CachePath => _cacheDirectory is null ? null : Path.Combine(_cacheDirectory, Name + ".cache");

    protected abstract FeedEntries Parse(string feedText);

    public async Task RefreshAsync(string feedUrl, CancellationToken ct)
    {
        LastAttemptUtc = DateTime.UtcNow;
        try
        {
            var text = await DownloadAsync(feedUrl, ct);
            var parsed = Parse(text);
            if (parsed.Hosts.Count + parsed.UrlKeys.Count == 0)
            {
                _logger.LogWarning(
                    "[PHISHING] {Feed} refresh parsed {Lines} line(s) but no usable entries -- keeping the previous list ({Hosts} hosts, {Urls} URLs).",
                    Name, parsed.Lines, HostCount, UrlCount);
                return;
            }

            var snapshot = new FeedSnapshot(parsed.Hosts, parsed.UrlKeys, DateTime.UtcNow);
            _snapshot = snapshot;
            SaveCache(snapshot);
            _logger.LogInformation(
                "[PHISHING] {Feed} refreshed: {Lines} line(s), {Hosts} host(s), {Urls} URL(s), {Rejected} rejected.",
                Name, parsed.Lines, parsed.Hosts.Count, parsed.UrlKeys.Count, parsed.Rejected);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Feed URLs can carry an API key (PhishTank) -- never logged.
            _logger.LogWarning(
                "[PHISHING] {Feed} refresh failed ({Error}) -- still serving the last list ({Hosts} hosts, {Urls} URLs, last refreshed {LastRefresh}).",
                Name, ex.GetType().Name, HostCount, UrlCount,
                HasEverLoaded ? LastSuccessfulRefreshUtc.ToString("O") : "never");
        }
    }

    private async Task<string> DownloadAsync(string url, CancellationToken ct)
    {
        using var response = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength is > MaxDownloadBytes)
        {
            throw new InvalidDataException("Feed is larger than the download cap.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > MaxDownloadBytes)
            {
                throw new InvalidDataException("Feed is larger than the download cap.");
            }
            buffer.Write(chunk, 0, read);
        }
        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    // Shared host normalization/validation for parsers: lowercase, no
    // trailing dot, a plausible DNS name or IP literal, never a private or
    // local address (an entry like "localhost" or "192.168.1.1" in a public
    // feed is poisoned or broken, and would flag the user's own network).
    public static string? NormalizeFeedHost(Uri uri)
    {
        if (uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6))
        {
            return null;
        }
        string host;
        try
        {
            host = (uri.HostNameType == UriHostNameType.Dns ? uri.IdnHost : uri.Host).Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        }
        catch (Exception ex) when (ex is InvalidOperationException or UriFormatException or ArgumentException)
        {
            return null;
        }
        if (host.Length == 0 || host.Length > PhishingUrlParser.MaxHostLength)
        {
            return null;
        }
        var kind = uri.HostNameType switch
        {
            UriHostNameType.IPv4 => UrlHostKind.IPv4,
            UriHostNameType.IPv6 => UrlHostKind.IPv6,
            _ => UrlHostKind.Dns,
        };
        if (kind == UrlHostKind.Dns && !host.Contains('.'))
        {
            return null;
        }
        return PhishingUrlParser.IsPrivateOrLocal(host, kind) ? null : host;
    }

    private void LoadCache()
    {
        var path = CachePath;
        if (path is null || !File.Exists(path))
        {
            return;
        }
        try
        {
            if (new FileInfo(path).Length > MaxDownloadBytes)
            {
                return;
            }
            var lines = File.ReadAllLines(path, Encoding.UTF8);
            if (lines.Length == 0 || !lines[0].StartsWith(CacheHeader + " ", StringComparison.Ordinal))
            {
                return;
            }
            var fetched = DateTime.MinValue;
            foreach (var part in lines[0].Split(' '))
            {
                if (part.StartsWith("fetched=", StringComparison.Ordinal))
                {
                    DateTime.TryParse(part["fetched=".Length..], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out fetched);
                }
            }
            var hosts = new HashSet<string>(StringComparer.Ordinal);
            var urls = new HashSet<string>(StringComparer.Ordinal);
            foreach (var line in lines.Skip(1))
            {
                if (hosts.Count + urls.Count >= MaxEntries) break;
                if (line.Length < 3 || line.Length > PhishingUrlParser.MaxUrlLength) continue;
                var value = line[2..];
                if (line.StartsWith("h ", StringComparison.Ordinal) && value.Length <= PhishingUrlParser.MaxHostLength && !value.Contains(' '))
                {
                    hosts.Add(value);
                }
                else if (line.StartsWith("u ", StringComparison.Ordinal) && !value.Contains(' '))
                {
                    urls.Add(value);
                }
            }
            if (fetched == DateTime.MinValue || hosts.Count + urls.Count == 0)
            {
                return;
            }
            _snapshot = new FeedSnapshot(hosts, urls, fetched.ToUniversalTime());
            _logger.LogInformation("[PHISHING] {Feed}: loaded cached list from {Fetched:O} ({Hosts} hosts, {Urls} URLs).",
                Name, _snapshot.FetchedUtc, hosts.Count, urls.Count);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DecoderFallbackException)
        {
            _logger.LogWarning("[PHISHING] {Feed}: cached list could not be read ({Error}); waiting for a download.", Name, ex.GetType().Name);
        }
    }

    private void SaveCache(FeedSnapshot snapshot)
    {
        var path = CachePath;
        if (path is null)
        {
            return;
        }
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var tmp = path + ".tmp";
            using (var writer = new StreamWriter(tmp, false, new UTF8Encoding(false)))
            {
                writer.Write($"{CacheHeader} source={Name} fetched={snapshot.FetchedUtc:O}\n");
                foreach (var h in snapshot.Hosts.OrderBy(h => h, StringComparer.Ordinal)) writer.Write($"h {h}\n");
                foreach (var u in snapshot.UrlKeys.OrderBy(u => u, StringComparer.Ordinal)) writer.Write($"u {u}\n");
            }
            File.Move(tmp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning("[PHISHING] {Feed}: could not write the cached list ({Error}); the in-memory list is still in use.", Name, ex.GetType().Name);
        }
    }
}

// abuse.ch URLhaus "text_online": one URL per line, '#' comments.
// Host-level matching (see PhishingBlocklistFeed).
public sealed class UrlhausFeedParser
{
    public static ThreatFeed.FeedEntries Parse(string feedText)
    {
        var hosts = new HashSet<string>(StringComparer.Ordinal);
        int lines = 0, rejected = 0;
        foreach (var rawLine in feedText.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            lines++;
            if (hosts.Count >= ThreatFeed.MaxEntries) break;
            if (line.Length <= PhishingUrlParser.MaxUrlLength
                && Uri.TryCreate(line, UriKind.Absolute, out var uri)
                && uri.Scheme is "http" or "https"
                && FeedHost(uri) is { } host)
            {
                hosts.Add(host);
            }
            else
            {
                rejected++;
            }
        }
        return new ThreatFeed.FeedEntries(hosts, new HashSet<string>(StringComparer.Ordinal), lines, rejected);
    }

    private static string? FeedHost(Uri uri) => ThreatFeed.NormalizeFeedHost(uri);
}

// PhishTank "online-valid" CSV: phish_id,url,phish_detail_url,
// submission_time,verified,verification_time,online,target. Only rows that
// are verified AND online count.
//
// Matching is per URL (host + path + query, the ParsedUrl.MatchKey form)
// always, and per host only when the host belongs to the attacker: phishing
// pages on shared platforms (sites.google.com, *.github.io, weebly, Firebase
// ...) or on big brands' own domains (forms on docs.google.com, files on
// dropbox.com) are matched by exact URL only -- host-level matching there
// would flag every legitimate page on that platform.
public static class PhishTankFeedParser
{
    public static ThreatFeed.FeedEntries Parse(string csvText)
    {
        var hosts = new HashSet<string>(StringComparer.Ordinal);
        var urls = new HashSet<string>(StringComparer.Ordinal);
        int lines = 0, rejected = 0;
        int urlCol = -1, verifiedCol = -1, onlineCol = -1;

        foreach (var rawLine in csvText.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            if (line.Length == 0)
            {
                continue;
            }
            var fields = SplitCsv(line);
            if (urlCol < 0)
            {
                urlCol = fields.IndexOf("url");
                verifiedCol = fields.IndexOf("verified");
                onlineCol = fields.IndexOf("online");
                if (urlCol < 0)
                {
                    throw new InvalidDataException("PhishTank CSV has no 'url' column.");
                }
                continue;
            }
            lines++;
            if (hosts.Count + urls.Count >= ThreatFeed.MaxEntries) break;
            if (fields.Count <= urlCol
                || (verifiedCol >= 0 && (fields.Count <= verifiedCol || fields[verifiedCol] != "yes"))
                || (onlineCol >= 0 && (fields.Count <= onlineCol || fields[onlineCol] != "yes")))
            {
                rejected++;
                continue;
            }
            var url = PhishingUrlParser.TryParse(fields[urlCol]);
            if (url is null || url.IsPrivateOrLocal || url.Truncated)
            {
                rejected++;
                continue;
            }
            urls.Add(url.MatchKey);
            if (HostLevelMatchIsSafe(url))
            {
                hosts.Add(url.IdnHost);
            }
        }
        return new ThreatFeed.FeedEntries(hosts, urls, lines, rejected);
    }

    // Big platforms whose subdomains/paths host other people's content.
    private static readonly HashSet<string> SharedContentDomains = new(StringComparer.Ordinal)
    {
        "google.com", "googleusercontent.com", "microsoft.com", "live.com", "office.com", "sharepoint.com",
        "dropbox.com", "box.com", "github.com", "gitlab.com", "notion.site", "notion.so", "canva.com",
        "wix.com", "linktr.ee", "forms.gle", "telegra.ph", "medium.com", "amazonaws.com", "cloudfront.net",
        "azureedge.net", "appdomain.cloud", "jotform.com", "typeform.com", "surveymonkey.com", "hubspot.com",
        "mailchimp.com", "zendesk.com", "adobe.com", "acrobat.com", "docusign.net", "ipfs.io", "pinata.cloud",
    };

    internal static bool HostLevelMatchIsSafe(ParsedUrl url)
    {
        if (url.IsSharedHostingDomain || SharedContentDomains.Contains(url.RegistrableDomain))
        {
            return false;
        }
        foreach (var domains in PhishingFeatureExtractor.Brands.Values)
        {
            if (domains.Any(d => url.IdnHost == d || url.IdnHost.EndsWith("." + d, StringComparison.Ordinal)))
            {
                return false;
            }
        }
        return true;
    }

    internal static List<string> SplitCsv(string line)
    {
        var fields = new List<string>();
        var sb = new StringBuilder();
        var quoted = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else sb.Append(c);
            }
            else if (c == '"') quoted = true;
            else if (c == ',') { fields.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        fields.Add(sb.ToString());
        return fields;
    }
}

public sealed class PhishTankFeed : ThreatFeed
{
    public const string SourceName = "phishtank";
    // Keyless public download (rate-limited per IP by PhishTank). With an
    // application key, KeyedFeedUrl is used instead -- see AgentOptions.
    public const string DefaultFeedUrl = "https://data.phishtank.com/data/online-valid.csv";
    public const string KeyedFeedUrlFormat = "https://data.phishtank.com/data/{0}/online-valid.csv";

    public PhishTankFeed(ILogger<PhishTankFeed> logger, IHttpClientFactory httpClientFactory)
        : this(logger, CreateClient(httpClientFactory), DefaultCacheDirectory)
    {
    }

    internal PhishTankFeed(ILogger logger, HttpClient http, string? cacheDirectory)
        : base(SourceName, logger, http, cacheDirectory)
    {
    }

    private static HttpClient CreateClient(IHttpClientFactory factory)
    {
        var client = factory.CreateClient(nameof(PhishTankFeed));
        client.Timeout = TimeSpan.FromSeconds(120);
        client.DefaultRequestHeaders.UserAgent.ParseAdd("EndpointDLP-Agent/1.0 (phishing-detection)");
        return client;
    }

    // Builds the download URL from the configured options without ever
    // putting the key anywhere else (logs never contain the URL).
    public static string FeedUrlFor(string? configuredUrl, string? appKey)
    {
        if (!string.IsNullOrWhiteSpace(configuredUrl))
        {
            return configuredUrl;
        }
        var key = appKey?.Trim();
        return string.IsNullOrEmpty(key) || !key.All(char.IsAsciiLetterOrDigit)
            ? DefaultFeedUrl
            : string.Format(CultureInfo.InvariantCulture, KeyedFeedUrlFormat, key);
    }

    protected override FeedEntries Parse(string feedText) => PhishTankFeedParser.Parse(feedText);
}
