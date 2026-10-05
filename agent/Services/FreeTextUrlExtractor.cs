using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

// A host found in free text (clipboard, OCR output), normalized the same
// way PhishingBlocklistFeed.ParseHosts normalizes feed entries (Uri.Host),
// plus the punycode form so an internationalized host can be matched in
// either spelling. Only the host is kept: a full URL's path and query
// string often carry tokens, email addresses or other personal data, and
// nothing downstream needs them to decide whether the destination is bad.
// Url is the candidate as found (scheme added for "www."), kept only so the
// phishing analyzer can read its path/query features in memory; it is never
// put on an event (findings carry the host only).
public sealed record ExtractedUrlHost(string Host, string IdnHost, string? Url = null);

public sealed record UrlExtractionResult(IReadOnlyList<ExtractedUrlHost> Hosts, bool Truncated);

// Finds URLs in arbitrary text and reduces them to normalized hosts for the
// existing phishing host checks (PhishingHostClassifier ->
// PhishingBlocklistFeed.IsKnownBad / TyposquatHeuristic.Check). It decides
// nothing itself -- it's an input adapter, not a second detector.
//
// Deliberately conservative about what counts as a URL:
//   * "http://" / "https://" URLs, and "www." hosts (read as http://).
//   * No bare "example.com" matching: in clipboard and OCR text that also
//     matches file names ("report.pdf"), abbreviations and version strings,
//     and every false host is a false phishing candidate.
//   * No other schemes (ftp:, file:, javascript:, data:) -- the feed and
//     heuristic only describe web hosts.
//   * No defanged forms ("hxxp://", "evil[.]com"): those are analysts
//     sharing indicators, not someone about to open a link.
//   * Single-label hosts ("http://intranet") are ignored -- neither check
//     can say anything useful about them.
//   * Bracketed IPv6 literals are not matched (brackets end a candidate).
//   * Hosts longer than a DNS name can be (253 chars) are ignored.
//
// Bounded against hostile or huge input: only the first MaxInputChars are
// examined, at most MaxHosts distinct hosts are returned, a candidate
// longer than MaxCandidateLength is skipped, and the regex has a timeout.
// Any of those limits sets Truncated. Never throws on malformed input.
public static class FreeTextUrlExtractor
{
    public const int MaxInputChars = 200_000;
    public const int MaxHosts = 32;
    public const int MaxCandidateLength = 2048;
    public const int MaxHostLength = 253;

    // Stops at whitespace, quotes, angle brackets and the characters RFC
    // 3986 never allows unescaped in a URL -- the usual delimiters around a
    // URL in prose, markup and OCR output.
    private static readonly Regex CandidatePattern = new(
        @"(?:\bhttps?://|\bwww\.)[^\s<>""'`{}|\\^\[\]]+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    public static UrlExtractionResult Extract(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return new UrlExtractionResult(Array.Empty<ExtractedUrlHost>(), false);
        }

        var truncated = false;
        if (text.Length > MaxInputChars)
        {
            text = text[..MaxInputChars];
            truncated = true;
        }

        var hosts = new List<ExtractedUrlHost>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        try
        {
            for (var m = CandidatePattern.Match(text); m.Success; m = m.NextMatch())
            {
                if (hosts.Count >= MaxHosts)
                {
                    truncated = true;
                    break;
                }

                if (m.Length > MaxCandidateLength)
                {
                    truncated = true;
                    continue;
                }

                var host = TryNormalize(m.Value);
                if (host is not null && seen.Add(host.Host))
                {
                    hosts.Add(host);
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // Keep whatever was found before the timeout.
            truncated = true;
        }

        return new UrlExtractionResult(hosts, truncated);
    }

    internal static ExtractedUrlHost? TryNormalize(string candidate)
    {
        candidate = TrimTrailingPunctuation(candidate);
        if (candidate.Length == 0)
        {
            return null;
        }

        if (candidate.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
        {
            candidate = "http://" + candidate;
        }

        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return null;
        }

        string host, idnHost;
        try
        {
            if (uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4))
            {
                return null;
            }
            // Uri already lowercases ASCII hosts; ToLowerInvariant covers
            // the Unicode form too. A trailing root dot ("evil.com.") names
            // the same host and must not dodge an exact-match lookup.
            host = uri.Host.TrimEnd('.').ToLowerInvariant();
            idnHost = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
        }
        catch (Exception ex) when (ex is InvalidOperationException or UriFormatException or ArgumentException)
        {
            return null; // e.g. a host that fails IDN mapping
        }

        if (host.Length == 0 || (uri.HostNameType == UriHostNameType.Dns && !host.Contains('.')))
        {
            return null;
        }

        // Longer than any DNS name can be (RFC 1035), so not a real host.
        if (host.Length > MaxHostLength || idnHost.Length > MaxHostLength)
        {
            return null;
        }

        return new ExtractedUrlHost(host, idnHost, candidate);
    }

    // Sentence punctuation and closing quotes/brackets that commonly follow
    // a URL in text. ')' is only removed when unbalanced, so a URL that
    // really contains parentheses (Wikipedia-style) keeps them.
    private static string TrimTrailingPunctuation(string s)
    {
        while (s.Length > 0)
        {
            var last = s[^1];
            if (".,;:!?*'\"".Contains(last))
            {
                s = s[..^1];
            }
            else if (last == ')' && s.Count(c => c == ')') > s.Count(c => c == '('))
            {
                s = s[..^1];
            }
            else
            {
                break;
            }
        }
        return s;
    }
}
