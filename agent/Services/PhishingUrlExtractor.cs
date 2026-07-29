using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

// Pulls candidate URLs out of arbitrary OCR/clipboard text so they can be
// forwarded to the manager's new POST /agents/phishing/url-scan endpoint
// for server-side classification (see phishing-service/app.py and
// routes/phishingUrls.js). Deliberately separate from PiiDetector.cs --
// this isn't a PII type, it doesn't get masked, and it isn't locally
// scored by the agent at all; classification happens entirely
// server-side, so this class's only job is "did I see something
// URL-shaped, and what is it exactly."
public static class PhishingUrlExtractor
{
    // http(s):// only -- bare domains without a scheme ("paypal.com" typed
    // in a sentence) are far too noisy a signal to bother forwarding on
    // their own; a URL a user is actually about to click on has a scheme
    // the overwhelming majority of the time. Stops at whitespace or a
    // small set of trailing punctuation that OCR/plain text commonly
    // tacks on right after a URL (closing parens/brackets, sentence-final
    // punctuation) so "check http://paypa1.com/login." doesn't forward
    // the trailing period as part of the URL.
    private static readonly Regex UrlPattern = new(
        @"\bhttps?://[^\s<>""']+[^\s<>""'.,;:!?)\]}]",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Same in spirit as PiiDetector's dedup instincts, but simpler: no
    // scoring here, just "don't hand the same exact URL to the caller
    // twice out of one scan" (a URL can legitimately appear more than
    // once in the same screenful of text -- an email signature block, a
    // link repeated in a subject and a body).
    public static IReadOnlyList<string> Extract(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return Array.Empty<string>();
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var results = new List<string>();

        foreach (Match m in UrlPattern.Matches(text))
        {
            if (seen.Add(m.Value))
            {
                results.Add(m.Value);
            }
        }

        return results;
    }
}
