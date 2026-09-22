namespace EndpointDlp.Agent.Services;

// Heuristic (not a maintained feed) half of URL phishing detection -- see
// PhishingBlocklistFeed for the real, updatable blocklist half. Flags a
// navigated host as a likely typosquat of a well-known brand using two
// explicit, documented rules. Both rules are approximate: they can both
// false-positive (a legitimate small business whose name happens to
// contain "paypal" and the word "secure") and false-negative (a
// typosquat of a brand not on the list below, or one crafted to dodge
// both rules specifically). This is exactly the "simple heuristic
// engine with clearly documented rules" this milestone asked for, not a
// hardened detection guarantee -- see the root README's phishing section
// before treating a match here as a confirmed-malicious verdict.
//
// Deliberately narrow and hand-picked, same "extend from real triage, not
// preemptively" discipline as UploadDomainMatchlist: every brand added
// here is a place both rules below can fire against, so the list favors
// a small set of the highest-value, most commonly impersonated brands
// over broad coverage.
public static class TyposquatHeuristic
{
    // Registrable-domain form (no subdomain, no scheme) for each brand.
    // Comparison in both rules below normalizes the observed host to the
    // same "last two labels" form before comparing -- see
    // ToRegistrableDomain's remarks for why that's a simplification, not
    // full public-suffix-list-aware parsing.
    private static readonly string[] KnownBrandDomains =
    {
        "paypal.com",
        "apple.com",
        "microsoft.com",
        "google.com",
        "amazon.com",
        "chase.com",
        "bankofamerica.com",
        "wellsfargo.com",
        "facebook.com",
        "netflix.com",
        "dropbox.com",
        "github.com",
    };

    // Rule 2's keyword list -- a brand name alone appearing in a longer
    // domain isn't inherently suspicious (could be a legitimate fan page,
    // review site, etc.); pairing it with one of these strongly
    // credential-phishing-flavored words is what makes it worth flagging.
    private static readonly string[] SuspiciousKeywords =
    {
        "login", "verify", "secure", "account", "support",
        "confirm", "update", "signin", "security",
    };

    public readonly record struct TyposquatResult(bool IsMatch, string? MatchedBrand, string? Reason);

    public static TyposquatResult Check(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return default;
        }

        var registrable = ToRegistrableDomain(host);

        foreach (var brand in KnownBrandDomains)
        {
            // Exempt the real brand domain and any of its subdomains --
            // this must never flag the genuine site as a typosquat of
            // itself.
            if (string.Equals(host, brand, StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith("." + brand, StringComparison.OrdinalIgnoreCase))
            {
                return default;
            }

            // Rule 1 (near-miss): a small edit distance from a known
            // brand's registrable domain catches character-substitution/
            // insertion/deletion typos -- "paypa1.com", "gogle.com",
            // "microsft.com". Distance 0 can't happen here (that's the
            // exact-match exemption above); distance 1-2 is treated as
            // suspicious, 3+ is treated as coincidentally similar rather
            // than a typosquat (this threshold is a judgment call, not a
            // provable boundary -- see class remarks).
            var distance = LevenshteinDistance(registrable, brand);
            if (distance is >= 1 and <= 2)
            {
                return new TyposquatResult(true, brand,
                    $"'{host}' is {distance} character edit(s) away from the known brand domain '{brand}'.");
            }

            // Rule 2 (brand + suspicious keyword): catches lookalikes
            // Rule 1 can't -- "paypal-login.com", "secure-paypal-verify.net"
            // -- where the brand name appears intact but with enough
            // extra characters that edit distance alone would call it
            // unrelated. Requires the brand name to appear in the
            // registrable domain's own name label (not e.g. a subdomain
            // coincidence) alongside at least one credential-phishing-
            // flavored keyword.
            var brandName = brand[..brand.IndexOf('.')];
            if (registrable.Contains(brandName, StringComparison.OrdinalIgnoreCase))
            {
                foreach (var keyword in SuspiciousKeywords)
                {
                    if (registrable.Contains(keyword, StringComparison.OrdinalIgnoreCase))
                    {
                        return new TyposquatResult(true, brand,
                            $"'{host}' contains both the brand name '{brandName}' and the suspicious keyword '{keyword}', but is not '{brand}' itself.");
                    }
                }
            }
        }

        return default;
    }

    // Simplification, stated plainly: takes the last two dot-separated
    // labels (e.g. "www.paypal.com" -> "paypal.com", "mail.google.com" ->
    // "google.com"). This is NOT public-suffix-list-aware, so a host under
    // a multi-part ccTLD (e.g. "example.co.uk") would normalize to "co.uk"
    // instead of "example.co.uk" -- a real gap, not hidden here. Every
    // brand in KnownBrandDomains above is a plain .com domain, so this
    // simplification doesn't affect matching against them; it would need
    // revisiting before adding a brand with a multi-part TLD.
    private static string ToRegistrableDomain(string host)
    {
        var labels = host.Split('.');
        return labels.Length <= 2 ? host : string.Join('.', labels[^2..]);
    }

    // Standard iterative Levenshtein distance (single-row DP), case-
    // insensitive.
    private static int LevenshteinDistance(string a, string b)
    {
        a = a.ToLowerInvariant();
        b = b.ToLowerInvariant();

        var previousRow = new int[b.Length + 1];
        for (var j = 0; j <= b.Length; j++)
        {
            previousRow[j] = j;
        }

        for (var i = 1; i <= a.Length; i++)
        {
            var currentRow = new int[b.Length + 1];
            currentRow[0] = i;

            for (var j = 1; j <= b.Length; j++)
            {
                var cost = a[i - 1] == b[j - 1] ? 0 : 1;
                currentRow[j] = Math.Min(
                    Math.Min(currentRow[j - 1] + 1, previousRow[j] + 1),
                    previousRow[j - 1] + cost);
            }

            previousRow = currentRow;
        }

        return previousRow[b.Length];
    }
}
