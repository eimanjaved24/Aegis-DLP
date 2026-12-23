using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace EndpointDlp.Agent.Services;

// URL parsing/normalization and the deterministic lexical feature extractor
// for phishing analysis (see PhishingAnalyzer). Pure functions of the URL
// text: no network, no DNS, no page fetch, no clock -- the same URL always
// produces the same features, which is what lets the offline trainer
// (tools/PhishingModelTrainer, which calls this exact code) and the agent
// agree on what the model saw.
//
// The full URL exists only in memory while it is analyzed. Nothing here
// logs or stores it.

public enum UrlHostKind
{
    Dns,
    IPv4,
    IPv6,
}

// A parsed, normalized URL. Host is lowercase, Unicode form (what a user
// sees); IdnHost is the punycode (xn--) form, kept because that is what a
// homograph attack actually resolves to and what feeds may list.
public sealed record ParsedUrl(
    string Original,
    string Scheme,
    string Host,
    string IdnHost,
    UrlHostKind HostKind,
    int Port,
    bool IsDefaultPort,
    string UserInfo,
    string Path,
    string Query,
    string Fragment,
    string RegistrableDomain,
    string Subdomain,
    bool IsSharedHostingDomain,
    bool IsPrivateOrLocal,
    bool Truncated)
{
    // host + path + query, lowercase host, no scheme, no fragment, no
    // trailing slash: the form feed URLs are compared in (PhishTank).
    public string MatchKey => PhishingUrlParser.MatchKey(IdnHost, Path, Query);

    // What leaves the endpoint as an event's url: scheme, host, port and
    // path, plus the query's parameter NAMES with every value replaced by
    // '*'. Query values (session tokens, emails, one-time codes), the
    // fragment and any user:password@ are dropped -- the shape stays for
    // investigation, the secrets don't.
    public string RedactedForStorage
    {
        get
        {
            var port = IsDefaultPort ? "" : $":{Port}";
            var host = HostKind == UrlHostKind.IPv6 ? $"[{Host}]" : Host;
            var names = Query.Length == 0
                ? ""
                : "?" + string.Join("&", Query.Split('&', StringSplitOptions.RemoveEmptyEntries)
                    .Select(p => p.Split('=', 2)[0])
                    .Select(n => n.Length > 64 ? n[..64] : n)
                    .Select(n => n + "=*"));
            return $"{Scheme}://{host}{port}{Path}{names}";
        }
    }
}

public static class PhishingUrlParser
{
    // Longer than any address a browser bar realistically holds; anything
    // past this is analyzed on the first MaxUrlLength chars (Truncated set).
    public const int MaxUrlLength = 4096;
    public const int MaxHostLength = 253;

    // Multi-label public suffixes the registrable-domain rule must know
    // about. Not the full Public Suffix List (that is ~9,000 rules and
    // updated weekly) -- the common country second-level suffixes, so
    // "example.co.uk" reduces to "example.co.uk" and not "co.uk".
    private static readonly HashSet<string> MultiLabelSuffixes = new(StringComparer.Ordinal)
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk", "nhs.uk",
        "com.pk", "org.pk", "net.pk", "edu.pk", "gov.pk", "gob.pk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "govt.nz",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "co.in", "net.in", "org.in", "ac.in", "gov.in", "edu.in",
        "com.br", "net.br", "org.br", "gov.br", "com.cn", "net.cn", "org.cn", "gov.cn",
        "com.mx", "com.tr", "com.sa", "com.eg", "co.za", "com.sg", "com.my", "co.id", "com.do",
        "com.ar", "co.kr", "com.hk", "com.tw", "com.ng", "co.ke", "com.ph", "com.vn", "com.ua",
        "com.co", "com.pe", "co.th", "com.bd", "com.np", "com.lk", "co.il", "com.qa", "com.kw",
        "ae.org", "com.ru", "com.pl", "co.at", "com.es", "com.gr",
    };

    // Free/shared hosting platforms where every customer gets a subdomain
    // (the "private" section of the Public Suffix List, abbreviated). On
    // these, the registrable domain is customer.platform, not the platform:
    // "evil.github.io" is not github.io. Also a phishing feature on its own
    // -- free hosting is cheap and anonymous.
    private static readonly string[] SharedHostingSuffixes =
    {
        "github.io", "gitlab.io", "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com", "wix.com",
        "firebaseapp.com", "web.app", "pages.dev", "workers.dev", "vercel.app", "netlify.app",
        "herokuapp.com", "azurewebsites.net", "appspot.com", "glitch.me", "000webhostapp.com",
        "ngrok.io", "ngrok-free.app", "repl.co", "replit.app", "onrender.com", "fly.dev",
        "squarespace.com", "webflow.io", "carrd.co", "godaddysites.com", "myshopify.com",
        "framer.app", "duckdns.org", "ddns.net", "no-ip.org", "my.id", "sites.google.com",
        "r2.dev", "ipfs.io", "dweb.link", "translate.goog",
    };

    // Parses browser address-bar text or a URL from free text. Accepts a
    // bare "host/path" (what browsers show with the scheme hidden) by
    // assuming http. Rejects anything that isn't an http(s) URL with a host,
    // text with spaces (a search term), and hosts that aren't valid DNS
    // names or IP literals. Never throws.
    public static ParsedUrl? TryParse(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var text = raw.Trim();
        var truncated = false;
        if (text.Length > MaxUrlLength)
        {
            text = text[..MaxUrlLength];
            truncated = true;
        }
        if (text.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            return null;
        }

        if (!text.Contains("://", StringComparison.Ordinal))
        {
            if (text.StartsWith("//", StringComparison.Ordinal))
            {
                return null;
            }
            text = "http://" + text;
        }

        try
        {
            if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)
                || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                return null;
            }

            var kind = uri.HostNameType switch
            {
                UriHostNameType.Dns => UrlHostKind.Dns,
                UriHostNameType.IPv4 => UrlHostKind.IPv4,
                UriHostNameType.IPv6 => UrlHostKind.IPv6,
                _ => (UrlHostKind?)null,
            };
            if (kind is null)
            {
                return null;
            }

            var host = uri.Host.TrimEnd('.').ToLowerInvariant();
            var idnHost = (kind == UrlHostKind.Dns ? uri.IdnHost : uri.Host).TrimEnd('.').ToLowerInvariant();
            if (kind == UrlHostKind.IPv6)
            {
                host = host.Trim('[', ']');
                idnHost = host;
            }
            if (host.Length == 0 || host.Length > MaxHostLength || idnHost.Length > MaxHostLength)
            {
                return null;
            }
            if (kind == UrlHostKind.Dns && !host.Contains('.') && host != "localhost")
            {
                return null; // "http://intranet" -- nothing useful to say about it
            }

            var (registrable, subdomain, shared) = kind == UrlHostKind.Dns
                ? SplitRegistrable(idnHost)
                : (idnHost, "", false);

            return new ParsedUrl(
                Original: text,
                Scheme: uri.Scheme,
                Host: host,
                IdnHost: idnHost,
                HostKind: kind.Value,
                Port: uri.Port,
                IsDefaultPort: uri.IsDefaultPort,
                UserInfo: uri.UserInfo,
                Path: uri.AbsolutePath,
                Query: uri.Query.TrimStart('?'),
                Fragment: uri.Fragment.TrimStart('#'),
                RegistrableDomain: registrable,
                Subdomain: subdomain,
                IsSharedHostingDomain: shared,
                IsPrivateOrLocal: IsPrivateOrLocal(idnHost, kind.Value),
                Truncated: truncated);
        }
        catch (Exception ex) when (ex is UriFormatException or InvalidOperationException or ArgumentException)
        {
            return null; // e.g. a host that fails IDN mapping
        }
    }

    // Registrable domain ("eTLD+1"): the last two labels, or three under a
    // known multi-label suffix, or customer.platform under a shared-hosting
    // suffix. Returns (registrable, subdomain-part, onSharedHosting).
    public static (string Registrable, string Subdomain, bool Shared) SplitRegistrable(string host)
    {
        host = host.TrimEnd('.').ToLowerInvariant();
        foreach (var suffix in SharedHostingSuffixes)
        {
            if (host.EndsWith("." + suffix, StringComparison.Ordinal))
            {
                var rest = host[..^(suffix.Length + 1)];
                var lastDot = rest.LastIndexOf('.');
                var customer = lastDot < 0 ? rest : rest[(lastDot + 1)..];
                return ($"{customer}.{suffix}", lastDot < 0 ? "" : rest[..lastDot], true);
            }
            if (host == suffix)
            {
                return (host, "", true);
            }
        }

        var labels = host.Split('.');
        if (labels.Length <= 2)
        {
            return (host, "", false);
        }
        var take = MultiLabelSuffixes.Contains(string.Join('.', labels[^2..])) ? 3 : 2;
        take = Math.Min(take, labels.Length);
        return (string.Join('.', labels[^take..]), string.Join('.', labels[..^take]), false);
    }

    public static string MatchKey(string idnHost, string path, string query)
    {
        var p = path.Length > 1 ? path.TrimEnd('/') : "";
        return idnHost.ToLowerInvariant() + p + (query.Length > 0 ? "?" + query : "");
    }

    // Loopback, private, link-local and CGNAT ranges, and names that only
    // resolve on a local network. Never a phishing destination on the
    // public internet, so the analyzer never flags these on lexical/ML
    // evidence alone.
    public static bool IsPrivateOrLocal(string host, UrlHostKind kind)
    {
        if (kind == UrlHostKind.Dns)
        {
            return host == "localhost"
                   || host.EndsWith(".localhost", StringComparison.Ordinal)
                   || host.EndsWith(".local", StringComparison.Ordinal)
                   || host.EndsWith(".internal", StringComparison.Ordinal)
                   || host.EndsWith(".lan", StringComparison.Ordinal)
                   || host.EndsWith(".home.arpa", StringComparison.Ordinal)
                   || host.EndsWith(".corp", StringComparison.Ordinal);
        }
        if (!IPAddress.TryParse(host, out var ip))
        {
            return false;
        }
        if (IPAddress.IsLoopback(ip))
        {
            return true;
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv4MappedToIPv6) return IsPrivateOrLocal(ip.MapToIPv4().ToString(), UrlHostKind.IPv4);
            var b0 = ip.GetAddressBytes()[0];
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (b0 & 0xFE) == 0xFC; // fc00::/7
        }
        var b = ip.GetAddressBytes();
        return b[0] == 10
               || (b[0] == 172 && b[1] is >= 16 and <= 31)
               || (b[0] == 192 && b[1] == 168)
               || (b[0] == 169 && b[1] == 254)
               || (b[0] == 100 && b[1] is >= 64 and <= 127)
               || b[0] == 0;
    }
}

// Every lexical feature, by name. The model consumes ToVector() in
// FeatureNames order; FeatureVersion changes whenever a feature's meaning
// or the order changes (a model trained on another version is refused).
public sealed record PhishingUrlFeatures(
    // structural
    int UrlLength, int HostLength, int PathLength, int QueryLength, int FragmentLength,
    int DotCount, int HyphenCount, int UnderscoreCount, int DigitCount, double DigitRatio,
    int SpecialCharCount, int PercentEncodingCount, int SubdomainDepth, int PathDepth,
    int QueryParamCount, int HostLabelCount,
    // host
    bool IsIPv4, bool IsIPv6, bool IsPunycode, bool SuspiciousTld, string Tld, string RegistrableDomain,
    int SubdomainLength, double HostEntropy, double UrlEntropy, double UnusualCharRatio,
    double HostDigitRatio, int LongestHostLabel, bool SharedHosting, bool PrivateOrLocal,
    // security
    bool NonStandardPort, bool IsHttps, bool HasUserInfo, int AtSymbolCount, bool RedirectParameter,
    bool IsShortener, bool ExecutableDownload, bool SuspiciousExtension, bool EncodedHostOrPath,
    bool DoubleSlashInPath,
    // brand
    string? BrandMentioned, bool IsOfficialBrandDomain, int BrandEditDistance, bool BrandInSubdomain,
    bool BrandInPath, bool BrandKeywordCombo, bool BrandInRegistrableName,
    // keywords
    IReadOnlyList<string> Keywords, int CredentialKeywordCount, int FinancialKeywordCount,
    int ActionKeywordCount)
{
    public const string FeatureVersion = "lexical-v1";

    // A brand edit distance this large or larger means "no near brand".
    public const int NoNearBrand = 3;

    public static readonly IReadOnlyList<string> FeatureNames = new[]
    {
        "log_url_length", "log_host_length", "log_path_length", "log_query_length", "log_fragment_length",
        "dot_count", "hyphen_count", "underscore_count", "log_digit_count", "digit_ratio",
        "log_special_char_count", "percent_encoding_count", "subdomain_depth", "path_depth",
        "query_param_count", "host_label_count",
        "is_ipv4", "is_ipv6", "is_punycode", "suspicious_tld", "log_subdomain_length", "host_entropy",
        "url_entropy", "unusual_char_ratio", "host_digit_ratio", "longest_host_label", "shared_hosting",
        "non_standard_port", "is_https", "has_userinfo", "at_symbol_count", "redirect_parameter",
        "is_shortener", "executable_download", "suspicious_extension", "encoded_host_or_path",
        "double_slash_in_path",
        "brand_mentioned_not_official", "near_brand", "brand_in_subdomain", "brand_in_path",
        "brand_keyword_combo", "brand_in_registrable_name",
        "keyword_count", "credential_keyword_count", "financial_keyword_count", "action_keyword_count",
        "tld_com",
    };

    public double[] ToVector()
    {
        static double L(int v) => Math.Log(1 + Math.Max(0, v));
        static double B(bool v) => v ? 1 : 0;
        var notOfficial = BrandMentioned is not null && !IsOfficialBrandDomain;
        return new[]
        {
            L(UrlLength), L(HostLength), L(PathLength), L(QueryLength), L(FragmentLength),
            Math.Min(DotCount, 30), Math.Min(HyphenCount, 30), Math.Min(UnderscoreCount, 30), L(DigitCount), DigitRatio,
            L(SpecialCharCount), Math.Min(PercentEncodingCount, 50), Math.Min(SubdomainDepth, 10), Math.Min(PathDepth, 20),
            Math.Min(QueryParamCount, 30), Math.Min(HostLabelCount, 12),
            B(IsIPv4), B(IsIPv6), B(IsPunycode), B(SuspiciousTld), L(SubdomainLength), HostEntropy,
            UrlEntropy, UnusualCharRatio, HostDigitRatio, Math.Min(LongestHostLabel, 63), B(SharedHosting),
            B(NonStandardPort), B(IsHttps), B(HasUserInfo), Math.Min(AtSymbolCount, 5), B(RedirectParameter),
            B(IsShortener), B(ExecutableDownload), B(SuspiciousExtension), B(EncodedHostOrPath),
            B(DoubleSlashInPath),
            B(notOfficial), BrandEditDistance is >= 1 and < NoNearBrand ? 1 : 0, B(BrandInSubdomain), B(BrandInPath),
            B(BrandKeywordCombo), B(BrandInRegistrableName && !IsOfficialBrandDomain),
            Math.Min(Keywords.Count, 10), Math.Min(CredentialKeywordCount, 10), Math.Min(FinancialKeywordCount, 10),
            Math.Min(ActionKeywordCount, 10),
            B(Tld == "com"),
        };
    }
}

public static class PhishingFeatureExtractor
{
    // Abused TLDs (cheap/free registration, high abuse rates in public
    // abuse reports). A heuristic signal, never sufficient on its own.
    private static readonly HashSet<string> SuspiciousTlds = new(StringComparer.Ordinal)
    {
        "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "icu", "click", "link", "work", "rest",
        "fit", "cam", "country", "kim", "men", "loan", "win", "bid", "review", "stream", "download",
        "racing", "date", "faith", "party", "science", "cricket", "accountant", "sbs", "cfd", "lol",
        "cyou", "buzz", "monster", "quest", "beauty", "hair", "bond", "autos", "boats", "mom", "skin",
        "support", "help", "live", "digital", "online", "site", "website", "space", "fun", "pw", "cc",
    };

    private static readonly HashSet<string> Shorteners = new(StringComparer.Ordinal)
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
        "shorturl.at", "rb.gy", "tiny.cc", "s.id", "t.ly", "v.gd", "bl.ink", "lnkd.in", "qrco.de", "tiny.one",
    };

    private static readonly HashSet<string> RedirectParameterNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "url", "redirect", "redirect_uri", "redirect_url", "redirecturl", "return", "returnurl", "return_url",
        "next", "dest", "destination", "continue", "goto", "target", "rurl", "out", "to", "link", "u",
    };

    private static readonly string[] ExecutableExtensions =
    {
        ".exe", ".msi", ".scr", ".bat", ".cmd", ".vbs", ".jar", ".apk", ".ps1", ".hta", ".dll", ".iso",
        ".img", ".lnk", ".msix", ".appx", ".dmg", ".pkg",
    };

    private static readonly string[] ArchiveExtensions = { ".zip", ".rar", ".7z", ".gz", ".tar" };

    private static readonly string[] DocumentExtensions = { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".png" };

    // Credential-harvesting vocabulary.
    internal static readonly string[] CredentialKeywords =
    {
        "login", "log-in", "logon", "signin", "sign-in", "verify", "verification", "password", "passwd",
        "authenticate", "authentication", "auth", "account", "secure", "security", "unlock", "suspended",
        "suspend", "confirm", "validate", "reset", "recover", "recovery", "credential", "webscr", "2fa", "otp",
    };

    private static readonly string[] FinancialKeywords =
    {
        "payment", "billing", "invoice", "bank", "banking", "wallet", "refund", "transfer", "card",
        "crypto", "bitcoin", "paypal", "tax", "payroll", "loan",
    };

    private static readonly string[] ActionKeywords =
    {
        "update", "renew", "claim", "gift", "free", "bonus", "prize", "winner", "urgent", "alert",
        "notice", "deliver", "delivery", "parcel", "track", "invoice", "document", "docs", "share",
    };

    // Brand token -> the registrable domains that brand actually uses.
    // Wider than TyposquatHeuristic's rule list on purpose: these are
    // features, weighted by the model, not rules that fire on their own.
    // Tokens shorter than 5 characters only count as a whole host label or
    // path segment ("ups", "hbl"), never as a substring of a longer word.
    internal static readonly IReadOnlyDictionary<string, string[]> Brands = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        ["paypal"] = new[] { "paypal.com", "paypal.me", "paypalobjects.com" },
        ["apple"] = new[] { "apple.com", "icloud.com", "apple.co" },
        ["icloud"] = new[] { "icloud.com", "apple.com" },
        ["microsoft"] = new[] { "microsoft.com", "microsoftonline.com", "live.com", "office.com", "azure.com", "msn.com", "bing.com", "windows.net", "sharepoint.com" },
        ["office365"] = new[] { "office.com", "microsoft.com", "microsoftonline.com" },
        ["outlook"] = new[] { "outlook.com", "live.com", "office.com", "microsoft.com" },
        ["hotmail"] = new[] { "hotmail.com", "live.com", "outlook.com" },
        ["onedrive"] = new[] { "onedrive.com", "live.com", "microsoft.com" },
        ["sharepoint"] = new[] { "sharepoint.com", "microsoft.com" },
        ["google"] = new[] { "google.com", "googleapis.com", "gstatic.com", "youtube.com", "google.co.uk", "google.com.pk", "goo.gl", "googleusercontent.com" },
        ["gmail"] = new[] { "gmail.com", "google.com" },
        ["amazon"] = new[] { "amazon.com", "amazon.co.uk", "amazon.de", "amazonaws.com", "amazon.in", "media-amazon.com" },
        ["netflix"] = new[] { "netflix.com", "nflxext.com" },
        ["facebook"] = new[] { "facebook.com", "fb.com", "fbcdn.net", "meta.com" },
        ["instagram"] = new[] { "instagram.com", "cdninstagram.com" },
        ["whatsapp"] = new[] { "whatsapp.com", "whatsapp.net", "wa.me" },
        ["linkedin"] = new[] { "linkedin.com", "licdn.com", "lnkd.in" },
        ["twitter"] = new[] { "twitter.com", "x.com", "twimg.com", "t.co" },
        ["dropbox"] = new[] { "dropbox.com", "dropboxusercontent.com", "db.tt" },
        ["docusign"] = new[] { "docusign.com", "docusign.net" },
        ["adobe"] = new[] { "adobe.com", "adobelogin.com", "acrobat.com" },
        ["chase"] = new[] { "chase.com", "jpmorganchase.com" },
        ["wellsfargo"] = new[] { "wellsfargo.com" },
        ["bankofamerica"] = new[] { "bankofamerica.com", "bofa.com" },
        ["citibank"] = new[] { "citibank.com", "citi.com" },
        ["hsbc"] = new[] { "hsbc.com", "hsbc.co.uk", "hsbc.com.pk" },
        ["barclays"] = new[] { "barclays.co.uk", "barclays.com" },
        ["dhl"] = new[] { "dhl.com", "dhl.de" },
        ["fedex"] = new[] { "fedex.com" },
        ["usps"] = new[] { "usps.com" },
        ["ups"] = new[] { "ups.com" },
        ["coinbase"] = new[] { "coinbase.com" },
        ["binance"] = new[] { "binance.com" },
        ["metamask"] = new[] { "metamask.io" },
        ["blockchain"] = new[] { "blockchain.com" },
        ["steam"] = new[] { "steampowered.com", "steamcommunity.com" },
        ["roblox"] = new[] { "roblox.com" },
        ["spotify"] = new[] { "spotify.com" },
        ["ebay"] = new[] { "ebay.com", "ebay.co.uk" },
        ["walmart"] = new[] { "walmart.com" },
        ["github"] = new[] { "github.com", "github.io", "githubusercontent.com" },
        ["yahoo"] = new[] { "yahoo.com", "yimg.com" },
        ["meezan"] = new[] { "meezanbank.com" },
        ["easypaisa"] = new[] { "easypaisa.com.pk" },
        ["jazzcash"] = new[] { "jazzcash.com.pk" },
        ["hbl"] = new[] { "hbl.com" },
        ["ubl"] = new[] { "ubldigital.com", "ubl.com.pk" },
    };

    public static bool IsSuspiciousTld(string tld) => SuspiciousTlds.Contains(tld);

    // Is this host one of the known brands' own domains (or a subdomain)?
    public static bool IsOfficialBrandHost(string idnHost) =>
        Brands.Values.Any(ds => ds.Any(d => idnHost == d || idnHost.EndsWith("." + d, StringComparison.Ordinal)));

    public static PhishingUrlFeatures Extract(ParsedUrl url)
    {
        var full = url.Original;
        var lower = full.ToLowerInvariant();
        var host = url.IdnHost;
        var hostLabels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var tld = url.HostKind == UrlHostKind.Dns && hostLabels.Length > 0 ? hostLabels[^1] : "";
        var pathSegments = url.Path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var queryParams = url.Query.Length == 0 ? Array.Empty<string>() : url.Query.Split('&', StringSplitOptions.RemoveEmptyEntries);

        var digits = full.Count(char.IsAsciiDigit);
        var special = full.Count(c => !char.IsAsciiLetterOrDigit(c));
        var unusual = full.Count(c => c > 0x7E || "<>\"{}|\\^`".Contains(c));
        var percent = CountOccurrences(full, "%");
        var subdomainDepth = url.Subdomain.Length == 0 ? 0 : url.Subdomain.Split('.').Length;
        var registrableName = url.RegistrableDomain.Split('.')[0];

        // --- security ---
        var lowerPath = url.Path.ToLowerInvariant();
        var lastSegment = pathSegments.Length > 0 ? pathSegments[^1].ToLowerInvariant() : "";
        var executable = ExecutableExtensions.Any(e => lastSegment.EndsWith(e, StringComparison.Ordinal))
                         || ArchiveExtensions.Any(e => lastSegment.EndsWith(e, StringComparison.Ordinal));
        var doubleExtension = ExecutableExtensions.Any(e => lastSegment.EndsWith(e, StringComparison.Ordinal))
                              && DocumentExtensions.Any(d => lastSegment.Contains(d + ".", StringComparison.Ordinal));
        var redirect = queryParams.Any(p =>
        {
            var eq = p.IndexOf('=');
            if (eq <= 0) return false;
            var name = p[..eq];
            var value = Uri.UnescapeDataString(p[(eq + 1)..]).ToLowerInvariant();
            return RedirectParameterNames.Contains(name)
                   && (value.StartsWith("http", StringComparison.Ordinal) || value.StartsWith("//", StringComparison.Ordinal) || value.StartsWith("www.", StringComparison.Ordinal));
        });
        var encodedHostOrPath = host.Contains('%') || CountOccurrences(url.Path, "%") >= 3
                                || url.Path.Contains("%2f", StringComparison.OrdinalIgnoreCase)
                                || url.Path.Contains("%40", StringComparison.OrdinalIgnoreCase);

        // --- brands ---
        var (brand, official, brandInSub, brandInPath, brandInRegName) = FindBrand(url, hostLabels, pathSegments, registrableName);
        var editDistance = NearestBrandDistance(registrableName);

        // --- keywords (host + path + query; not the fragment) ---
        var searchable = (host + " " + url.Path + " " + url.Query).ToLowerInvariant();
        var credential = CredentialKeywords.Where(k => searchable.Contains(k, StringComparison.Ordinal)).ToList();
        var financial = FinancialKeywords.Where(k => searchable.Contains(k, StringComparison.Ordinal)).ToList();
        var action = ActionKeywords.Where(k => searchable.Contains(k, StringComparison.Ordinal)).ToList();
        var keywords = credential.Concat(financial).Concat(action).Distinct().OrderBy(k => k, StringComparer.Ordinal).ToList();
        var brandKeyword = brand is not null && !official && credential.Count + financial.Count > 0;

        return new PhishingUrlFeatures(
            UrlLength: full.Length,
            HostLength: host.Length,
            PathLength: url.Path.Length,
            QueryLength: url.Query.Length,
            FragmentLength: url.Fragment.Length,
            DotCount: CountOccurrences(full, "."),
            HyphenCount: CountOccurrences(full, "-"),
            UnderscoreCount: CountOccurrences(full, "_"),
            DigitCount: digits,
            DigitRatio: Ratio(digits, full.Length),
            SpecialCharCount: special,
            PercentEncodingCount: percent,
            SubdomainDepth: subdomainDepth,
            PathDepth: pathSegments.Length,
            QueryParamCount: queryParams.Length,
            HostLabelCount: hostLabels.Length,
            IsIPv4: url.HostKind == UrlHostKind.IPv4,
            IsIPv6: url.HostKind == UrlHostKind.IPv6,
            IsPunycode: hostLabels.Any(l => l.StartsWith("xn--", StringComparison.Ordinal)),
            SuspiciousTld: SuspiciousTlds.Contains(tld),
            Tld: tld,
            RegistrableDomain: url.RegistrableDomain,
            SubdomainLength: url.Subdomain.Length,
            HostEntropy: Entropy(host.Replace(".", "")),
            UrlEntropy: Entropy(lower),
            UnusualCharRatio: Ratio(unusual, full.Length),
            HostDigitRatio: Ratio(host.Count(char.IsAsciiDigit), host.Length),
            LongestHostLabel: hostLabels.Length == 0 ? 0 : hostLabels.Max(l => l.Length),
            SharedHosting: url.IsSharedHostingDomain,
            PrivateOrLocal: url.IsPrivateOrLocal,
            NonStandardPort: !url.IsDefaultPort,
            IsHttps: url.Scheme == Uri.UriSchemeHttps,
            HasUserInfo: url.UserInfo.Length > 0,
            AtSymbolCount: CountOccurrences(full, "@"),
            RedirectParameter: redirect,
            IsShortener: Shorteners.Contains(url.RegistrableDomain) || Shorteners.Contains(host),
            ExecutableDownload: executable,
            SuspiciousExtension: doubleExtension,
            EncodedHostOrPath: encodedHostOrPath,
            DoubleSlashInPath: url.Path.Contains("//", StringComparison.Ordinal),
            BrandMentioned: brand,
            IsOfficialBrandDomain: official,
            BrandEditDistance: editDistance,
            BrandInSubdomain: brandInSub,
            BrandInPath: brandInPath,
            BrandKeywordCombo: brandKeyword,
            BrandInRegistrableName: brandInRegName,
            Keywords: keywords,
            CredentialKeywordCount: credential.Count,
            FinancialKeywordCount: financial.Count,
            ActionKeywordCount: action.Count);
    }

    // The first brand (in Brands order) mentioned anywhere in the host or
    // path, and whether this URL is actually on one of that brand's domains.
    private static (string? Brand, bool Official, bool InSubdomain, bool InPath, bool InRegistrableName) FindBrand(
        ParsedUrl url, string[] hostLabels, string[] pathSegments, string registrableName)
    {
        var subLabels = url.Subdomain.Length == 0 ? Array.Empty<string>() : url.Subdomain.Split('.');
        var lowerSegments = pathSegments.Select(s => s.ToLowerInvariant()).ToArray();
        foreach (var (token, domains) in Brands)
        {
            bool Mentions(string text) => token.Length >= 5
                ? text.Contains(token, StringComparison.Ordinal)
                : text.Split('-', '_', '.').Contains(token, StringComparer.Ordinal);

            var inRegName = Mentions(registrableName);
            var inSub = subLabels.Any(Mentions);
            var inPath = lowerSegments.Any(Mentions);
            if (!inRegName && !inSub && !inPath)
            {
                continue;
            }

            var official = domains.Any(d => url.IdnHost == d || url.IdnHost.EndsWith("." + d, StringComparison.Ordinal));
            return (token, official, inSub && !official, inPath && !official, inRegName);
        }
        return (null, false, false, false, false);
    }

    // Smallest edit distance from the registrable name ("paypa1" of
    // paypa1.com) to a brand token of 5+ letters; 0 means it IS the brand
    // name. Capped at NoNearBrand.
    private static int NearestBrandDistance(string registrableName)
    {
        var best = PhishingUrlFeatures.NoNearBrand;
        if (registrableName.Length < 4)
        {
            return best;
        }
        foreach (var token in Brands.Keys)
        {
            if (token.Length < 5 || Math.Abs(token.Length - registrableName.Length) >= PhishingUrlFeatures.NoNearBrand)
            {
                continue;
            }
            best = Math.Min(best, Levenshtein(registrableName, token, PhishingUrlFeatures.NoNearBrand));
            if (best == 0) break;
        }
        return best;
    }

    // Bounded Levenshtein: stops early once every cell exceeds the cap.
    internal static int Levenshtein(string a, string b, int cap)
    {
        var prev = new int[b.Length + 1];
        var cur = new int[b.Length + 1];
        for (var j = 0; j <= b.Length; j++) prev[j] = j;
        for (var i = 1; i <= a.Length; i++)
        {
            cur[0] = i;
            var rowMin = cur[0];
            for (var j = 1; j <= b.Length; j++)
            {
                var cost = a[i - 1] == b[j - 1] ? 0 : 1;
                cur[j] = Math.Min(Math.Min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
                rowMin = Math.Min(rowMin, cur[j]);
            }
            if (rowMin >= cap) return cap;
            (prev, cur) = (cur, prev);
        }
        return Math.Min(prev[b.Length], cap);
    }

    internal static double Entropy(string s)
    {
        if (s.Length == 0) return 0;
        var counts = new Dictionary<char, int>();
        foreach (var c in s) counts[c] = counts.TryGetValue(c, out var n) ? n + 1 : 1;
        double h = 0;
        foreach (var n in counts.Values)
        {
            var p = (double)n / s.Length;
            h -= p * Math.Log2(p);
        }
        return Math.Round(h, 6);
    }

    private static double Ratio(int part, int whole) => whole == 0 ? 0 : Math.Round((double)part / whole, 6);

    private static int CountOccurrences(string s, string token)
    {
        var n = 0;
        for (var i = s.IndexOf(token, StringComparison.Ordinal); i >= 0; i = s.IndexOf(token, i + token.Length, StringComparison.Ordinal)) n++;
        return n;
    }
}
