using System.Net;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// The phishing-analysis pipeline below the browser/clipboard plumbing: URL
// parsing and domain normalization, every lexical feature, the threat feeds
// (URLhaus, PhishTank: parsing, poisoning, cache, restart, fail-soft), the
// model loader's failure modes, and the analyzer's detection rules, scores
// and fallbacks. Synthetic URLs only (.example / .test / reserved ranges and
// brand look-alikes that don't resolve to anyone real).
public class PhishingAnalysisTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisPhishing_" + Guid.NewGuid().ToString("N"));

    public PhishingAnalysisTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* best effort */ }
    }

    private static ParsedUrl P(string raw) => PhishingUrlParser.TryParse(raw) ?? throw new Xunit.Sdk.XunitException($"did not parse: {raw}");

    private static PhishingUrlFeatures F(string raw) => PhishingFeatureExtractor.Extract(P(raw));

    // =====================================================================
    // Parsing / domain normalization
    // =====================================================================

    [Theory]
    [InlineData("https://www.paypal.com/signin", "www.paypal.com", "paypal.com", "www")]
    [InlineData("http://paypa1.com/", "paypa1.com", "paypa1.com", "")]
    [InlineData("https://a.b.c.d.login.example.co.uk/x", "a.b.c.d.login.example.co.uk", "example.co.uk", "a.b.c.d.login")]
    [InlineData("https://shop.example.com.pk/", "shop.example.com.pk", "example.com.pk", "shop")]
    [InlineData("https://evil-login.github.io/paypal/", "evil-login.github.io", "evil-login.github.io", "")]
    [InlineData("https://x.y.evil.web.app/", "x.y.evil.web.app", "evil.web.app", "x.y")]
    [InlineData("HTTPS://WWW.Example.TEST./Path", "www.example.test", "example.test", "www")]
    public void RegistrableDomainAndSubdomain(string raw, string host, string registrable, string subdomain)
    {
        var u = P(raw);
        Assert.Equal((host, registrable, subdomain), (u.Host, u.RegistrableDomain, u.Subdomain));
    }

    [Fact]
    public void PathQueryFragmentAndPortAreSeparated_AndMatchKeyDropsTheFragment()
    {
        var u = P("https://login.example.test:8443/a/b/?session=SYNTH&x=1#frag");
        Assert.Equal(("/a/b/", "session=SYNTH&x=1", "frag", 8443, false), (u.Path, u.Query, u.Fragment, u.Port, u.IsDefaultPort));
        Assert.Equal("login.example.test/a/b?session=SYNTH&x=1", u.MatchKey);
        Assert.Equal("login.example.test", P("https://login.example.test/").MatchKey);
    }

    [Theory]
    [InlineData("https://login.example.test/a/b?session=SECRET&email=x%40y.test#frag", "https://login.example.test/a/b?session=*&email=*")]
    [InlineData("http://user:pass@evil.example:8080/x?token", "http://evil.example:8080/x?token=*")]
    [InlineData("https://example.test/", "https://example.test/")]
    [InlineData("http://[2001:db8::1]/p?q=1", "http://[2001:db8::1]/p?q=*")]
    public void RedactedForStorage_KeepsShape_DropsSecrets(string raw, string expected) =>
        Assert.Equal(expected, P(raw).RedactedForStorage);

    [Fact]
    public void Punycode_BothFormsKept()
    {
        var unicodeHost = "b" + (char)0x00FC + "cher.example";
        var u = P("https://" + unicodeHost + "/login");
        Assert.Equal(unicodeHost, u.Host);
        Assert.Equal("xn--bcher-kva.example", u.IdnHost);
        Assert.True(F("https://" + unicodeHost + "/").IsPunycode);
        Assert.True(F("https://xn--pypal-4ve.example/").IsPunycode);
    }

    [Fact]
    public void IpHosts_AndPrivateOrLocal()
    {
        var v4 = P("http://198.51.100.7:8080/i");
        Assert.Equal((UrlHostKind.IPv4, "198.51.100.7", false), (v4.HostKind, v4.Host, v4.IsPrivateOrLocal));
        var v6 = P("http://[2001:db8::1]/x");
        Assert.Equal((UrlHostKind.IPv6, "2001:db8::1"), (v6.HostKind, v6.Host));
        foreach (var local in new[] { "http://localhost:3000/", "http://10.1.2.3/", "http://192.168.0.1/admin", "http://172.20.0.5/",
                     "http://[::1]/", "http://printer.local/", "https://intranet.corp/x", "http://169.254.1.1/" })
        {
            Assert.True(P(local).IsPrivateOrLocal, local);
        }
        Assert.False(P("https://example.test/").IsPrivateOrLocal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("how to reset my password")]
    [InlineData("javascript:alert(1)")]
    [InlineData("ftp://files.example/x")]
    [InlineData("file:///C:/x.txt")]
    [InlineData("http://intranet/")]
    [InlineData("//no-scheme.example")]
    [InlineData("http://exa mple.com/")]
    public void NonWebOrMalformedInput_IsRejected(string? raw) => Assert.Null(PhishingUrlParser.TryParse(raw));

    [Fact]
    public void BareAddressBarText_IsReadAsHttp()
    {
        var u = P("paypa1.com/login");
        Assert.Equal(("http", "paypa1.com", "/login"), (u.Scheme, u.Host, u.Path));
    }

    [Fact]
    public void HugeUrls_AreAnalyzedOnABoundedPrefix()
    {
        var u = P("https://example.test/" + new string('a', 20_000));
        Assert.True(u.Truncated);
        Assert.Equal(PhishingUrlParser.MaxUrlLength, u.Original.Length);
    }

    // =====================================================================
    // Lexical features
    // =====================================================================

    [Fact]
    public void StructuralFeatures()
    {
        var f = F("https://a1.b-2.login_x.example.test/p/q/r.php?u=1&v=2&w=%20#frag");
        Assert.Equal("https://a1.b-2.login_x.example.test/p/q/r.php?u=1&v=2&w=%20#frag".Length, f.UrlLength);
        Assert.Equal("a1.b-2.login_x.example.test".Length, f.HostLength);
        Assert.Equal(("/p/q/r.php".Length, "u=1&v=2&w=%20".Length, 4), (f.PathLength, f.QueryLength, f.FragmentLength));
        Assert.Equal((5, 1, 1), (f.DotCount, f.HyphenCount, f.UnderscoreCount));
        Assert.Equal((3, 3, 3, 5, 1), (f.SubdomainDepth, f.PathDepth, f.QueryParamCount, f.HostLabelCount, f.PercentEncodingCount));
        Assert.Equal(6, f.DigitCount); // a1, b-2, u=1, v=2, and the 2 and 0 of %20
        Assert.InRange(f.DigitRatio, 0.05, 0.1);
        Assert.True(f.SpecialCharCount > 10);
    }

    [Fact]
    public void HostFeatures()
    {
        Assert.True(F("http://198.51.100.7/login").IsIPv4);
        Assert.True(F("http://[2001:db8::1]/").IsIPv6);
        Assert.True(F("https://secure-update.xyz/").SuspiciousTld);
        Assert.False(F("https://example.com/").SuspiciousTld);
        Assert.Equal("xyz", F("https://secure-update.xyz/").Tld);
        Assert.True(F("https://kq3x9z7w2p0v.example/").HostEntropy > F("https://aaaa.example/").HostEntropy);
        Assert.True(F("https://evil.github.io/").SharedHosting);
        Assert.True(F("http://192.168.1.1/").PrivateOrLocal);
        Assert.Equal(12, F("https://kq3x9z7w2p0v.example/").LongestHostLabel);
    }

    [Fact]
    public void SecurityFeatures()
    {
        Assert.True(F("https://example.test:8443/").NonStandardPort);
        Assert.False(F("https://example.test:443/").NonStandardPort);
        Assert.True(F("https://example.test/").IsHttps);
        Assert.False(F("http://example.test/").IsHttps);
        var userInfo = F("http://www.paypal.com@evil.example/login");
        Assert.True(userInfo.HasUserInfo);
        Assert.Equal(1, userInfo.AtSymbolCount);
        Assert.True(F("https://r.example/go?url=https%3A%2F%2Fevil.example").RedirectParameter);
        Assert.True(F("https://r.example/go?next=//evil.example").RedirectParameter);
        Assert.False(F("https://r.example/go?next=page2").RedirectParameter);
        Assert.True(F("https://bit.ly/3xYz").IsShortener);
        Assert.True(F("https://cdn.example/update/setup.exe").ExecutableDownload);
        Assert.True(F("https://cdn.example/files/invoice.zip").ExecutableDownload);
        Assert.True(F("https://cdn.example/files/invoice.pdf.exe").SuspiciousExtension);
        Assert.False(F("https://cdn.example/files/invoice.pdf").SuspiciousExtension);
        Assert.True(F("https://example.test/a%2Fb/%40x").EncodedHostOrPath);
        Assert.True(F("https://example.test//login").DoubleSlashInPath);
    }

    [Fact]
    public void BrandFeatures()
    {
        var typo = F("https://paypa1.com/");
        Assert.Equal(1, typo.BrandEditDistance);
        var official = F("https://www.paypal.com/signin");
        Assert.Equal(("paypal", true, false), (official.BrandMentioned, official.IsOfficialBrandDomain, official.BrandKeywordCombo));
        Assert.Equal(0, official.BrandEditDistance);
        var inSub = F("https://paypal.account-check.example/");
        Assert.Equal(("paypal", false, true), (inSub.BrandMentioned, inSub.IsOfficialBrandDomain, inSub.BrandInSubdomain));
        Assert.True(inSub.BrandKeywordCombo);
        var inPath = F("https://files.example/microsoft/office365/login.html");
        Assert.True(inPath.BrandInPath);
        Assert.True(F("https://secure-paypal-verify.example/").BrandInRegistrableName);
        // Short tokens only as whole labels/segments: "ups" is not in "groups".
        Assert.Null(F("https://groups.example/").BrandMentioned);
        Assert.Equal("ups", F("https://ups.track-parcel.example/").BrandMentioned);
        Assert.Equal(PhishingUrlFeatures.NoNearBrand, F("https://completely-unrelated.example/").BrandEditDistance);
    }

    [Fact]
    public void KeywordFeatures_AreCountedButNeverEnoughOnTheirOwn()
    {
        var f = F("https://example.test/account/verify/login?reset=1&payment=wallet&confirm=1&update=1");
        Assert.True(f.CredentialKeywordCount >= 5);
        Assert.True(f.FinancialKeywordCount >= 2);
        Assert.Contains("login", f.Keywords);
        Assert.Contains("wallet", f.Keywords);
        Assert.Equal(f.Keywords.OrderBy(k => k, StringComparer.Ordinal), f.Keywords); // stable order

        var analysis = Analyzer(model: null).Analyze(P("https://example.test/account/verify/login?reset=1"), PhishingAnalysisSettings.Default);
        Assert.False(analysis.IsDetection);
    }

    [Fact]
    public void Features_AreDeterministic_AndTheVectorMatchesTheNames()
    {
        const string url = "https://paypal.secure-login.example.xyz:8080/a/b?url=https%3A%2F%2Fx.example#f";
        var a = F(url).ToVector();
        var b = F(url).ToVector();
        Assert.Equal(a, b);
        Assert.Equal(PhishingUrlFeatures.FeatureNames.Count, a.Length);
        Assert.All(a, v => Assert.True(double.IsFinite(v)));
        Assert.Equal(PhishingUrlFeatures.FeatureNames.Count, PhishingUrlFeatures.FeatureNames.Distinct().Count());
    }

    // =====================================================================
    // Threat feeds
    // =====================================================================

    private const string PhishTankCsv =
        "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n" +
        "1,https://paypa1-secure.example/signin?x=1,http://d/1,2026-10-05T00:00:00+00:00,yes,2026-10-05T01:00:00+00:00,yes,PayPal\n" +
        "2,\"https://login.bank-verify.example/a,b\",http://d/2,t,yes,t,yes,Other\n" +
        "3,https://sites.google.com/view/fake-login,http://d/3,t,yes,t,yes,Other\n" +
        "4,https://victim.github.io/office/,http://d/4,t,yes,t,yes,Microsoft\n" +
        "5,https://not-verified.example/,http://d/5,t,no,t,yes,Other\n" +
        "6,https://offline.example/,http://d/6,t,yes,t,no,Other\n" +
        "7,http://192.168.1.10/phish,http://d/7,t,yes,t,yes,Other\n" +
        "8,not a url,http://d/8,t,yes,t,yes,Other\n" +
        "9,https://docs.google.com/forms/d/e/abc/viewform,http://d/9,t,yes,t,yes,Other\n";

    [Fact]
    public void PhishTankParser_KeepsVerifiedOnlineEntries_HostLevelOnlyForAttackerDomains()
    {
        var p = PhishTankFeedParser.Parse(PhishTankCsv);
        Assert.Equal(9, p.Lines);
        Assert.Equal(4, p.Rejected); // not verified, offline, private IP, not a URL
        Assert.Contains("paypa1-secure.example/signin?x=1", p.UrlKeys);
        Assert.Contains("login.bank-verify.example/a,b", p.UrlKeys); // quoted CSV field with a comma
        Assert.Contains("sites.google.com/view/fake-login", p.UrlKeys);
        Assert.Contains("paypa1-secure.example", p.Hosts);
        Assert.Contains("login.bank-verify.example", p.Hosts);
        Assert.DoesNotContain("sites.google.com", p.Hosts);       // shared platform: exact URL only
        Assert.DoesNotContain("victim.github.io", p.Hosts);       // shared hosting: exact URL only
        Assert.DoesNotContain("docs.google.com", p.Hosts);        // brand's own domain: exact URL only
    }

    [Fact]
    public void PhishTankParser_RejectsAFileWithoutAUrlColumn() =>
        Assert.Throws<InvalidDataException>(() => PhishTankFeedParser.Parse("a,b,c\n1,2,3\n"));

    [Fact]
    public void UrlhausParser_RejectsPoisonedPrivateEntries()
    {
        var (hosts, lines) = PhishingBlocklistFeed.ParseHosts(
            "http://localhost/x\nhttp://10.0.0.1/x\nhttp://192.168.0.1/\nhttp://[::1]/\nhttp://ok.example/a\n" +
            "http://" + new string('a', 300) + ".example/\n");
        Assert.Equal(6, lines);
        Assert.Equal(new[] { "ok.example" }, hosts.ToArray());
    }

    [Theory]
    [InlineData(null, null, PhishTankFeed.DefaultFeedUrl)]
    [InlineData("", "  ", PhishTankFeed.DefaultFeedUrl)]
    [InlineData("", "abc123KEY", "https://data.phishtank.com/data/abc123KEY/online-valid.csv")]
    [InlineData("", "../../evil", PhishTankFeed.DefaultFeedUrl)] // a key can't inject a path
    [InlineData("https://mirror.example/pt.csv", "abc", "https://mirror.example/pt.csv")]
    public void PhishTankFeedUrl(string? configured, string? key, string expected) =>
        Assert.Equal(expected, PhishTankFeed.FeedUrlFor(configured, key));

    private sealed class FeedServer : HttpMessageHandler
    {
        public Queue<Func<HttpResponseMessage>> Responses { get; } = new();
        public int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(Responses.Count > 0 ? Responses.Dequeue()() : new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        }

        public void Ok(string body) => Responses.Enqueue(() => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
    }

    [Fact]
    public async Task Feed_RefreshCachesAtomically_RestartLoadsTheCache_FailuresKeepTheLastList()
    {
        var server = new FeedServer();
        var feed = new PhishTankFeed(NullLogger.Instance, new HttpClient(server), _dir);
        Assert.False(feed.HasEverLoaded);

        server.Ok(PhishTankCsv);
        await feed.RefreshAsync("https://feed.example/pt.csv", CancellationToken.None);
        Assert.True(feed.ContainsUrlKey("paypa1-secure.example/signin?x=1"));
        Assert.True(File.Exists(Path.Combine(_dir, "phishtank.cache")));
        Assert.False(File.Exists(Path.Combine(_dir, "phishtank.cache.tmp")));

        // Restart: the new instance serves the cached list before any download.
        var restarted = new PhishTankFeed(NullLogger.Instance, new HttpClient(new FeedServer()), _dir);
        Assert.True(restarted.HasEverLoaded);
        Assert.Equal(feed.UrlCount, restarted.UrlCount);
        Assert.True(restarted.ContainsHost("paypa1-secure.example"));

        // A failed download and an empty/garbage download both keep the list.
        await restarted.RefreshAsync("https://feed.example/pt.csv", CancellationToken.None); // 503
        server.Ok("phish_id,url,verified,online\n");
        await feed.RefreshAsync("https://feed.example/pt.csv", CancellationToken.None);
        Assert.True(restarted.ContainsHost("paypa1-secure.example"));
        Assert.True(feed.ContainsHost("paypa1-secure.example"));
    }

    [Fact]
    public async Task Feed_OversizedDownloadIsRefused()
    {
        var server = new FeedServer();
        server.Responses.Enqueue(() =>
        {
            var content = new StringContent("x");
            content.Headers.ContentLength = ThreatFeed.MaxDownloadBytes + 1;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        });
        var feed = new PhishingBlocklistFeed(NullLogger.Instance, new HttpClient(server), _dir);
        await feed.RefreshAsync("https://feed.example/u.txt", CancellationToken.None);
        Assert.False(feed.HasEverLoaded);
    }

    [Fact]
    public void Feed_ACorruptOrForeignCacheIsIgnored()
    {
        File.WriteAllText(Path.Combine(_dir, "urlhaus.cache"), "h evil.example\n");
        Assert.False(new PhishingBlocklistFeed(NullLogger.Instance, new HttpClient(), _dir).HasEverLoaded);
        File.WriteAllText(Path.Combine(_dir, "urlhaus.cache"), "# aegis-threat-feed v1 source=urlhaus fetched=garbage\nh evil.example\n");
        Assert.False(new PhishingBlocklistFeed(NullLogger.Instance, new HttpClient(), _dir).HasEverLoaded);
    }

    [Fact]
    public async Task Feed_StaleAfterItStopsRefreshing()
    {
        var server = new FeedServer();
        server.Ok("http://listed.example/x\n");
        var feed = new PhishingBlocklistFeed(NullLogger.Instance, new HttpClient(server), _dir);
        await feed.RefreshAsync("https://feed.example/u.txt", CancellationToken.None);
        Assert.False(feed.IsStale(TimeSpan.FromHours(48), DateTime.UtcNow));
        Assert.True(feed.IsStale(TimeSpan.FromHours(48), DateTime.UtcNow.AddHours(49)));
    }

    // =====================================================================
    // Model loading
    // =====================================================================

    // A small synthetic model over the real feature list: weight only on
    // brand impersonation, brand+keyword, credential keywords and an IP
    // host, so tests know exactly what it will say.
    private string WriteSyntheticModel(Action<PhishingModelFile>? mutate = null)
    {
        var n = PhishingUrlFeatures.FeatureNames.Count;
        var weights = new double[n];
        void W(string name, double w) => weights[PhishingUrlFeatures.FeatureNames.ToList().IndexOf(name)] = w;
        W("brand_mentioned_not_official", 2.5);
        W("brand_keyword_combo", 2.0);
        W("credential_keyword_count", 1.0);
        W("is_ipv4", 1.5);
        var file = new PhishingModelFile
        {
            Format = PhishingMlModel.Format,
            ModelVersion = "synthetic-test",
            FeatureVersion = PhishingUrlFeatures.FeatureVersion,
            Algorithm = "logistic_regression",
            FeatureNames = PhishingUrlFeatures.FeatureNames.ToList(),
            Means = Enumerable.Repeat(0.0, n).ToList(),
            Stds = Enumerable.Repeat(1.0, n).ToList(),
            Weights = weights.ToList(),
            Bias = -3.0,
            MlOnlyThreshold = 0.9,
        };
        mutate?.Invoke(file);
        var path = Path.Combine(_dir, $"model-{Guid.NewGuid():N}.json");
        // Named literals so a NaN weight can be written at all (the loader
        // must still reject it).
        File.WriteAllText(path, JsonSerializer.Serialize(file,
            new JsonSerializerOptions { NumberHandling = System.Text.Json.Serialization.JsonNumberHandling.AllowNamedFloatingPointLiterals }));
        return path;
    }

    private PhishingMlModel SyntheticModel() => PhishingMlModel.Load(WriteSyntheticModel(), expectedSha256: null);

    [Fact]
    public void Model_LoadsAndPredictsDeterministically()
    {
        var model = SyntheticModel();
        Assert.True(model.IsLoaded);
        Assert.Equal("synthetic-test", model.ModelVersion);
        var phishy = model.Predict(F("https://paypal.account-verify.example/login"))!;
        var benign = model.Predict(F("https://docs.example.org/guide/install"))!;
        Assert.True(phishy.Probability > 0.9, $"{phishy.Probability}");
        Assert.True(benign.Probability < 0.1, $"{benign.Probability}");
        var again = model.Predict(F("https://paypal.account-verify.example/login"))!;
        Assert.Equal(phishy.Probability, again.Probability);
        Assert.Equal(phishy.TopContributions, again.TopContributions);
        // account+verify+login = 3 credential keywords (weight 1 each) outweigh brand impersonation (2.5).
        Assert.Equal(new[] { "credential_keyword_count", "brand_mentioned_not_official", "brand_keyword_combo" },
            phishy.TopContributions.Select(t => t.Feature));
    }

    [Fact]
    public void Model_MissingCorruptTamperedOrIncompatible_IsUnavailable_NeverThrows()
    {
        Assert.Equal(PhishingModelStatus.Missing, PhishingMlModel.Load(Path.Combine(_dir, "none.json"), null).Status);

        var garbage = Path.Combine(_dir, "garbage.json");
        File.WriteAllText(garbage, "{ not json");
        Assert.Equal(PhishingModelStatus.Corrupt, PhishingMlModel.Load(garbage, null).Status);

        Assert.Equal(PhishingModelStatus.IntegrityMismatch,
            PhishingMlModel.Load(WriteSyntheticModel(), expectedSha256: new string('0', 64)).Status);

        Assert.Equal(PhishingModelStatus.Incompatible,
            PhishingMlModel.Load(WriteSyntheticModel(f => f.FeatureVersion = "lexical-v0"), null).Status);
        Assert.Equal(PhishingModelStatus.Incompatible,
            PhishingMlModel.Load(WriteSyntheticModel(f => f.FeatureNames[0] = "renamed"), null).Status);
        Assert.Equal(PhishingModelStatus.Corrupt,
            PhishingMlModel.Load(WriteSyntheticModel(f => f.Weights[3] = double.NaN), null).Status);
        Assert.Equal(PhishingModelStatus.Corrupt,
            PhishingMlModel.Load(WriteSyntheticModel(f => f.Stds[0] = 0), null).Status);
        Assert.Equal(PhishingModelStatus.Corrupt,
            PhishingMlModel.Load(WriteSyntheticModel(f => f.Weights.RemoveAt(0)), null).Status);

        var big = Path.Combine(_dir, "big.json");
        File.WriteAllBytes(big, new byte[PhishingMlModel.MaxFileBytes + 1]);
        Assert.Equal(PhishingModelStatus.Corrupt, PhishingMlModel.Load(big, null).Status);

        Assert.Null(PhishingMlModel.Unavailable(PhishingModelStatus.Missing, "x").Predict(F("https://example.test/")));
    }

    [Fact]
    public void ShippedModel_LoadsWithThePinnedHash_AndSeparatesObviousCases()
    {
        var model = PhishingMlModel.LoadDefault();
        Assert.True(model.IsLoaded, model.Reason);
        Assert.Equal(PhishingModelManifest.ModelVersion, model.ModelVersion);
        Assert.InRange(model.MlOnlyThreshold, 0.5, 1.0);

        string[] phishing =
        {
            "http://198.51.100.23/paypal.com/webscr/login/verify-account.php?cmd=_login",
            "https://secure-paypal-account-verify.example.xyz/signin/update/billing",
            "https://microsoft-office365-login.example.top/owa/auth/login.php?email=user",
            "http://appleid.apple.com-verify-account.example.icu/login/confirm",
        };
        string[] benign =
        {
            "https://en.wikipedia.org/wiki/Logistic_regression",
            "https://www.bbc.co.uk/news/technology",
            "https://github.com/dotnet/runtime/issues",
            "https://docs.python.org/3/library/urllib.parse.html",
        };
        foreach (var u in phishing) Assert.True(model.Predict(F(u))!.Probability > 0.5, u);
        foreach (var u in benign) Assert.True(model.Predict(F(u))!.Probability < 0.5, u);
    }

    [Theory]
    [InlineData("https://www.bbc.com/")]
    [InlineData("https://stackoverflow.com/")]
    [InlineData("https://chatgpt.com/")]
    [InlineData("https://portal.nust.edu.pk/login")]
    public void ShippedModel_OrdinarySites_GetNoWarning(string url)
    {
        var a = Analyzer(PhishingMlModel.LoadDefault()).Analyze(P(url), S);
        Assert.True(a.MlScore > PhishingAnalyzer.SuspiciousMlThreshold, "the score alone would have warned");
        Assert.False(a.IsSuspicious || a.IsDetection);
    }

    // =====================================================================
    // Analyzer: detection rules, scores, fallbacks
    // =====================================================================

    private static PhishingAnalyzer Analyzer(PhishingMlModel? model, Func<string, bool>? isKnownBad = null) =>
        new(new HostPredicateThreatLookup(isKnownBad ?? (_ => false)),
            () => model ?? PhishingMlModel.Unavailable(PhishingModelStatus.Missing, "test: no model"));

    private static readonly PhishingAnalysisSettings S = PhishingAnalysisSettings.Default;

    [Fact]
    public void FeedListing_IsAHighConfidenceCriticalDetection()
    {
        var a = Analyzer(null, h => h == "listed.example").Analyze(P("https://listed.example/x"), S);
        Assert.True(a.IsDetection);
        Assert.Equal((PhishingUrlMatchType.Blocklist, "urlhaus"), (a.MatchType, a.BlocklistSource));
        Assert.True(a.Confidence >= 0.97);
        Assert.Equal("critical", a.RiskBand);
        Assert.Contains(a.Evidence, e => e.Code == "threat_feed:urlhaus");
    }

    [Fact]
    public async Task PhishTankUrlListing_ViaTheRealFeedSet()
    {
        var server = new FeedServer();
        server.Ok(PhishTankCsv);
        var phishTank = new PhishTankFeed(NullLogger.Instance, new HttpClient(server), null);
        await phishTank.RefreshAsync("https://feed.example/pt.csv", CancellationToken.None);
        var feeds = new PhishingThreatFeeds(new PhishingBlocklistFeed(NullLogger.Instance, new HttpClient(), null), phishTank);
        var analyzer = new PhishingAnalyzer(feeds, () => PhishingMlModel.Unavailable(PhishingModelStatus.Missing, "x"));

        var exact = analyzer.Analyze(P("https://sites.google.com/view/fake-login"), S);
        Assert.Equal((true, "phishtank", 0.99), (exact.IsDetection, exact.BlocklistSource, exact.Confidence));
        Assert.False(analyzer.Analyze(P("https://sites.google.com/view/team-handbook"), S).IsDetection); // same platform, other page
        Assert.True(analyzer.Analyze(P("https://paypa1-secure.example/another/page"), S).IsDetection);  // attacker host

        var off = S with { PhishTankEnabled = false };
        Assert.False(analyzer.Analyze(P("https://sites.google.com/view/fake-login"), off).IsDetection);
    }

    [Theory]
    [InlineData("https://paypa1.com/", "typosquat")]
    [InlineData("https://paypal-login.example/", "brand_keyword")]
    public void TyposquatRules_StillDetect_WithStructuredEvidence(string url, string evidenceCode)
    {
        var a = Analyzer(null).Analyze(P(url), S);
        Assert.True(a.IsDetection);
        Assert.Equal(PhishingUrlMatchType.Typosquat, a.MatchType);
        Assert.Equal("paypal.com", a.MatchedBrand);
        Assert.Contains(a.Evidence, e => e.Code == evidenceCode);
        Assert.InRange(a.Confidence, 0.6, 0.99);
    }

    [Fact]
    public void AnUnsureModelScore_IsALowRiskWarning_NotADetection()
    {
        // Synthetic model: IP host + 2 credential keywords = p 0.62, below the 0.9 threshold.
        var analyzer = Analyzer(SyntheticModel());
        var a = analyzer.Analyze(P("http://198.51.100.23/login/verify"), S, priorDetections: 3);
        Assert.InRange(a.MlScore!.Value, PhishingAnalyzer.SuspiciousMlThreshold, 0.89);
        Assert.Equal((true, false, PhishingUrlMatchType.MlSuspicious), (a.IsSuspicious, a.IsDetection, a.MatchType!.Value));
        Assert.Equal("low", a.RiskBand);
        Assert.InRange(a.RiskScore, 0, PhishingAnalyzer.SuspiciousMaxRisk);
        Assert.Contains("not confirmed", a.Notes);

        // At the threshold it is a detection; below 0.5 it is nothing.
        var sure = analyzer.Analyze(P("http://198.51.100.23/login/verify/account/signin/password"), S);
        Assert.Equal((false, true, PhishingUrlMatchType.Ml), (sure.IsSuspicious, sure.IsDetection, sure.MatchType!.Value));
        var clean = analyzer.Analyze(P("https://docs.example.org/guide/install"), S);
        Assert.False(clean.IsSuspicious || clean.IsDetection);

        // The same kind of score without a concrete sign in the address is not worth a warning.
        var ordinary = analyzer.Analyze(P("https://www.example.org/login/verify/account/signin"), S);
        Assert.InRange(ordinary.MlScore!.Value, PhishingAnalyzer.SuspiciousMlThreshold, 0.89);
        Assert.Equal((false, false, null), (ordinary.IsSuspicious, ordinary.IsDetection, ordinary.MatchType));

        // The policy's settings apply to warnings too, and a rule match is never downgraded to one.
        Assert.False(analyzer.Analyze(P("http://198.51.100.23/login/verify"), S with { MinConfidence = 0.95 }).IsSuspicious);
        Assert.False(analyzer.Analyze(P("http://198.51.100.23/login/verify"), S with { MlEnabled = false }).IsSuspicious);
        var listed = Analyzer(SyntheticModel(), h => h == "198.51.100.23").Analyze(P("http://198.51.100.23/login/verify"), S);
        Assert.Equal((false, true, PhishingUrlMatchType.Blocklist), (listed.IsSuspicious, listed.IsDetection, listed.MatchType!.Value));
    }

    [Fact]
    public void RuleDetections_DoNotDependOnTheModel()
    {
        // Model missing: rules still decide, ML is reported unavailable.
        var a = Analyzer(null, h => h == "listed.example").Analyze(P("https://listed.example/"), S);
        Assert.True(a.IsDetection);
        Assert.Null(a.MlScore);
        Assert.Equal("unavailable:Missing", a.MlStatus);

        // ML disabled by policy: same.
        var b = Analyzer(SyntheticModel()).Analyze(P("https://paypa1.com/"), S with { MlEnabled = false });
        Assert.True(b.IsDetection);
        Assert.Equal("disabled", b.MlStatus);
        Assert.DoesNotContain(b.Evidence, e => e.Code == "ml_score");
    }

    [Fact]
    public void MlOnlyDetection_RequiresTheModelsThreshold_AndAPublicNonBrandHost()
    {
        var analyzer = Analyzer(SyntheticModel());
        var ml = analyzer.Analyze(P("https://paypal.account-verify.example/login"), S);
        Assert.True(ml.IsDetection);
        Assert.Equal((PhishingUrlMatchType.Ml, "paypal"), (ml.MatchType, ml.MatchedBrand));
        Assert.Contains(ml.Evidence, e => e.Code == "ml_score");
        Assert.True(ml.MlScore > 0.9);

        Assert.False(analyzer.Analyze(P("https://www.paypal.com/signin/account/verify"), S).IsDetection); // brand's own domain
        Assert.False(analyzer.Analyze(P("http://192.168.1.1/paypal/login"), S).IsDetection);            // private host
        var weak = analyzer.Analyze(P("https://example.test/login"), S);
        Assert.False(weak.IsDetection);
        Assert.True(weak.Confidence < 0.3);
    }

    [Fact]
    public void BenignUrls_GetLowConfidenceAndNoDetection()
    {
        var analyzer = Analyzer(SyntheticModel());
        foreach (var u in new[] { "https://docs.example.org/guide", "https://www.example.com/", "https://news.example.co.uk/world/2026" })
        {
            var a = analyzer.Analyze(P(u), S);
            Assert.False(a.IsDetection, u);
            Assert.True(a.Confidence <= 0.1, $"{u}: {a.Confidence}");
            Assert.Equal("low", a.RiskBand);
        }
    }

    [Fact]
    public void Scores_AreBounded_Deterministic_AndConfidenceIsNotRisk()
    {
        var analyzer = Analyzer(SyntheticModel(), h => h.EndsWith(".listed.example", StringComparison.Ordinal));
        var rng = new Random(7);
        string[] parts = { "login", "paypal", "a1", "verify", "x-y", "secure", "198.51.100.9", "bit.ly", "files" };
        for (var i = 0; i < 300; i++)
        {
            var host = i % 7 == 0 ? $"h{i}.listed.example" : string.Join('-', Enumerable.Range(0, 3).Select(_ => parts[rng.Next(parts.Length)])) + ".example";
            var url = PhishingUrlParser.TryParse($"https://{host}/{parts[rng.Next(parts.Length)]}/{parts[rng.Next(parts.Length)]}.exe?next=https://x.example");
            if (url is null) continue;
            var a = analyzer.Analyze(url, S);
            Assert.InRange(a.Confidence, 0, 0.99);
            Assert.InRange(a.RiskScore, 0, 100);
            Assert.Equal(PhishingRiskBands.For(a.RiskScore), a.RiskBand);
            if (a.Confidence < 0.5) Assert.True(a.RiskScore <= 49, $"{url.Host}: low confidence must not be high/critical risk");
            Assert.Equal(a.Confidence, analyzer.Analyze(url, S).Confidence);
        }

        // Same evidence, different danger: an executable download raises risk, not confidence.
        var page = Analyzer(null).Analyze(P("https://paypa1.com/account"), S);
        var download = Analyzer(null).Analyze(P("https://paypa1.com/account/update.exe"), S);
        Assert.True(download.RiskScore > page.RiskScore);
        Assert.True(download.Confidence >= page.Confidence);
    }

    [Fact]
    public void MoreIndependentEvidence_RaisesConfidence()
    {
        var analyzer = Analyzer(null);
        var one = analyzer.Analyze(P("https://paypa1.com/"), S);
        var many = analyzer.Analyze(P("http://paypa1.com:8080/account/verify/login.php?next=https://x.example"), S);
        Assert.True(many.Confidence > one.Confidence, $"{many.Confidence} vs {one.Confidence}");
    }

    [Fact]
    public void RepeatDetections_RaiseRisk()
    {
        var analyzer = Analyzer(null);
        var first = analyzer.Analyze(P("https://paypa1.com/"), S, priorDetections: 0);
        var again = analyzer.Analyze(P("https://paypa1.com/"), S, priorDetections: 2);
        Assert.Equal(first.RiskScore + 5, again.RiskScore);
        Assert.Equal(first.Confidence, again.Confidence);
    }

    [Fact]
    public void MinConfidence_DropsWeakDetections_ButKeepsStrongOnes()
    {
        var analyzer = Analyzer(SyntheticModel(), h => h == "listed.example");
        var strict = S with { MinConfidence = 0.95 }; // a feed listing scores 0.97
        Assert.True(analyzer.Analyze(P("https://listed.example/"), strict).IsDetection);
        Assert.False(analyzer.Analyze(P("https://paypa1.com/"), strict).IsDetection);
        Assert.True(analyzer.Analyze(P("https://paypa1.com/"), S).IsDetection); // default 0 keeps it
    }

    [Fact]
    public void Evidence_NeverCarriesTheUrlOrItsQuery()
    {
        var a = Analyzer(SyntheticModel(), _ => true).Analyze(
            P("https://paypal.account-verify.example/login?session=SECRETTOKEN&email=someone%40example.test"), S);
        var json = JsonSerializer.Serialize(a.Evidence);
        Assert.DoesNotContain("SECRETTOKEN", json);
        Assert.DoesNotContain("someone", json);
        Assert.DoesNotContain("/login", json);
        Assert.True(a.Evidence.Count <= PhishingAnalyzer.MaxEvidence);
        Assert.All(a.Evidence, e => Assert.True((e.Detail?.Length ?? 0) <= PhishingAnalyzer.MaxEvidenceDetail));
    }

    [Theory]
    [InlineData(null, null, null, null, true, true, 0.0, 0)]
    [InlineData(false, false, 0.6, 40, false, false, 0.6, 40)]
    [InlineData(null, null, 7.0, 500, true, true, 1.0, 100)]
    [InlineData(null, null, -1.0, -5, true, true, 0.0, 0)]
    public void Settings_FromPolicy_DefaultAndClamp(bool? ml, bool? pt, double? minC, int? minR, bool eMl, bool ePt, double eMinC, int eMinR)
    {
        var s = PhishingAnalysisSettings.From(ml is null && pt is null && minC is null && minR is null
            ? null
            : new PhishingConfig(ml, pt, minC, minR));
        Assert.Equal(new PhishingAnalysisSettings(eMl, ePt, eMinC, eMinR), s);
    }

    [Fact]
    public void PolicyJson_CarriesPhishingConfig()
    {
        var item = JsonSerializer.Deserialize<PolicyItem>(
            "{\"id\":\"p\",\"type\":\"detect_phishing_url\",\"enabled\":true,\"updated_at\":\"t\",\"phishing_config\":{\"ml_enabled\":false,\"min_alert_risk\":40}}")!;
        Assert.Equal(new PhishingConfig(MlEnabled: false, MinAlertRisk: 40), item.PhishingConfig);
        Assert.Null(JsonSerializer.Deserialize<PolicyItem>("{\"id\":\"p\",\"type\":\"x\",\"enabled\":true,\"updated_at\":\"t\"}")!.PhishingConfig);
    }

    // =====================================================================
    // Free-text extraction feeds the same pipeline
    // =====================================================================

    [Theory]
    [InlineData("see https://login.example.test:8443/a?b=c#d now", "login.example.test")]
    [InlineData("www.example.test/x?y=1", "www.example.test")]
    [InlineData("http://198.51.100.7:8080/i", "198.51.100.7")]
    public void FreeText_PortsQueriesFragments(string text, string host)
    {
        var h = Assert.Single(FreeTextUrlExtractor.Extract(text).Hosts);
        Assert.Equal(host, h.Host);
        Assert.NotNull(h.Url);
    }

    [Theory]
    [InlineData("invoice.pdf and setup.exe and archive.tar.gz")]
    [InlineData("http://")]
    [InlineData("https://.")]
    [InlineData("https://-/")]
    [InlineData("hxxp://evil[.]example")]
    public void FreeText_FileNamesAndBrokenUrls_AreNotUrls(string text) => Assert.Empty(FreeTextUrlExtractor.Extract(text).Hosts);

    [Fact]
    public void FreeText_ClassifiedThroughTheSamePipeline_WithScores()
    {
        var host = Assert.Single(FreeTextUrlExtractor.Extract("copy: https://paypa1.com/login?session=SYNTH").Hosts);
        var verdict = PhishingHostClassifier.Classify(host, Analyzer(SyntheticModel()), S);
        Assert.NotNull(verdict);
        Assert.Equal(PhishingUrlMatchType.Typosquat, verdict!.MatchType);
        Assert.NotNull(verdict.Confidence);
        Assert.NotNull(verdict.RiskScore);
        var finding = TextFinding.FromPhishing(verdict);
        Assert.Equal(("paypa1.com", verdict.Confidence, verdict.RiskScore), (finding.Host, finding.Confidence, finding.RiskScore));
        Assert.DoesNotContain("SYNTH", JsonSerializer.Serialize(finding));
    }
}
