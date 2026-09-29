using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

public class FreeTextUrlExtractorTests
{
    private static List<string> Hosts(string? text) =>
        FreeTextUrlExtractor.Extract(text).Hosts.Select(h => h.Host).ToList();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("no links here, just report.pdf and v1.2.3 and e.g. stuff")]
    [InlineData("example.com without a scheme is not matched")]
    public void NoUrls(string? text) => Assert.Empty(Hosts(text));

    [Fact]
    public void FindsHttpHttpsAndWww()
    {
        var hosts = Hosts("see https://Login.Example.test/path?q=1 and http://other.test and www.third.test/x");
        Assert.Equal(new[] { "login.example.test", "other.test", "www.third.test" }, hosts);
    }

    [Fact]
    public void KeepsOnlyTheHost_NotPathOrQuery()
    {
        var h = Assert.Single(FreeTextUrlExtractor.Extract("https://a.test/reset?token=SECRET&email=x@y.test#frag").Hosts);
        Assert.Equal("a.test", h.Host);
    }

    [Theory]
    [InlineData("(https://a.test/x).", "a.test")]
    [InlineData("\"https://a.test\",", "a.test")]
    [InlineData("go to https://a.test!", "a.test")]
    [InlineData("https://a.test.", "a.test")]
    [InlineData("<https://a.test>", "a.test")]
    [InlineData("https://en.wiki.test/wiki/Foo_(bar)", "en.wiki.test")]
    public void TrimsSurroundingPunctuation(string text, string expected) =>
        Assert.Equal(new[] { expected }, Hosts(text));

    [Fact]
    public void UserinfoTrick_ResolvesToRealHost()
    {
        Assert.Equal(new[] { "evil.test" }, Hosts("https://paypal.com@evil.test/login"));
    }

    [Fact]
    public void TrailingRootDot_Normalized()
    {
        Assert.Equal(new[] { "evil.test" }, Hosts("http://EVIL.test./x"));
    }

    [Fact]
    public void Ipv4Host_Kept()
    {
        Assert.Equal(new[] { "198.51.100.7" }, Hosts("http://198.51.100.7:8080/i"));
    }

    [Theory]
    [InlineData("ftp://files.test/x")]
    [InlineData("javascript:alert(1)")]
    [InlineData("file:///C:/x.txt")]
    [InlineData("data:text/html,hi")]
    [InlineData("hxxp://evil[.]test")]
    [InlineData("http://intranet/x")]
    [InlineData("http://[::1]/x")]
    [InlineData("https://")]
    [InlineData("http://-/")]
    public void IgnoresUnsupportedOrMalformed(string text) => Assert.Empty(Hosts(text));

    [Fact]
    public void DeduplicatesCaseInsensitively()
    {
        Assert.Equal(new[] { "a.test" }, Hosts("https://a.test/1 HTTPS://A.TEST/2 http://a.test"));
    }

    [Fact]
    public void Idn_ProvidesPunycodeForm()
    {
        var h = Assert.Single(FreeTextUrlExtractor.Extract("https://b\u00FCcher.test/").Hosts);
        Assert.Equal("xn--bcher-kva.test", h.IdnHost);
    }

    [Fact]
    public void CapsHostCount()
    {
        var text = string.Join(' ', Enumerable.Range(0, 100).Select(i => $"https://h{i}.test/"));
        var r = FreeTextUrlExtractor.Extract(text);
        Assert.Equal(FreeTextUrlExtractor.MaxHosts, r.Hosts.Count);
        Assert.True(r.Truncated);
    }

    [Fact]
    public void CapsInputLength()
    {
        var text = new string('a', FreeTextUrlExtractor.MaxInputChars) + " https://late.test/";
        var r = FreeTextUrlExtractor.Extract(text);
        Assert.Empty(r.Hosts);
        Assert.True(r.Truncated);
    }

    [Fact]
    public void SkipsOverlongCandidate()
    {
        var r = FreeTextUrlExtractor.Extract("https://long.test/" + new string('x', 5000) + " https://ok.test");
        Assert.Equal(new[] { "ok.test" }, r.Hosts.Select(h => h.Host));
        Assert.True(r.Truncated);
    }

    [Fact]
    public void HostileInput_DoesNotThrow()
    {
        var junk = string.Concat(Enumerable.Repeat("http://\0\uFFFD\uD800%%%@@@:::///", 2000));
        var ex = Record.Exception(() => FreeTextUrlExtractor.Extract(junk));
        Assert.Null(ex);
    }
}

public class PhishingHostClassifierTests
{
    private static ExtractedUrlHost H(string text) => Assert.Single(FreeTextUrlExtractor.Extract(text).Hosts);

    [Fact]
    public void BlocklistHit()
    {
        var v = PhishingHostClassifier.Classify(H("http://bad.test/x"), h => h == "bad.test");
        Assert.NotNull(v);
        Assert.Equal(PhishingUrlMatchType.Blocklist, v!.MatchType);
        Assert.Equal(PhishingBlocklistFeed.SourceName, v.BlocklistSource);
        Assert.Null(v.MatchedBrand);
    }

    [Fact]
    public void BlocklistHit_ViaPunycodeSpelling()
    {
        var v = PhishingHostClassifier.Classify(H("https://b\u00FCcher.test/"), h => h == "xn--bcher-kva.test");
        Assert.Equal(PhishingUrlMatchType.Blocklist, v?.MatchType);
    }

    [Fact]
    public void BlocklistHit_WorksWithRealFeedParsing()
    {
        // Same normalization on both sides: feed text parsed by the real
        // ParseHosts, clipboard text by the extractor.
        var (hosts, _) = PhishingBlocklistFeed.ParseHosts("http://Malicious-Example.test/payload.exe\n");
        var v = PhishingHostClassifier.Classify(H("copy this: HTTPS://malicious-example.TEST/other"), hosts.Contains);
        Assert.Equal(PhishingUrlMatchType.Blocklist, v?.MatchType);
    }

    [Fact]
    public void TyposquatHit_WhenNotOnBlocklist()
    {
        var v = PhishingHostClassifier.Classify(H("https://paypa1.com/login"), _ => false);
        Assert.Equal(PhishingUrlMatchType.Typosquat, v?.MatchType);
        Assert.Equal("paypal.com", v!.MatchedBrand);
        Assert.Null(v.BlocklistSource);
    }

    [Fact]
    public void BlocklistTakesPrecedenceOverTyposquat()
    {
        var v = PhishingHostClassifier.Classify(H("https://paypa1.com/"), _ => true);
        Assert.Equal(PhishingUrlMatchType.Blocklist, v?.MatchType);
    }

    [Theory]
    [InlineData("https://www.paypal.com/signin")]
    [InlineData("https://example.test/")]
    public void CleanHost_NoVerdict(string url) =>
        Assert.Null(PhishingHostClassifier.Classify(H(url), _ => false));
}
