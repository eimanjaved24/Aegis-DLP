using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Covers PhishingBlocklistFeed.ParseHosts -- the pure parsing logic
// extracted from RefreshAsync specifically so it's testable without a
// real network call to the live URLhaus feed. This does NOT test that
// the real feed is reachable or that its current content is accurate --
// see the root README's "Verifying it's working" section for the live,
// real-feed verification that was actually run for this milestone.
public class PhishingBlocklistFeedTests
{
    // Small fixture mirroring URLhaus's real text_online format: a
    // '#'-prefixed comment header, blank lines, and one URL per line.
    private const string SampleFeedText =
        "# abuse.ch URLhaus Suspicious/Malicious URL feed\n" +
        "# This feed is public and free to use.\n" +
        "\n" +
        "http://malicious-example-1.test/payload.exe\n" +
        "http://malicious-example-1.test/other-path\n" + // same host, second URL -- should collapse to one host
        "https://malicious-example-2.test/i\n" +
        "\n" +
        "http://198.51.100.7:8080/i\n"; // raw IP:port host -- still a valid Uri.Host

    [Fact]
    public void ParseHosts_ExtractsDistinctHostsFromRealFeedShapedText()
    {
        var (hosts, lineCount) = PhishingBlocklistFeed.ParseHosts(SampleFeedText);

        Assert.Equal(4, lineCount); // 4 non-comment, non-blank lines
        Assert.Equal(3, hosts.Count); // 2 collapse to 1 host + 2 more distinct hosts
        Assert.Contains("malicious-example-1.test", hosts);
        Assert.Contains("malicious-example-2.test", hosts);
        Assert.Contains("198.51.100.7", hosts);
    }

    [Fact]
    public void ParseHosts_SkipsCommentAndBlankLines()
    {
        var (hosts, lineCount) = PhishingBlocklistFeed.ParseHosts("# just a comment\n\n\n");
        Assert.Equal(0, lineCount);
        Assert.Empty(hosts);
    }

    [Fact]
    public void ParseHosts_SkipsMalformedLinesWithoutThrowing()
    {
        // "not-a-url-at-all" has no scheme, so Uri.TryCreate(..., Absolute, ...)
        // fails -- ParseHosts must skip it, not throw, and still count it
        // as a parsed line (it wasn't blank/a comment) for the diagnostic
        // line count RefreshAsync logs.
        var (hosts, lineCount) = PhishingBlocklistFeed.ParseHosts("not-a-url-at-all\nhttp://real-host.test/x\n");
        Assert.Equal(2, lineCount);
        Assert.Single(hosts);
        Assert.Contains("real-host.test", hosts);
    }

    [Fact]
    public void ParseHosts_ReturnsEmptySetForEmptyInput()
    {
        var (hosts, lineCount) = PhishingBlocklistFeed.ParseHosts("");
        Assert.Equal(0, lineCount);
        Assert.Empty(hosts);
    }

    // Host matching is case-insensitive, same convention as every other
    // host/domain comparison in this agent (BrowserAddressBarReader,
    // UploadDomainMatchlist) -- two lines whose hosts differ only by case
    // must collapse to a single set entry.
    [Fact]
    public void ParseHosts_HostSetIsCaseInsensitive()
    {
        var (hosts, lineCount) = PhishingBlocklistFeed.ParseHosts(
            "http://Malicious-Example.TEST/x\nhttp://malicious-example.test/y\n");

        Assert.Equal(2, lineCount);
        Assert.Single(hosts);
        Assert.Contains(hosts, h => string.Equals(h, "malicious-example.test", StringComparison.OrdinalIgnoreCase));
    }
}
