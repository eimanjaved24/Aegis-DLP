using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Covers TyposquatHeuristic's two documented rules directly -- see that
// class's remarks before assuming a pass/fail here says anything about
// real-world phishing coverage. This is testing "does the heuristic do
// exactly what its own rules say it does", not "does this catch phishing".
public class TyposquatHeuristicTests
{
    // --- True positives -----------------------------------------------

    [Theory]
    [InlineData("paypa1.com", "paypal.com")]   // Rule 1: single character substitution (l -> 1)
    [InlineData("gogle.com", "google.com")]    // Rule 1: single character deletion
    [InlineData("microsft.com", "microsoft.com")] // Rule 1: single character deletion
    [InlineData("appple.com", "apple.com")]    // Rule 1: single character insertion
    public void Check_FlagsKnownEditDistanceTyposquats(string host, string expectedBrand)
    {
        var result = TyposquatHeuristic.Check(host);

        Assert.True(result.IsMatch, $"expected '{host}' to be flagged as a typosquat of '{expectedBrand}'");
        Assert.Equal(expectedBrand, result.MatchedBrand);
    }

    [Theory]
    [InlineData("paypal-login.com")]
    [InlineData("secure-paypal-verify.net")]
    [InlineData("paypal-account-confirm.com")]
    public void Check_FlagsBrandNamePlusSuspiciousKeyword(string host)
    {
        var result = TyposquatHeuristic.Check(host);

        Assert.True(result.IsMatch, $"expected '{host}' to be flagged (brand name + suspicious keyword)");
        Assert.Equal("paypal.com", result.MatchedBrand);
    }

    // --- True negatives -------------------------------------------------

    [Theory]
    [InlineData("paypal.com")]           // the real brand domain itself
    [InlineData("accounts.google.com")]  // a legitimate subdomain of a real brand
    [InlineData("www.apple.com")]
    public void Check_DoesNotFlagTheRealBrandOrItsSubdomains(string host)
    {
        var result = TyposquatHeuristic.Check(host);
        Assert.False(result.IsMatch, $"'{host}' is the real brand (or a subdomain of it) and must never be flagged");
    }

    [Theory]
    [InlineData("wikipedia.org")]
    [InlineData("example.com")]
    [InlineData("anthropic.com")]
    public void Check_DoesNotFlagUnrelatedLegitimateDomains(string host)
    {
        var result = TyposquatHeuristic.Check(host);
        Assert.False(result.IsMatch, $"'{host}' is unrelated to every known brand and must not be flagged");
    }

    [Fact]
    public void Check_DoesNotFlagASuspiciousKeywordAloneWithoutABrandName()
    {
        // Rule 2 requires BOTH a brand name and a keyword -- a domain that
        // is just generically "secure"/"login"-flavored without
        // impersonating a specific known brand is not what this heuristic
        // targets.
        var result = TyposquatHeuristic.Check("secure-login-portal.com");
        Assert.False(result.IsMatch);
    }

    // --- Edge case: a legitimate domain that genuinely contains a brand
    //     substring, but not a suspicious keyword -- must not false-
    //     positive on substring presence alone. -----------------------
    [Fact]
    public void Check_DoesNotFlagALegitimateDomainThatMerelyContainsABrandSubstring()
    {
        // githubusercontent.com is a real, legitimate GitHub-operated
        // domain that contains "github" as a substring but has no
        // suspicious keyword alongside it -- Rule 2 must not fire here.
        var result = TyposquatHeuristic.Check("githubusercontent.com");
        Assert.False(result.IsMatch);
    }

    // --- Edge case, stated as a known/accepted limitation, not a bug:
    //     a short single-character-edit domain will be flagged even if it
    //     turns out to be an unrelated legitimate name. This is exactly
    //     the tradeoff TyposquatHeuristic's own header comment documents
    //     -- Rule 1 cannot tell "malicious typosquat" apart from
    //     "coincidentally similar real name" on its own. -----------------
    [Fact]
    public void Check_Rule1CanFalsePositiveOnACoincidentallySimilarName_DocumentedTradeoff()
    {
        var result = TyposquatHeuristic.Check("paypab.com"); // 1 edit from paypal.com
        Assert.True(result.IsMatch, "documents Rule 1's stated false-positive tradeoff -- see class remarks");
        Assert.Equal("paypal.com", result.MatchedBrand);
    }

    [Fact]
    public void Check_ReturnsNoMatchForNullOrEmptyHost()
    {
        Assert.False(TyposquatHeuristic.Check("").IsMatch);
    }
}
