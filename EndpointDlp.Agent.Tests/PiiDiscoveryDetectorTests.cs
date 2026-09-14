using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

public class PiiDiscoveryDetectorTests
{
    // All detectors off, no custom rules -- the "everything disabled"
    // baseline several tests below start from and selectively enable one
    // flag at a time, so a test only exercises the one detector it names.
    private static readonly PiiDiscoveryDetector.DetectorConfig AllOff =
        new(CardNumber: false, Iban: false, NationalId: false, Phone: false, PassportNumber: false);

    // --- card_number (Luhn) --------------------------------------------

    [Fact]
    public void CardNumber_ValidLuhn_IsDetected()
    {
        var config = AllOff with { CardNumber = true };
        // Visa's own published test number -- genuinely Luhn-valid, no
        // suppressive keyword nearby in this string.
        var matches = PiiDiscoveryDetector.Scan("Card on file: 4111 1111 1111 1111", config);

        var match = Assert.Single(matches);
        Assert.Equal("card_number", match.DetectionType);
        Assert.True(match.HasChecksum);
        Assert.True(match.ChecksumValid);
        Assert.Equal("4111 **** **** 1111", match.MaskedValue);
    }

    [Fact]
    public void CardNumber_FailsLuhn_IsNotDetected()
    {
        // Same shape/length as a real card number, last digit changed so
        // the Luhn check fails -- this is the "random 16-digit numbers
        // that aren't real credit cards" false-positive vector from the
        // scope doc.
        var config = AllOff with { CardNumber = true };
        var matches = PiiDiscoveryDetector.Scan("Reference number: 4111 1111 1111 1112", config);

        Assert.Empty(matches);
    }

    [Fact]
    public void CardNumber_ValidLuhnButNearTestKeyword_IsSuppressed()
    {
        // Luhn-valid (it's the same Visa test number), but "test" sits in
        // the surrounding context window -- must be suppressed even
        // though the checksum passes. This is exactly the case the
        // source branch's header comment calls out: a checksum-valid
        // value can still be an obvious documentation/test placeholder.
        var config = AllOff with { CardNumber = true };
        var matches = PiiDiscoveryDetector.Scan("Sample test card: 4111 1111 1111 1111 (do not charge)", config);

        Assert.Empty(matches);
    }

    [Fact]
    public void CardNumber_Disabled_IsNotDetectedEvenWhenValid()
    {
        var matches = PiiDiscoveryDetector.Scan("Card on file: 4111 1111 1111 1111", AllOff);
        Assert.Empty(matches);
    }

    // --- iban (mod-97) ---------------------------------------------------

    [Fact]
    public void Iban_ValidChecksum_IsDetected()
    {
        var config = AllOff with { Iban = true };
        // Well-known published example IBAN (UK format), genuinely
        // mod-97 valid.
        var matches = PiiDiscoveryDetector.Scan("Beneficiary IBAN: GB29NWBK60161331926819", config);

        var match = Assert.Single(matches);
        Assert.Equal("iban", match.DetectionType);
        Assert.True(match.ChecksumValid);
    }

    [Fact]
    public void Iban_InvalidChecksum_IsNotDetected()
    {
        // Same shape, last digit changed -- shape matches but mod-97
        // fails, same false-positive-rejection principle as the card
        // number test above.
        var config = AllOff with { Iban = true };
        var matches = PiiDiscoveryDetector.Scan("Beneficiary IBAN: GB29NWBK60161331926818", config);

        Assert.Empty(matches);
    }

    // --- national_id (CNIC -- no checksum, shape only) -------------------

    [Fact]
    public void NationalId_ValidShape_IsDetected()
    {
        var config = AllOff with { NationalId = true };
        var matches = PiiDiscoveryDetector.Scan("CNIC: 42101-1234567-1", config);

        var match = Assert.Single(matches);
        Assert.Equal("national_id", match.DetectionType);
        Assert.False(match.HasChecksum); // CNIC has no checksum digit, documented as a stated limitation
        Assert.Equal("42101-****567-1", match.MaskedValue);
    }

    [Fact]
    public void NationalId_NearSampleKeyword_IsSuppressed()
    {
        var config = AllOff with { NationalId = true };
        var matches = PiiDiscoveryDetector.Scan("Sample CNIC for the form template: 42101-1234567-1", config);

        Assert.Empty(matches);
    }

    // --- phone -------------------------------------------------------------

    [Fact]
    public void Phone_ValidShape_IsDetected()
    {
        var config = AllOff with { Phone = true };
        var matches = PiiDiscoveryDetector.Scan("Call me at 03001234567 after 5pm.", config);

        var match = Assert.Single(matches);
        Assert.Equal("phone", match.DetectionType);
    }

    [Fact]
    public void Phone_InternationalFormat_IsDetected()
    {
        var config = AllOff with { Phone = true };
        var matches = PiiDiscoveryDetector.Scan("Contact: +923001234567", config);

        Assert.Single(matches);
    }

    // --- passport_number -----------------------------------------------

    [Fact]
    public void PassportNumber_ValidShape_IsDetected()
    {
        var config = AllOff with { PassportNumber = true };
        var matches = PiiDiscoveryDetector.Scan("Passport no. AB1234567 issued 2022.", config);

        var match = Assert.Single(matches);
        Assert.Equal("passport_number", match.DetectionType);
    }

    // --- custom regex rules ---------------------------------------------

    [Fact]
    public void CustomRegex_MatchingPattern_IsDetectedWithRuleName()
    {
        var rule = new PiiDiscoveryDetector.CustomRegexRule(
            "Employee ID", new System.Text.RegularExpressions.Regex(@"\bEMP-\d{6}\b"));
        var config = AllOff with { CustomRegexRules = new[] { rule } };

        var matches = PiiDiscoveryDetector.Scan("Badge: EMP-123456 assigned.", config);

        var match = Assert.Single(matches);
        Assert.Equal("custom_regex", match.DetectionType);
        Assert.Equal("Employee ID", match.RuleName);
    }

    [Fact]
    public void CustomRegex_NoMatch_ProducesNoDetection()
    {
        var rule = new PiiDiscoveryDetector.CustomRegexRule(
            "Employee ID", new System.Text.RegularExpressions.Regex(@"\bEMP-\d{6}\b"));
        var config = AllOff with { CustomRegexRules = new[] { rule } };

        var matches = PiiDiscoveryDetector.Scan("No employee reference in this text.", config);

        Assert.Empty(matches);
    }

    // --- custom keyword rules --------------------------------------------

    [Fact]
    public void CustomKeyword_MatchingKeyword_IsDetectedWithRuleName()
    {
        var rule = new PiiDiscoveryDetector.CustomKeywordRule(
            "Project codenames", new[] { "Project Falcon", "Project Osprey" });
        var config = AllOff with { CustomKeywordRules = new[] { rule } };

        var matches = PiiDiscoveryDetector.Scan("Status update on Project Falcon is attached.", config);

        var match = Assert.Single(matches);
        Assert.Equal("custom_keyword", match.DetectionType);
        Assert.Equal("Project codenames", match.RuleName);
    }

    [Fact]
    public void CustomKeyword_IsCaseInsensitive()
    {
        var rule = new PiiDiscoveryDetector.CustomKeywordRule("Sensitivity marker", new[] { "confidential" });
        var config = AllOff with { CustomKeywordRules = new[] { rule } };

        var matches = PiiDiscoveryDetector.Scan("This document is CONFIDENTIAL.", config);

        Assert.Single(matches);
    }

    // --- general behavior --------------------------------------------------

    [Fact]
    public void Scan_EmptyOrWhitespaceText_ReturnsNoMatches()
    {
        var config = AllOff with { CardNumber = true, Iban = true, NationalId = true, Phone = true, PassportNumber = true };

        Assert.Empty(PiiDiscoveryDetector.Scan("", config));
        Assert.Empty(PiiDiscoveryDetector.Scan("   ", config));
    }

    [Fact]
    public void Scan_EverythingOffAndNoCustomRules_ReturnsNoMatchesEvenOnRichText()
    {
        // A blob containing a valid card, IBAN, CNIC, phone, and passport
        // all at once, but with every built-in detector off and no
        // custom rules -- must produce zero results. This is the
        // detector-level analog of the policy-gating requirement: no
        // detector is ever "on by default".
        var text = "Card 4111 1111 1111 1111, IBAN GB29NWBK60161331926819, " +
                   "CNIC 42101-1234567-1, phone 03001234567, passport AB1234567.";

        var matches = PiiDiscoveryDetector.Scan(text, AllOff);

        Assert.Empty(matches);
    }

    [Fact]
    public void Scan_MultipleDetectorsEnabled_FindsOnlyTheEnabledTypes()
    {
        // Only card_number and phone enabled -- the IBAN/CNIC/passport in
        // the same text must not appear in the results, confirming
        // detectors are independently gated rather than all-or-nothing.
        var config = AllOff with { CardNumber = true, Phone = true };
        var text = "Card 4111 1111 1111 1111, IBAN GB29NWBK60161331926819, " +
                   "CNIC 42101-1234567-1, phone 03001234567, passport AB1234567.";

        var matches = PiiDiscoveryDetector.Scan(text, config);

        Assert.Equal(2, matches.Count);
        Assert.Contains(matches, m => m.DetectionType == "card_number");
        Assert.Contains(matches, m => m.DetectionType == "phone");
        Assert.DoesNotContain(matches, m => m.DetectionType is "iban" or "national_id" or "passport_number");
    }
}