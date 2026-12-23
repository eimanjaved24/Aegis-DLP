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

    [Fact]
    public void Iban_LowercaseInput_IsStillDetected()
    {
        // Plenty of people type an IBAN in lowercase -- the shape check
        // has no reason to require caps, and the checksum is the real
        // validation gate regardless of case.
        var config = AllOff with { Iban = true };
        var matches = PiiDiscoveryDetector.Scan("Beneficiary IBAN: gb29nwbk60161331926819", config);

        var match = Assert.Single(matches);
        Assert.Equal("iban", match.DetectionType);
        Assert.True(match.ChecksumValid);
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

    [Fact]
    public void Phone_InternationalFormat_WithSpaceAfterCountryCode_IsDetected()
    {
        // Regression test: the +92 branch previously only allowed a
        // separator between the exchange and the last 7 digits, not
        // between the country code and the exchange -- so this common
        // formatting silently failed to match.
        var config = AllOff with { Phone = true };
        var matches = PiiDiscoveryDetector.Scan("Contact: +92 300 1234567", config);

        Assert.Single(matches);
    }

    [Fact]
    public void Phone_InternationalFormat_WithDashAfterCountryCode_IsDetected()
    {
        var config = AllOff with { Phone = true };
        var matches = PiiDiscoveryDetector.Scan("Contact: +92-300-1234567", config);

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

    [Fact]
    public void CustomRegex_PathologicalPatternTimesOut_IsSkippedWithoutCrashingTheScan()
    {
        // Classic catastrophic-backtracking shape: nested quantifiers
        // that can match the same run of characters exponentially many
        // ways once the input can't actually complete a match. A run of
        // 'a's followed by a character the pattern can never consume
        // reliably triggers it well within this short timeout.
        var pathological = new System.Text.RegularExpressions.Regex(
            @"(a+)+$", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromMilliseconds(100));
        var rule = new PiiDiscoveryDetector.CustomRegexRule("Pathological", pathological);
        var config = AllOff with { CardNumber = true, CustomRegexRules = new[] { rule } };

        var input = "Card on file: 4111 1111 1111 1111. " + new string('a', 35) + "!";

        // Must not throw RegexMatchTimeoutException -- the timing-out
        // rule is skipped, but the rest of the scan (the valid card
        // number, found by an entirely different detector) still
        // completes normally.
        var matches = PiiDiscoveryDetector.Scan(input, config);

        var match = Assert.Single(matches);
        Assert.Equal("card_number", match.DetectionType);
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

    // --- position info + overlap suppression --------------------------------

    [Fact]
    public void DetectionMatch_ExposesStartAndEndIndexOfTheMatch()
    {
        var config = AllOff with { CardNumber = true };
        const string cardText = "4111 1111 1111 1111";
        var input = $"Card on file: {cardText}";

        var match = Assert.Single(PiiDiscoveryDetector.Scan(input, config));

        Assert.Equal(input.IndexOf(cardText, StringComparison.Ordinal), match.StartIndex);
        Assert.Equal(match.StartIndex + cardText.Length, match.EndIndex);
    }

    [Fact]
    public void Overlap_HigherConfidenceMatchWins_LowerConfidenceOverlapIsDropped()
    {
        // A custom regex rule deliberately matches the exact same span as
        // the built-in card_number detector. Before overlap suppression
        // this produced two results for one physical value; card_number's
        // checksum-backed confidence (0.95) beats custom_regex's fixed
        // 0.60, so only the card_number result should survive.
        var rule = new PiiDiscoveryDetector.CustomRegexRule(
            "OverlapsCardNumber", new System.Text.RegularExpressions.Regex(@"4111 1111 1111 1111"));
        var config = AllOff with { CardNumber = true, CustomRegexRules = new[] { rule } };

        var matches = PiiDiscoveryDetector.Scan("Card on file: 4111 1111 1111 1111", config);

        var match = Assert.Single(matches);
        Assert.Equal("card_number", match.DetectionType);
    }

    [Fact]
    public void Overlap_NonOverlappingMatchesOfDifferentTypes_AreBothKept()
    {
        // Sanity check against over-suppression: two genuinely separate
        // detections elsewhere in the same text must not be affected by
        // overlap suppression just because they're both present.
        var config = AllOff with { CardNumber = true, Phone = true };
        var text = "Card 4111 1111 1111 1111, phone 03001234567.";

        var matches = PiiDiscoveryDetector.Scan(text, config);

        Assert.Equal(2, matches.Count);
        Assert.Contains(matches, m => m.DetectionType == "card_number");
        Assert.Contains(matches, m => m.DetectionType == "phone");
    }

    // --- evasion resistance --------------------------------------------------

    [Fact]
    public void CardNumber_WithZeroWidthSpacesBetweenDigits_IsStillDetected()
    {
        // Zero-width spaces (invisible in any viewer) inserted between
        // digit groups -- a scanner that doesn't strip these would see a
        // broken digit run and miss the card number entirely.
        var config = AllOff with { CardNumber = true };
        var text = "Card: 4111\u200B1111\u200B1111\u200B1111";

        var matches = PiiDiscoveryDetector.Scan(text, config);

        var match = Assert.Single(matches);
        Assert.Equal("card_number", match.DetectionType);
    }

    [Fact]
    public void CardNumber_WithFullWidthDigits_IsStillDetected()
    {
        // Full-width Unicode digits (U+FF10-FF19 -- e.g. copy-pasted from
        // a CJK-locale input method) look like ordinary digits to a human
        // but aren't ASCII '0'-'9'. FormKC normalization folds them back
        // before any pattern runs.
        var config = AllOff with { CardNumber = true };
        var text = "Card: \uFF14\uFF11\uFF11\uFF11 \uFF11\uFF11\uFF11\uFF11 \uFF11\uFF11\uFF11\uFF11 \uFF11\uFF11\uFF11\uFF11";

        var matches = PiiDiscoveryDetector.Scan(text, config);

        var match = Assert.Single(matches);
        Assert.Equal("card_number", match.DetectionType);
    }

    // --- instance-count escalation --------------------------------------------

    [Fact]
    public void InstanceCountEscalation_BelowThreshold_RiskScoreUnaffected()
    {
        var config = AllOff with { CardNumber = true };
        var text = "Card A: 4111 1111 1111 1111. Card B: 4111 1111 1111 1111. Card C: 4111 1111 1111 1111.";

        var matches = PiiDiscoveryDetector.Scan(text, config);

        Assert.Equal(3, matches.Count);
        // Below the threshold RiskScore is just the match's own confidence
        // (0.95 Luhn-validated + 0.03 for the "Card" context word).
        Assert.All(matches, m => Assert.Equal((int)Math.Round(m.Confidence * 100), m.RiskScore));
        Assert.All(matches, m => Assert.Equal(98, m.RiskScore));
    }

    [Fact]
    public void InstanceCountEscalation_AtOrAboveThreshold_RiskScoreIsEscalated()
    {
        // 12 separate, non-overlapping occurrences of the same
        // checksum-valid card number -- a much stronger signal of a real
        // leak (e.g. a database export) than any one match's own
        // confidence suggests, so RiskScore should be escalated for all
        // of them even though each one's own Confidence is unchanged.
        var sb = new System.Text.StringBuilder();
        for (var i = 0; i < 12; i++)
        {
            sb.Append($"Record {i}: card 4111 1111 1111 1111. ");
        }

        var config = AllOff with { CardNumber = true };
        var matches = PiiDiscoveryDetector.Scan(sb.ToString(), config);

        Assert.Equal(12, matches.Count);
        Assert.All(matches, m => Assert.Equal(100, m.RiskScore));
        Assert.All(matches, m => Assert.Equal(0.98, m.Confidence)); // Confidence itself is untouched (0.95 + "card" context)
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
    // --- IBAN print format and card look-alikes (section 6.3 evaluation) --

    [Theory]
    [InlineData("IBAN: GB82 WEST 1234 5698 7654 32")]
    [InlineData("Transfer to PK44 SCBL 1318 6091 3909 9603 before Friday.")]
    [InlineData("Transfer to PK44SCBL1318609139099603 before Friday.")]
    [InlineData("Pay pk44 scbl 1318 6091 3909 9603 now")]
    public void Iban_GroupedOrCompact_IsDetected(string text)
    {
        var match = Assert.Single(PiiDiscoveryDetector.Scan(text, AllOff with { Iban = true }));
        Assert.Equal("iban", match.DetectionType);
        Assert.StartsWith(text.Contains("GB82") ? "GB82" : "PK44", match.MaskedValue);
    }

    [Fact]
    public void Iban_Grouped_FollowedByAFourLetterWord_KeepsOnlyTheIban()
    {
        const string text = "Send it to GB82 WEST 1234 5698 7654 32 from your account.";
        var match = Assert.Single(PiiDiscoveryDetector.Scan(text, AllOff with { Iban = true }));
        Assert.Equal("GB82 WEST 1234 5698 7654 32", text[match.StartIndex..match.EndIndex]);
    }

    [Fact]
    public void CardNumber_InsideAGroupedIban_IsNotReported_EvenWithIbanDetectionOff()
    {
        // The IBAN's last 16 digits pass Luhn.
        const string text = "Beneficiary PK44 SCBL 1318 6091 3909 9603, SWIFT SCBLPKKX.";
        Assert.Empty(PiiDiscoveryDetector.Scan(text, AllOff with { CardNumber = true }));
        var both = PiiDiscoveryDetector.Scan(text, AllOff with { CardNumber = true, Iban = true });
        Assert.Equal("iban", Assert.Single(both).DetectionType);
    }

    [Fact]
    public void CardNumber_InCnicLayout_IsNotReported()
    {
        // 13 digits that pass Luhn, written as a CNIC (5-7-1).
        Assert.Empty(PiiDiscoveryDetector.Scan("Record 97528-8200182-6 verified.", AllOff with { CardNumber = true }));
        var cnic = PiiDiscoveryDetector.Scan("CNIC 97528-8200182-6 verified.", AllOff with { CardNumber = true, NationalId = true });
        Assert.Equal("national_id", Assert.Single(cnic).DetectionType);
    }
    [Theory]
    [InlineData("Account number: 4111111111111111", "bank_account")]
    [InlineData("CNIC: 9752882001826", "national_id")]
    [InlineData("NADRA record 9752882001826 verified", "national_id")]
    public void LuhnValidNumber_LabelledAsSomethingElse_IsThatNotACard(string text, string expected)
    {
        var all = AllOff with { CardNumber = true, NationalId = true, BankAccount = true };
        Assert.Equal(expected, Assert.Single(PiiDiscoveryDetector.Scan(text, all)).DetectionType);
    }

    [Fact]
    public void LuhnValidNumber_LabelledAsAnAccount_ButWithCardWording_IsStillACard()
    {
        var all = AllOff with { CardNumber = true, BankAccount = true };
        Assert.Contains(PiiDiscoveryDetector.Scan("Visa card account number: 4111111111111111", all), m => m.DetectionType == "card_number");
    }
}