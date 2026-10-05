using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// The full PII discovery detector set: every built-in type (positive and
// negative cases), the deterministic confidence model, the policy's
// confidence threshold, detector enable/disable, mixed documents, and
// hostile/large/Unicode input. All values are synthetic: published test
// numbers (Visa 4111..., the GB29NWBK IBAN), reserved/fictional domains and
// 555-01xx-style phone numbers, made-up IDs.
public class PiiDetectorCoverageTests
{
    private static readonly PiiDiscoveryDetector.DetectorConfig AllOff =
        new(CardNumber: false, Iban: false, NationalId: false, Phone: false, PassportNumber: false);

    private static readonly PiiDiscoveryDetector.DetectorConfig AllOn = AllOff with
    {
        CardNumber = true, Iban = true, NationalId = true, Phone = true, PassportNumber = true,
        Email = true, BankAccount = true, CustomerId = true, OrderId = true, Address = true, DateOfBirth = true,
    };

    private static PiiDiscoveryDetector.DetectorConfig Only(string detector) => detector switch
    {
        "card_number" => AllOff with { CardNumber = true },
        "iban" => AllOff with { Iban = true },
        "bank_account" => AllOff with { BankAccount = true },
        "national_id" => AllOff with { NationalId = true },
        "phone" => AllOff with { Phone = true },
        "email" => AllOff with { Email = true },
        "passport_number" => AllOff with { PassportNumber = true },
        "customer_id" => AllOff with { CustomerId = true },
        "order_id" => AllOff with { OrderId = true },
        "address" => AllOff with { Address = true },
        "date_of_birth" => AllOff with { DateOfBirth = true },
        _ => throw new ArgumentOutOfRangeException(nameof(detector)),
    };

    private static IReadOnlyList<PiiDiscoveryDetector.DetectionMatch> Scan(string text, string detector) =>
        PiiDiscoveryDetector.Scan(text, Only(detector));

    // A document with one of every built-in type, laid out like a real
    // record, with nothing that trips the ignore words.
    private const string MixedRecord =
        "Employee record\n" +
        "Name: Ayesha Khan\n" +
        "Email: ayesha.khan@contoso-corp.com\n" +
        "Mobile: +92 300 1234567\n" +
        "Office line: +44 20 7946 0958\n" +
        "CNIC: 42101-1234567-1\n" +
        "Card: 4111 1111 1111 1111\n" +
        "IBAN: GB29NWBK60161331926819\n" +
        "Bank account no: 0012 3456 7890\n" +
        "Passport: AB1234567\n" +
        "Customer ID: CUST-48213\n" +
        "Order ID: ORD-2026-00123\n" +
        "Date of Birth: 14 August 1991\n" +
        "Address: House 12, Street 4, F-8, Islamabad\n";

    // --- detection type names ---------------------------------------------------

    [Fact]
    public void BuiltInDetectorNames_AreTheDocumentedWireNames()
    {
        Assert.Equal(
            new[] { "card_number", "iban", "bank_account", "national_id", "phone", "email", "passport_number",
                    "customer_id", "order_id", "address", "date_of_birth" },
            PiiDetectionTypes.BuiltInDetectors);
        Assert.Equal(PiiDetectionTypes.BuiltInDetectors.Concat(new[] { "custom_regex", "custom_keyword" }), PiiDetectionTypes.All);
    }

    // --- email ----------------------------------------------------------------------

    [Theory]
    [InlineData("Please write to user@example.com today.", "u***@example.com")]
    [InlineData("Escalations: first.last@example.co.uk", "f***@example.co.uk")]
    [InlineData("Forward to user+tag@example.com, thanks", "u***@example.com")]
    [InlineData("reach me at Ali_Raza-99@Mail.Contoso.PK.", "A***@mail.contoso.pk")]
    public void Email_CommonFormats_AreDetectedAndMasked(string text, string masked)
    {
        var match = Assert.Single(Scan(text, "email"));
        Assert.Equal("email", match.DetectionType);
        Assert.Equal(masked, match.MaskedValue);
        Assert.False(match.HasChecksum);
    }

    [Theory]
    [InlineData("Meet me @ noon by the gate")]
    [InlineData("See logo@2x.png and icon@3x.svg in the assets")]
    [InlineData("ssh admin@localhost to restart")]
    [InlineData("Bad: a..b@contoso.com and .lead@contoso.com and trail.@contoso.com")]
    [InlineData("user@@contoso.com")]
    [InlineData("npm i @scope/package@1.2.3")]
    [InlineData("Email: jane.doe@company")]
    public void Email_NonAddresses_AreNotDetected(string text) =>
        Assert.Empty(Scan(text, "email"));

    [Fact]
    public void Email_ContextWord_RaisesConfidence()
    {
        var bare = Assert.Single(Scan("jane.doe@contoso.com is on the list", "email"));
        var labeled = Assert.Single(Scan("Email: jane.doe@contoso.com", "email"));
        Assert.Equal(0.80, bare.Confidence);
        Assert.Equal(0.88, labeled.Confidence);
    }

    [Fact]
    public void Email_NearAnIgnoreWord_IsSuppressed() =>
        Assert.Empty(Scan("Sample contact for the template: jane.doe@contoso.com", "email"));

    // --- phone ----------------------------------------------------------------------

    [Theory]
    [InlineData("Call me at 03001234567 after 5pm.")]
    [InlineData("Contact: +923001234567")]
    [InlineData("Contact: +92 300 1234567")]
    [InlineData("Contact: +92-300-1234567")]
    [InlineData("Call 0300-1234567 today")]
    public void Phone_PakistaniMobileFormats_StillDetected(string text)
    {
        var match = Assert.Single(Scan(text, "phone"));
        Assert.Equal("phone", match.DetectionType);
        Assert.True(match.Confidence >= 0.65);
    }

    [Theory]
    [InlineData("Call +1 (212) 555-0147 for support", "+1 ************47")]
    [InlineData("London office +44 20 7946 0958", "+44***********58")]
    [InlineData("Islamabad landline +92 51 1234567", "+92*********67")]
    [InlineData("Dubai: +971 4 555 0123", "+97**********23")]
    public void Phone_InternationalPlusFormats_AreDetected(string text, string masked)
    {
        var match = Assert.Single(Scan(text, "phone"));
        Assert.Equal(masked, match.MaskedValue);
    }

    [Theory]
    [InlineData("Tel: 042-35761234")]
    [InlineData("Phone no: (051) 2345 678")]
    public void Phone_LocalNumberAfterAPhoneLabel_IsDetected(string text)
    {
        var match = Assert.Single(Scan(text, "phone"));
        Assert.Equal(0.70, match.Confidence);
    }

    [Theory]
    [InlineData("Total: 1234567890 units shipped")]
    [InlineData("Score +5 points, +12 bonus")]
    [InlineData("Ticket +1234567890123456789 is too long for E.164")]
    [InlineData("Release 2024-05-12, build 3001234")]
    [InlineData("Tel: 12345")]
    public void Phone_NumbersThatArentPhones_AreNotDetected(string text) =>
        Assert.Empty(Scan(text, "phone"));

    [Fact]
    public void Phone_PlusNinetyTwoMobile_IsReportedOnce_AsThePakistaniMatch()
    {
        // Matches both the Pakistani and the international pattern; overlap
        // suppression keeps exactly one (the higher-scoring Pakistani one).
        var match = Assert.Single(Scan("Mobile: +92 300 1234567", "phone"));
        Assert.Equal(0.80, match.Confidence);
    }

    // --- CNIC / card / IBAN (existing behavior kept) -------------------------------

    [Fact]
    public void NationalId_DashedAndUndashed_AreDetected()
    {
        Assert.Single(Scan("CNIC: 42101-1234567-1", "national_id"));
        Assert.Equal("42101-****567-1", Assert.Single(Scan("CNIC 4210112345671 on file", "national_id")).MaskedValue);
    }

    [Theory]
    [InlineData("Card on file: 4111 1111 1111 1111")]
    [InlineData("Card on file: 4111-1111-1111-1111")]
    [InlineData("Card on file: 4111111111111111")]
    [InlineData("Amex 378282246310005 on file")]
    public void CardNumber_CommonSeparators_AreDetected_AndMasked(string text)
    {
        var match = Assert.Single(Scan(text, "card_number"));
        Assert.True(match.ChecksumValid);
        Assert.Matches(@"^\d{4} \*{4} \*{4} \d{4}$", match.MaskedValue);
        Assert.DoesNotContain("1111 1111", match.MaskedValue);
    }

    [Theory]
    [InlineData("Reference number: 4111 1111 1111 1112")] // Luhn fails
    [InlineData("Reference number: 1234 5678 9012 3456")]
    [InlineData("Serial 123456789012")] // too short for a card
    public void CardNumber_InvalidChecksumOrLength_IsRejected(string text) =>
        Assert.Empty(Scan(text, "card_number"));

    [Fact]
    public void Iban_ValidAndInvalidChecksum()
    {
        Assert.Equal("GB29****************19", Assert.Single(Scan("IBAN GB29NWBK60161331926819", "iban")).MaskedValue);
        Assert.Empty(Scan("IBAN GB29NWBK60161331926818", "iban"));
        Assert.Empty(Scan("Code XX00ABCDEFGHIJKL", "iban"));
    }

    // --- bank account ---------------------------------------------------------------

    [Theory]
    [InlineData("Account number: 0123456789012", "*********9012", 0.75)]
    [InlineData("Bank account no: 1234 5678 9012", "********9012", 0.85)]
    [InlineData("A/C No. 00123456789", "*******6789", 0.70)]
    [InlineData("account_number=123456789012", "********9012", 0.75)]
    [InlineData("Beneficiary bank: HBL, Account #: 9876543210", "******3210", 0.85)]
    [InlineData("Acct no: 55-0012-3456-78", "********5678", 0.70)]
    public void BankAccount_LabeledNumbers_AreDetected(string text, string masked, double confidence)
    {
        var match = Assert.Single(Scan(text, "bank_account"));
        Assert.Equal("bank_account", match.DetectionType);
        Assert.Equal(masked, match.MaskedValue);
        Assert.Equal(confidence, match.Confidence);
    }

    [Theory]
    [InlineData("Reference 12345678901234")] // no label
    [InlineData("Invoice total 98765432 rupees")] // no label
    [InlineData("Account number: 03001234567")] // a Pakistani mobile -- phone, not account
    [InlineData("Account number: +923001234567")]
    [InlineData("Account no: 42101-1234567-1")] // a dashed CNIC -- national_id
    [InlineData("Account number: 1234")] // too short
    [InlineData("Account number: 11111111")] // filler
    [InlineData("The account was opened in 2019 with 20000000 rupees")] // "account" but no number label
    [InlineData("Account number: 12/05/2002")] // a date
    [InlineData("Customer ID: 123456789")] // another label
    public void BankAccount_UnlabeledOrMoreSpecificNumbers_AreNotDetected(string text) =>
        Assert.Empty(Scan(text, "bank_account"));

    [Fact]
    public void BankAccount_ThatIsALuhnValidCard_IsReportedAsTheCard_WhenBothAreOn()
    {
        var config = AllOff with { CardNumber = true, BankAccount = true };
        var match = Assert.Single(PiiDiscoveryDetector.Scan("Account number: 4111 1111 1111 1111", config));
        Assert.Equal("card_number", match.DetectionType);
    }

    // --- customer / order id --------------------------------------------------------

    [Theory]
    [InlineData("Customer ID: CUST-12345", "CU******45", 0.80)]
    [InlineData("Customer #: 12345", "12*45", 0.60)]
    [InlineData("Customer Number: C123456", "C1***56", 0.80)]
    [InlineData("customer_id=CUST12345", "CU*****45", 0.80)]
    [InlineData("Client ref: 99817263", "99****63", 0.70)]
    public void CustomerId_LabeledIdentifiers_AreDetected(string text, string masked, double confidence)
    {
        var match = Assert.Single(Scan(text, "customer_id"));
        Assert.Equal(masked, match.MaskedValue);
        Assert.Equal(confidence, match.Confidence);
    }

    [Theory]
    [InlineData("CUST-12345 was mentioned in the call")] // no label
    [InlineData("Our customer base grew by 12345 users")]
    [InlineData("Customer #12 asked again")] // too short
    [InlineData("Customer satisfaction score 4567")]
    [InlineData("Customer number: pending")]
    [InlineData("Custom field 12345")] // "cust" inside "custom"
    public void CustomerId_WithoutALabel_IsNotDetected(string text) =>
        Assert.Empty(Scan(text, "customer_id"));

    [Theory]
    [InlineData("Order ID: ORD-12345", "OR*****45", 0.80)]
    [InlineData("Order #: 12345", "12*45", 0.60)]
    [InlineData("Order Number: ORD123456", "OR*****56", 0.80)]
    [InlineData("order_id=ORD-2026-00123", "OR**********23", 0.80)]
    [InlineData("Purchase order no. 4471029", "44***29", 0.60)]
    public void OrderId_LabeledIdentifiers_AreDetected(string text, string masked, double confidence)
    {
        var match = Assert.Single(Scan(text, "order_id"));
        Assert.Equal(masked, match.MaskedValue);
        Assert.Equal(confidence, match.Confidence);
    }

    [Theory]
    [InlineData("In order to ship 12345 units we need trucks")]
    [InlineData("ORD-12345 shipped yesterday")]
    [InlineData("Order #7 is ready")]
    [InlineData("Ordered 12345 items")]
    [InlineData("Order ID: ORD-12345 (tbd)")] // ignore word right after it
    public void OrderId_WithoutALabel_OrAPlaceholder_IsNotDetected(string text) =>
        Assert.Empty(Scan(text, "order_id"));

    [Fact]
    public void CustomerAndOrderLabels_DoNotCrossOver()
    {
        Assert.Empty(Scan("Order ID: ORD-12345", "customer_id"));
        Assert.Empty(Scan("Customer ID: CUST-12345", "order_id"));
    }

    // --- date of birth ------------------------------------------------------------------

    [Theory]
    [InlineData("DOB: 12/05/2002", "**/**/2002", 0.80)] // day/month ambiguous: -0.05
    [InlineData("DOB: 25/12/1985", "**/**/1985", 0.85)] // only day-first is a date
    [InlineData("Date of Birth: 12 May 2002", "** *** 2002", 0.85)]
    [InlineData("Birth Date: 2002-05-12", "2002-**-**", 0.85)]
    [InlineData("date_of_birth=2002-05-12", "2002-**-**", 0.85)]
    [InlineData("D.O.B. 3rd March 1990", "*** ***** 1990", 0.85)]
    [InlineData("Born on March 3, 1990", "***** *, 1990", 0.75)]
    [InlineData("DOB: 05/06/91", "**/**/91", 0.75)] // two-digit year and ambiguous
    public void DateOfBirth_LabeledValidDates_AreDetected(string text, string masked, double confidence)
    {
        var match = Assert.Single(Scan(text, "date_of_birth"));
        Assert.Equal("date_of_birth", match.DetectionType);
        Assert.Equal(masked, match.MaskedValue);
        Assert.Equal(confidence, match.Confidence);
    }

    [Theory]
    [InlineData("Invoice date: 12/05/2002")] // a date, but not a birth date
    [InlineData("Meeting on 2002-05-12 at noon")]
    [InlineData("DOB: 31/02/2000")] // impossible either way round
    [InlineData("DOB: 13/13/2000")]
    [InlineData("DOB: 2002-02-30")]
    [InlineData("Date of birth: 2999-01-01")] // in the future
    [InlineData("Date of birth: 1850-01-01")] // implausibly old
    [InlineData("Date of birth: unknown")]
    public void DateOfBirth_UnlabeledOrImpossibleDates_AreNotDetected(string text) =>
        Assert.Empty(Scan(text, "date_of_birth"));

    [Fact]
    public void DateOfBirth_IsJudgedAgainstToday()
    {
        var found = new List<PiiDiscoveryDetector.DetectionMatch>();
        bool Add(PiiDiscoveryDetector.DetectionMatch? m) { if (m is not null) found.Add(m); return true; }

        PiiDiscoveryDetector.DetectDatesOfBirth("DOB: 2026-06-01", new DateTime(2026, 5, 1), Add);
        Assert.Empty(found); // a month in the future

        PiiDiscoveryDetector.DetectDatesOfBirth("DOB: 2026-06-01", new DateTime(2026, 7, 1), Add);
        Assert.Single(found);
    }

    // --- address --------------------------------------------------------------------------

    [Theory]
    [InlineData("Address: House 12, Street 4, F-8, Islamabad", "****, Islamabad", 0.80)]
    [InlineData("Ship to 123 Main Street, Lahore before Friday", "****, Lahore", 0.70)]
    [InlineData("House #45, Sector G-10, Islamabad", "****, Islamabad", 0.70)]
    [InlineData("12-B, Street 7, DHA Lahore", "****, Lahore", 0.80)]
    [InlineData("Mailing address: Flat 3, Block 7", "****", 0.70)]
    public void Address_CommonForms_AreDetected(string text, string masked, double confidence)
    {
        var match = Assert.Single(Scan(text, "address"));
        Assert.Equal("address", match.DetectionType);
        Assert.Equal(masked, match.MaskedValue);
        Assert.Equal(confidence, match.Confidence);
        Assert.True(match.Confidence <= 0.80);
    }

    [Theory]
    [InlineData("The office is in Lahore.")]
    [InlineData("We walked 3 blocks down Main Street.")]
    [InlineData("Sector 5 growth was strong in Islamabad this year")]
    [InlineData("Address: see the attached letter")]
    [InlineData("Address: Lahore")]
    [InlineData("Chapter 12 covers street food")]
    [InlineData("House 12\n\n\nIslamabad")] // components on different lines
    [InlineData("Our 5 offices are in Karachi, Lahore and Islamabad")]
    public void Address_ProseWithoutEnoughAddressComponents_IsNotDetected(string text) =>
        Assert.Empty(Scan(text, "address"));

    // --- passport (outside the 16 items, must keep working) ---------------------------------

    [Fact]
    public void Passport_StillDetected_AndContextRaisesConfidence()
    {
        Assert.Equal(0.85, Assert.Single(Scan("Passport no. AB1234567 issued 2022.", "passport_number")).Confidence);
        Assert.Equal(0.65, Assert.Single(Scan("Ref AB1234567 filed.", "passport_number")).Confidence);
    }

    // --- confidence model -------------------------------------------------------------------

    [Fact]
    public void Confidence_IsBounded_AndOnlyChecksumMatchesReachTheRestrictedBand()
    {
        var matches = PiiDiscoveryDetector.Scan(MixedRecord, AllOn);

        Assert.All(matches, m =>
        {
            Assert.InRange(m.Confidence, 0.0, 1.0);
            Assert.Equal(Math.Round(m.Confidence, 2), m.Confidence); // what numeric(3,2) stores
            Assert.Equal((int)Math.Round(m.Confidence * 100), m.RiskScore);
            if (m.ChecksumValid)
            {
                Assert.True(m.Confidence >= 0.95, m.DetectionType);
            }
            else
            {
                Assert.True(m.Confidence <= PiiDiscoveryDetector.NonChecksumCap, m.DetectionType);
            }
        });
    }

    [Fact]
    public void Confidence_OrdersEvidenceSensibly()
    {
        double C(string text, string detector) => Assert.Single(Scan(text, detector)).Confidence;

        var card = C("Card: 4111 1111 1111 1111", "card_number");
        var iban = C("IBAN GB29NWBK60161331926819", "iban");
        var dob = C("Date of Birth: 12 May 2002", "date_of_birth");
        var email = C("Email: jane.doe@contoso.com", "email");
        var labeledId = C("Customer ID: CUST-12345", "customer_id");
        var numericId = C("Customer #: 12345", "customer_id");
        var weakAddress = C("Ship to 123 Main Street, Lahore", "address");

        Assert.True(card > dob && iban > dob, "checksum beats any label");
        Assert.True(dob > labeledId, "a labeled DOB beats a labeled id");
        Assert.True(email > weakAddress, "a structural email beats a heuristic address");
        Assert.True(labeledId > numericId, "a prefixed id beats a bare number");
        Assert.True(numericId < 0.65, "a generic numeric id stays low");
    }

    [Theory]
    [InlineData(0.95, 0.0, false, 0.89)] // non-checksum capped below the restricted band
    [InlineData(0.95, 0.10, true, 0.99)]
    [InlineData(0.10, -0.50, false, 0.05)] // floor
    [InlineData(0.40, 0.60, false, 0.80, 0.80)] // explicit cap (address)
    public void ComputeConfidence_ClampsAndRounds(double baseScore, double adjust, bool checksum, double expected, double cap = 1.0) =>
        Assert.Equal(expected, PiiDiscoveryDetector.ComputeConfidence(baseScore, adjust, checksum, cap));

    // --- threshold -------------------------------------------------------------------------

    [Fact]
    public void MinConfidence_Zero_ReportsEverything_AsBeforeTheSettingExisted()
    {
        var defaults = PiiDiscoveryDetector.Scan(MixedRecord, AllOn);
        var explicitZero = PiiDiscoveryDetector.Scan(MixedRecord, AllOn with { MinConfidence = 0.0 });
        Assert.Equal(defaults, explicitZero);
    }

    [Fact]
    public void MinConfidence_DropsOnlyMatchesBelowIt()
    {
        var all = PiiDiscoveryDetector.Scan(MixedRecord, AllOn);
        var filtered = PiiDiscoveryDetector.Scan(MixedRecord, AllOn with { MinConfidence = 0.80 });

        Assert.NotEmpty(filtered);
        Assert.All(filtered, m => Assert.True(m.Confidence >= 0.80));
        Assert.Equal(all.Where(m => m.Confidence >= 0.80).Select(m => m.DetectionType), filtered.Select(m => m.DetectionType));
        Assert.Contains(all, m => m.Confidence < 0.80); // the threshold actually removed something
    }

    [Fact]
    public void MinConfidence_IsInclusive_AndOneDropsEverythingButCertainty()
    {
        var match = Assert.Single(Scan("Customer #: 12345", "customer_id")); // 0.60
        Assert.Single(PiiDiscoveryDetector.Scan("Customer #: 12345", Only("customer_id") with { MinConfidence = match.Confidence }));
        Assert.Empty(PiiDiscoveryDetector.Scan("Customer #: 12345", Only("customer_id") with { MinConfidence = match.Confidence + 0.01 }));
        Assert.Empty(PiiDiscoveryDetector.Scan(MixedRecord, AllOn with { MinConfidence = 1.0 }));
    }

    [Fact]
    public void MinConfidence_AppliesToCustomRules_Too()
    {
        var config = AllOff with
        {
            CustomKeywordRules = new[] { new PiiDiscoveryDetector.CustomKeywordRule("Codename", new[] { "Falcon" }) },
            MinConfidence = 0.55,
        };
        Assert.Empty(PiiDiscoveryDetector.Scan("Status of Falcon attached.", config)); // keyword = 0.50
    }

    [Fact]
    public void MinConfidence_BelowThresholdMatches_DoNotCountTowardBulk()
    {
        var sb = new StringBuilder();
        for (var i = 0; i < 12; i++) sb.Append($"Customer #: {10000 + i}\n"); // 0.60 each
        var config = Only("customer_id") with { MinConfidence = 0.65 };
        Assert.Empty(PiiDiscoveryDetector.Scan(sb.ToString(), config));
    }

    // --- enable / disable --------------------------------------------------------------------

    public static IEnumerable<object[]> BuiltIns() => PiiDetectionTypes.BuiltInDetectors.Select(d => new object[] { d });

    [Theory]
    [MemberData(nameof(BuiltIns))]
    public void EachDetector_AloneFindsOnlyItsOwnType_InAMixedRecord(string detector)
    {
        var matches = Scan(MixedRecord, detector);
        Assert.NotEmpty(matches);
        Assert.All(matches, m => Assert.Equal(detector, m.DetectionType));
    }

    [Fact]
    public void MixedRecord_AllOn_FindsEveryBuiltInType_ExactlyOnceEach_ExceptTwoPhones()
    {
        var matches = PiiDiscoveryDetector.Scan(MixedRecord, AllOn);
        var byType = matches.GroupBy(m => m.DetectionType).ToDictionary(g => g.Key, g => g.Count());

        Assert.Equal(PiiDetectionTypes.BuiltInDetectors.OrderBy(t => t), byType.Keys.OrderBy(t => t));
        Assert.Equal(2, byType["phone"]); // the +92 mobile and the +44 office line
        Assert.All(byType.Where(kv => kv.Key != "phone"), kv => Assert.Equal(1, kv.Value));
    }

    [Fact]
    public void EverythingOff_FindsNothing_EvenInTheMixedRecord() =>
        Assert.Empty(PiiDiscoveryDetector.Scan(MixedRecord, AllOff));

    [Theory]
    [MemberData(nameof(BuiltIns))]
    public void DisablingOneDetector_RemovesExactlyThatType(string detector)
    {
        var config = PiiDetectionTypes.BuiltInDetectors
            .Where(d => d != detector)
            .Aggregate(AllOff, (c, d) => Merge(c, Only(d)));
        var matches = PiiDiscoveryDetector.Scan(MixedRecord, config);

        Assert.DoesNotContain(matches, m => m.DetectionType == detector);
        Assert.Equal(PiiDetectionTypes.BuiltInDetectors.Count - 1, matches.Select(m => m.DetectionType).Distinct().Count());
    }

    private static PiiDiscoveryDetector.DetectorConfig Merge(PiiDiscoveryDetector.DetectorConfig a, PiiDiscoveryDetector.DetectorConfig b) => a with
    {
        CardNumber = a.CardNumber || b.CardNumber, Iban = a.Iban || b.Iban, NationalId = a.NationalId || b.NationalId,
        Phone = a.Phone || b.Phone, PassportNumber = a.PassportNumber || b.PassportNumber, Email = a.Email || b.Email,
        BankAccount = a.BankAccount || b.BankAccount, CustomerId = a.CustomerId || b.CustomerId, OrderId = a.OrderId || b.OrderId,
        Address = a.Address || b.Address, DateOfBirth = a.DateOfBirth || b.DateOfBirth,
    };

    [Fact]
    public void MixedRecord_NoMaskedValueContainsTheRawValue()
    {
        var raws = new[]
        {
            "ayesha.khan@contoso-corp.com", "300 1234567", "7946 0958", "42101-1234567-1", "4111 1111 1111 1111",
            "GB29NWBK60161331926819", "0012 3456 7890", "AB1234567", "CUST-48213", "ORD-2026-00123", "14 August",
            "House 12, Street 4",
        };
        var masked = string.Join("|", PiiDiscoveryDetector.Scan(MixedRecord, AllOn).Select(m => m.MaskedValue));
        Assert.All(raws, raw => Assert.DoesNotContain(raw, masked));
    }

    // --- regex rules (custom) ---------------------------------------------------------------

    [Fact]
    public void CustomRegex_EmptyMatches_AreIgnored()
    {
        var config = AllOff with
        {
            CustomRegexRules = new[] { new PiiDiscoveryDetector.CustomRegexRule("Anything", new Regex("x*", RegexOptions.None, TimeSpan.FromMilliseconds(500))) },
        };
        Assert.Empty(PiiDiscoveryDetector.Scan("no x here at all... well one", config).Where(m => m.MaskedValue.Length == 0));
        Assert.All(PiiDiscoveryDetector.Scan("no x here", config), m => Assert.True(m.EndIndex > m.StartIndex));
    }

    [Fact]
    public void CustomRegex_PathologicalRule_TimesOut_WithoutLosingBuiltInFindings()
    {
        var evil = new PiiDiscoveryDetector.CustomRegexRule("Evil", new Regex("(a+)+$", RegexOptions.None, TimeSpan.FromMilliseconds(100)));
        var config = AllOff with { CardNumber = true, CustomRegexRules = new[] { evil } };
        var text = "Card: 4111 1111 1111 1111 " + new string('a', 40) + "!";

        var sw = Stopwatch.StartNew();
        var match = Assert.Single(PiiDiscoveryDetector.Scan(text, config));
        Assert.Equal("card_number", match.DetectionType);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10));
    }

    [Fact]
    public void CustomKeyword_ThatIsItselfAnIgnoreWord_IsNotSelfSuppressed()
    {
        // The ignore words are looked for AROUND a match, not in it, so a
        // rule for the word "demo" can fire.
        var config = AllOff with
        {
            CustomKeywordRules = new[] { new PiiDiscoveryDetector.CustomKeywordRule("Demo project", new[] { "Demo" }) },
        };
        Assert.Single(PiiDiscoveryDetector.Scan("Attached is the Demo roadmap.", config));
    }

    // --- PiiDetectorConfigCache: policy -> DetectorConfig ---------------------------------

    private static DiscoveryConfig Discovery(IEnumerable<string> detectors, double? minConfidence = null,
        List<CustomRegexRuleConfig>? regex = null) =>
        new(new List<string> { "documents" }, detectors.ToList(), regex ?? new(), new(), "on_change", null, minConfidence);

    [Theory]
    [MemberData(nameof(BuiltIns))]
    public void ConfigCache_EnablesExactlyTheNamedDetector(string detector)
    {
        var cache = new PiiDetectorConfigCache(NullLogger.Instance);
        var config = cache.Get("hash", "policy", Discovery(new[] { detector }));
        Assert.Equal(Only(detector) with { CustomRegexRules = config.CustomRegexRules, CustomKeywordRules = config.CustomKeywordRules }, config);
    }

    [Fact]
    public void ConfigCache_UnknownDetectorNames_EnableNothing()
    {
        var config = new PiiDetectorConfigCache(NullLogger.Instance).Get("h", "p", Discovery(new[] { "everything", "ssn" }));
        Assert.Empty(PiiDiscoveryDetector.Scan(MixedRecord, config));
    }

    [Theory]
    [InlineData(null, 0.0)]
    [InlineData(0.7, 0.7)]
    [InlineData(1.5, 1.0)]
    [InlineData(-0.2, 0.0)]
    [InlineData(double.NaN, 0.0)]
    public void ConfigCache_MinConfidence_IsClamped(double? configured, double expected)
    {
        var config = new PiiDetectorConfigCache(NullLogger.Instance).Get("h", "p", Discovery(new[] { "email" }, configured));
        Assert.Equal(expected, config.MinConfidence);
    }

    [Fact]
    public void ConfigCache_ANewPolicyHash_PicksUpAChangedThreshold()
    {
        var cache = new PiiDetectorConfigCache(NullLogger.Instance);
        Assert.Equal(0.0, cache.Get("hash-1", "p", Discovery(new[] { "email" })).MinConfidence);
        Assert.Equal(0.0, cache.Get("hash-1", "p", Discovery(new[] { "email" }, 0.9)).MinConfidence); // same hash: cached
        Assert.Equal(0.9, cache.Get("hash-2", "p", Discovery(new[] { "email" }, 0.9)).MinConfidence);
    }

    [Fact]
    public void ConfigCache_AnInvalidCustomRegex_IsSkipped_AndTheValidOnesKept()
    {
        var config = new PiiDetectorConfigCache(NullLogger.Instance).Get("h", "p", Discovery(Array.Empty<string>(), regex: new()
        {
            new("Broken", "(unclosed"),
            new("Employee", @"EMP-\d{6}"),
        }));
        var rule = Assert.Single(config.CustomRegexRules!);
        Assert.Equal("Employee", rule.Name);
        Assert.Equal(TimeSpan.FromMilliseconds(500), rule.Pattern.MatchTimeout);
    }

    [Fact]
    public void DiscoveryConfig_FromManagerJson_CarriesNewDetectorsAndThreshold()
    {
        var json = "{\"location_types\":[\"documents\"],\"detectors\":[\"email\",\"date_of_birth\"],\"custom_regex_rules\":[]," +
                   "\"custom_keyword_rules\":[],\"trigger\":\"on_change\",\"min_confidence\":0.75}";
        var config = JsonSerializer.Deserialize<DiscoveryConfig>(json)!;
        Assert.Equal(new[] { "email", "date_of_birth" }, config.Detectors);
        Assert.Equal(0.75, config.MinConfidence);

        var older = JsonSerializer.Deserialize<DiscoveryConfig>(json.Replace(",\"min_confidence\":0.75", ""))!;
        Assert.Null(older.MinConfidence);
    }

    // --- hostile / large / Unicode input -----------------------------------------------

    [Theory]
    [InlineData("")]
    [InlineData("   \t\r\n  ")]
    public void EmptyInput_FindsNothing(string text) => Assert.Empty(PiiDiscoveryDetector.Scan(text, AllOn));

    [Fact]
    public void MalformedInput_DoesNotThrow()
    {
        var junk = new string(Enumerable.Range(0, 4000).Select(i => (char)(i % 0xD7FF)).ToArray());
        var unpaired = new string((char)0xD800, 3) + "4111 1111 1111 1111" + new string((char)0xDC00, 3);
        PiiDiscoveryDetector.Scan(junk, AllOn);
        Assert.Contains(PiiDiscoveryDetector.Scan(unpaired, AllOn), m => m.DetectionType == "card_number");
        PiiDiscoveryDetector.Scan("@@@@ .... ---- ++++ //// :::: ####", AllOn);
        PiiDiscoveryDetector.Scan("DOB: 99/99/9999 Order #: Customer ID: Account number:", AllOn);
    }

    [Fact]
    public void UnicodeText_IsScanned_AndNonAsciiDigitsAreFolded()
    {
        var urduLabel = "رابطہ";
        // Extended Arabic-Indic (Urdu) digits for 03001234567.
        var urduDigits = new string("03001234567".Select(c => (char)(0x06F0 + (c - '0'))).ToArray());
        // Arabic-Indic digits for the Visa test number.
        var arabicCard = new string("4111111111111111".Select(c => (char)(0x0660 + (c - '0'))).ToArray());
        var text = $"{urduLabel}: ali.raza@contoso.pk — mobile {urduDigits} — card {arabicCard} 😀";

        var types = PiiDiscoveryDetector.Scan(text, AllOn).Select(m => m.DetectionType).ToList();

        Assert.Contains("email", types);
        Assert.Contains("phone", types);
        Assert.Contains("card_number", types);
        // Masking produced ASCII, not the original script.
        Assert.Contains(PiiDiscoveryDetector.Scan(text, AllOn), m => m.MaskedValue == "4111 **** **** 1111");
    }

    [Fact]
    public void UnicodeDigitsInADate_DoNotThrow()
    {
        var date = new string("12/05/2002".Select(c => char.IsDigit(c) ? (char)(0x0660 + (c - '0')) : c).ToArray());
        Assert.Single(Scan("DOB: " + date, "date_of_birth"));
    }

    [Fact]
    public void LargeInput_IsScannedQuickly_AndRepeatedMatchesAreCapped()
    {
        var sb = new StringBuilder();
        var rng = new Random(42);
        while (sb.Length < 2_000_000)
        {
            sb.Append("Lorem ipsum ").Append(rng.Next(0, 99999999)).Append(" dolor ");
            sb.Append("user").Append(rng.Next()).Append("@contoso.com; ");
        }
        var text = sb.ToString().Replace("Lorem ", "Filler "); // keep "lorem" (an ignore word) out

        var sw = Stopwatch.StartNew();
        var matches = PiiDiscoveryDetector.Scan(text, AllOn);
        sw.Stop();

        var emails = matches.Count(m => m.DetectionType == "email");
        Assert.Equal(PiiDiscoveryDetector.MaxMatchesPerDetector, emails);
        Assert.All(matches.Where(m => m.DetectionType == "email"), m => Assert.Equal(100, m.RiskScore)); // bulk
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30), $"took {sw.Elapsed}");
    }

    [Fact]
    public void LongRunsWithoutSeparators_DoNotBacktrackBadly()
    {
        var inputs = new[]
        {
            new string('1', 200_000),
            "+" + new string('1', 200_000),
            new string('a', 200_000) + "@",
            "Address: " + string.Concat(Enumerable.Repeat("House 1 ", 20_000)),
            "DOB: " + new string('1', 100_000),
            "Customer ID: " + new string('A', 100_000),
        };
        foreach (var input in inputs)
        {
            var sw = Stopwatch.StartNew();
            PiiDiscoveryDetector.Scan(input, AllOn);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(15), $"{input[..Math.Min(20, input.Length)]}... took {sw.Elapsed}");
        }
    }

    [Fact]
    public void ManyOverlappingCandidates_AreDeduplicatedWithoutQuadraticBlowup()
    {
        // Every CNIC-shaped value here is also a card-shaped candidate and
        // would be a bank-account candidate after the label: tens of
        // thousands of overlap checks with the old pairwise pass.
        var sb = new StringBuilder();
        for (var i = 0; i < 5000; i++) sb.Append("Account no: 4210112345671 / CNIC 42101-1234567-1\n");
        var sw = Stopwatch.StartNew();
        var matches = PiiDiscoveryDetector.Scan(sb.ToString(), AllOn);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30), $"took {sw.Elapsed}");
        for (var i = 1; i < matches.Count; i++)
        {
            Assert.True(matches[i].StartIndex >= matches[i - 1].EndIndex, "no two reported matches overlap");
        }
    }
}
