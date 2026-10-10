using System.Text;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Clipboard security's own components, without the pipeline: the sensitive
// content detector (every detector, plus the false-positive suite), the
// content classifier, destination applications, the risk scorer and the
// HTML/RTF text extraction. All values are synthetic; token-shaped values
// are assembled at run time so no secret-looking literal is committed.
public class ClipboardSecurityTests
{
    private static readonly ClipboardDetectionSettings All =
        new(ClipboardDetectors.All.ToHashSet(StringComparer.Ordinal), ClipboardSecuritySettings.DefaultMinConfidence);

    private static IReadOnlyList<ClipboardFinding> Detect(string text, ClipboardDetectionSettings? settings = null) =>
        ClipboardSensitiveDetector.Detect(text, settings ?? All);

    private static ClipboardFinding One(string text, string detector)
    {
        var findings = Detect(text);
        return Assert.Single(findings, f => f.Detector == detector);
    }

    // ------------------------------------------------------------------
    // Independence: clipboard detection never touches the PII engine
    // ------------------------------------------------------------------

    [Fact]
    public void ClipboardDetector_DoesNotReferenceThePiiDiscoveryEngine()
    {
        // The clipboard pipeline's types must not depend on the PII
        // discovery detector or its policy configuration.
        var forbidden = new[] { typeof(PiiDiscoveryDetector), typeof(DiscoveryConfig), typeof(PiiDetectorConfigCache) };
        foreach (var type in new[] { typeof(ClipboardSensitiveDetector), typeof(ClipboardScanHandler), typeof(ClipboardSecuritySettings), typeof(ClipboardRiskScorer), typeof(ClipboardContentClassifier) })
        {
            var referenced = type.GetFields(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public)
                .Select(f => f.FieldType)
                .Concat(type.GetMethods(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public)
                    .SelectMany(m => m.GetParameters().Select(p => p.ParameterType).Append(m.ReturnType)));
            Assert.DoesNotContain(referenced, t => forbidden.Contains(t));
        }

        var source = File.ReadAllText(Path.Combine(RepoRoot(), "agent", "Services", "ClipboardScanHandler.cs"))
            + File.ReadAllText(Path.Combine(RepoRoot(), "agent", "Services", "ClipboardSensitiveDetector.cs"));
        Assert.DoesNotContain("PiiDiscoveryDetector.", source);
        Assert.DoesNotContain("\"pii_discovery\"", source);
        Assert.DoesNotContain("DiscoveryConfig", source);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "agent", "Services")))
        {
            dir = dir.Parent;
        }
        return dir?.FullName ?? throw new DirectoryNotFoundException("repository root");
    }

    // ------------------------------------------------------------------
    // Financial
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("4532 0151 1283 0366")]
    [InlineData("4532-0151-1283-0366")]
    [InlineData("4532015112830366")]
    [InlineData("5524 6180 3917 4524")]
    [InlineData("6011 7890 4412 3455")]
    public void Card_LuhnValid_IsDetected_AndMaskedToLastFour(string card)
    {
        var f = One("Card number: " + card, ClipboardDetectors.CardNumber);
        var last4 = new string(card.Where(char.IsAsciiDigit).ToArray())[^4..];
        Assert.Equal("**** **** **** " + last4, f.MaskedValue);
        Assert.True(f.Confidence >= 0.9);
        Assert.Equal(ClipboardCategories.Financial, f.Category);
    }

    [Theory]
    [InlineData("4532 0151 1283 0367")] // Luhn fails
    [InlineData("1234 5678 9012 3456")] // Luhn fails
    [InlineData("0000 0000 0000 0000")] // degenerate
    [InlineData("4532 0151-1283 0366")] // mixed separators
    [InlineData("45320 1511 28303 66")] // irregular grouping still OK? no: groups of 5/4/5/2 are 2-6 -> allowed; Luhn decides
    public void Card_Invalid_IsNotDetected(string candidate)
    {
        var findings = Detect("Card number: " + candidate);
        if (candidate == "45320 1511 28303 66")
        {
            // Same digits as a valid card: grouping alone doesn't reject it,
            // but it is reported.
            Assert.Single(findings, f => f.Detector == ClipboardDetectors.CardNumber);
            return;
        }
        Assert.DoesNotContain(findings, f => f.Detector == ClipboardDetectors.CardNumber);
    }

    [Fact]
    public void Card_RandomSixteenDigits_WithoutLuhn_AreNotCards()
    {
        var rng = new Random(1234);
        var falsePositives = 0;
        for (var i = 0; i < 2000; i++)
        {
            var digits = string.Concat(Enumerable.Range(0, 16).Select(_ => rng.Next(10)));
            if (ClipboardChecksums.Luhn(digits)) continue; // ~10% are Luhn-valid by chance; those are covered below
            falsePositives += Detect("ref " + digits).Count(f => f.Detector == ClipboardDetectors.CardNumber);
        }
        Assert.Equal(0, falsePositives);
    }

    [Fact]
    public void Card_LuhnValidDigitRun_WithoutCardShapeOrContext_IsBelowTheDefaultBar()
    {
        // A tracking number that happens to pass Luhn and does not start like
        // a card: 0.4 confidence, under the default 0.5.
        Assert.True(ClipboardChecksums.Luhn("8123456789012340"));
        Assert.Empty(Detect("tracking 8123456789012340"));
        Assert.Single(ClipboardSensitiveDetector.Detect("tracking 8123456789012340", All with { MinConfidence = 0.3 }));
    }

    // Published processor test numbers are Luhn-valid but never real cards.
    // Two-digit ones (4111..., 4242..., 5555...4444) fall to the
    // degenerate-digits rule; the rest are recognised and reported only
    // below the default bar (0.35), with the reason saying so.
    [Theory]
    [InlineData("4111 1111 1111 1111")]
    [InlineData("4242 4242 4242 4242")]
    [InlineData("5555 5555 5555 4444")]
    [InlineData("4012 8888 8888 1881")]
    [InlineData("6011 1111 1111 1117")]
    [InlineData("3782 822463 10005")]
    public void Card_PublishedTestNumbers_AreNotReportedByDefault(string card)
    {
        Assert.DoesNotContain(Detect("card " + card), f => f.Detector == ClipboardDetectors.CardNumber);
        Assert.DoesNotContain(Detect("test card " + card), f => f.Detector == ClipboardDetectors.CardNumber);
    }

    [Theory]
    [InlineData("4012 8888 8888 1881")]
    [InlineData("6011 1111 1111 1117")]
    public void Card_PublishedTestNumbers_AreLabelledWhenAThresholdLetsThemThrough(string card)
    {
        var low = ClipboardSensitiveDetector.Detect("card " + card, All with { MinConfidence = 0.1 });
        Assert.Contains(low, f => f.Detector == ClipboardDetectors.CardNumber && f.Reason.Contains("test card") && f.Confidence <= 0.35);
    }

    [Fact]
    public void Iban_Mod97Valid_IsDetected_Masked()
    {
        var f = One("Pay to GB02 NWBK 6016 1331 9268 20 please", ClipboardDetectors.Iban);
        Assert.Equal("GB02**************6820", f.MaskedValue);
        Assert.Empty(Detect("Pay to GB03NWBK60161331926820").Where(x => x.Detector == ClipboardDetectors.Iban)); // bad check digits
    }

    [Fact]
    public void BankAccount_NeedsAnAccountLabel()
    {
        var f = One("Bank account no: 0012 3456 7890", ClipboardDetectors.BankAccount);
        Assert.Equal("********7890", f.MaskedValue);
        Assert.DoesNotContain(Detect("Invoice 0012 3456 7890 total"), x => x.Detector == ClipboardDetectors.BankAccount);
    }

    // ------------------------------------------------------------------
    // Identity
    // ------------------------------------------------------------------

    [Fact]
    public void Cnic_DashedOrLabelled()
    {
        Assert.Equal("35202-*******-1", One("CNIC 35202-8765432-1", ClipboardDetectors.NationalId).MaskedValue);
        Assert.Equal("35202-*******-1", One("National ID: 3520287654321", ClipboardDetectors.NationalId).MaskedValue);
        Assert.Empty(Detect("Batch 3520287654321 shipped")); // 13 digits without the label
    }

    [Theory]
    [InlineData("Call me on +92 301 7654321", "+92**********21")]
    [InlineData("mobile 0301-7654321", "030*******21")]
    [InlineData("phone: +44 20 7946 0958", "+44***********58")]
    public void Phone_IsDetected_Masked(string text, string masked) =>
        Assert.Equal(masked, One(text, ClipboardDetectors.Phone).MaskedValue);

    [Theory]
    [InlineData("Version 1.2.3.4")]
    [InlineData("Build +12 on 2026-10-07")]
    [InlineData("score 3-1, attendance 30017654")]
    public void Phone_NumbersThatAreNotPhones_AreIgnored(string text) =>
        Assert.DoesNotContain(Detect(text), f => f.Detector == ClipboardDetectors.Phone);

    [Fact]
    public void Email_IsDetected_Masked_AndImageNamesAreNot()
    {
        Assert.Equal("z***@example-corp.test", One("zara.synthetic@example-corp.test", ClipboardDetectors.Email).MaskedValue);
        Assert.DoesNotContain(Detect("logo@2x.png"), f => f.Detector == ClipboardDetectors.Email);
    }

    // ------------------------------------------------------------------
    // Credentials and secrets
    // ------------------------------------------------------------------

    public static IEnumerable<object[]> SecretSamples() => new[]
    {
        new object[] { "AKIA" + "Z7Q4N2X8LMRT5WVB", ClipboardDetectors.ApiKey, "AKIA****" },
        new object[] { "gh" + "p_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2", ClipboardDetectors.ApiKey, "ghp_****" },
        new object[] { "xo" + "xb-" + "1234567890-abcdefghijKLMN", ClipboardDetectors.ApiKey, "xoxb-****" },
        new object[] { "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc", ClipboardDetectors.ApiKey, "sk_live_****" },
        new object[] { "AI" + "za" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY", ClipboardDetectors.ApiKey, "AIza****" },
        new object[] { "gl" + "pat-" + "xQ7kP2mN9vR4tY6wZ1aB", ClipboardDetectors.ApiKey, "glpat-****" },
    };

    [Theory]
    [MemberData(nameof(SecretSamples))]
    public void KnownKeyFormats_AreDetected_KeepingOnlyThePrefix(string secret, string detector, string maskedPrefix)
    {
        var f = One("key: " + secret, detector);
        Assert.StartsWith(maskedPrefix, f.MaskedValue);
        Assert.DoesNotContain(secret[^6..], f.MaskedValue);
        Assert.Equal(ClipboardCategories.Secrets, f.Category);
    }

    [Fact]
    public void Jwt_IsDetected_ByItsJsonHeader()
    {
        var header = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"typ\":\"JWT\"}")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var payload = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"sub\":\"synthetic-user\"}")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var jwt = $"{header}.{payload}.c2lnbmF0dXJlLXN5bnRoZXRpYw";
        var f = One("token " + jwt, ClipboardDetectors.Jwt);
        Assert.Contains("HS256", f.MaskedValue);
        Assert.DoesNotContain(payload, f.MaskedValue);
        Assert.Empty(Detect("eyJabcdefgh.eyJabcdefgh.abcdefghij")); // not a JSON header
    }

    [Fact]
    public void BearerToken_IsDetected()
    {
        var f = One("Authorization: Bearer Qm9ndXNUb2tlbi1zeW50aGV0aWMtOTg3NjU0MzIx", ClipboardDetectors.BearerToken);
        Assert.StartsWith("Bearer ****", f.MaskedValue);
    }

    [Fact]
    public void PrivateKey_IsDetected_WithoutKeyMaterial()
    {
        var text = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n-----END OPENSSH PRIVATE KEY-----";
        var f = One(text, ClipboardDetectors.PrivateKey);
        Assert.Equal("-----BEGIN OPENSSH PRIVATE KEY----- [key material masked]", f.MaskedValue);
        Assert.Equal(0.99, f.Confidence);
        Assert.Empty(Detect("-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----"));
    }

    [Theory]
    [InlineData("password: Summer2026!x")]
    [InlineData("pwd=\"Tr0ub4dor&3\"")]
    [InlineData("my password is Kh@n12345")]
    [InlineData("DB_PASSWORD='Xk9#mQ2$vL7p'")]
    public void PasswordAssignments_AreDetected_LengthOnly(string text)
    {
        var f = One(text, ClipboardDetectors.Password);
        Assert.Matches(@"^\*\*\*\* \(\d+ chars\)$", f.MaskedValue);
    }

    [Theory]
    [InlineData("var password = getPassword();\nif (password == null) return;")]
    [InlineData("password = config.Password")]
    [InlineData("password: ${DB_PASSWORD}")]
    [InlineData("password = process.env.DB_PASS")]
    [InlineData("password: <your-password>")]
    [InlineData("password: changeme")]
    [InlineData("const password = userPassword;")]
    [InlineData("Forgot your password? Click reset.")]
    [InlineData("The password field must be at least 8 characters.")]
    [InlineData("password: ********")]
    public void PasswordFalsePositives_AreNotReported(string text) =>
        Assert.DoesNotContain(Detect(text), f => f.Detector == ClipboardDetectors.Password);

    [Fact]
    public void ConnectionStrings_ArePasswordMasked()
    {
        Assert.Equal("postgres://app_user:****@db.internal.test:5432",
            One("postgres://app_user:Pz8!kq2Lm@db.internal.test:5432/app", ClipboardDetectors.ConnectionString).MaskedValue);
        var ado = One("Server=sql01;Database=Sales;User Id=svc;Password=Rk7#qPz2w;", ClipboardDetectors.ConnectionString);
        Assert.StartsWith("Password=****", ado.MaskedValue);
        Assert.DoesNotContain(Detect("https://user@example.test/path"), f => f.Detector == ClipboardDetectors.ConnectionString);
    }

    [Fact]
    public void GenericSecret_NeedsHighEntropyAndDigits()
    {
        Assert.Single(Detect("client_secret = \"q8Xz2LkP0vN7rT4wY1mB6cJ9\""), f => f.Detector == ClipboardDetectors.Secret);
        Assert.DoesNotContain(Detect("token = \"aaaaaaaaaaaaaaaaaaaaaaaa\""), f => f.Detector == ClipboardDetectors.Secret);
        Assert.DoesNotContain(Detect("api_key = \"your_api_key_goes_here\""), f => f.Detector == ClipboardDetectors.Secret);
    }

    // ------------------------------------------------------------------
    // Authentication
    // ------------------------------------------------------------------

    [Fact]
    public void Otp_NeedsAnOtpLabel()
    {
        Assert.Equal("******", One("Your verification code is 482913", ClipboardDetectors.Otp).MaskedValue);
        Assert.DoesNotContain(Detect("Room 482913 is booked"), f => f.Detector == ClipboardDetectors.Otp);
    }

    [Fact]
    public void RecoveryCodes_AreDetectedAsAList()
    {
        var text = "Your backup codes:\n4f9k-2m8q\n7x3p-9z1c\n5b6n-8v4r\n1q2w-3e4r";
        var f = One(text, ClipboardDetectors.RecoveryCodes);
        Assert.Equal("[4 recovery codes masked]", f.MaskedValue);
        Assert.DoesNotContain("4f9k", f.MaskedValue);
    }

    // ------------------------------------------------------------------
    // Files (names only)
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("id_rsa", 0.9)]
    [InlineData(".env.production", 0.9)]
    [InlineData("server.pem", 0.9)]
    [InlineData("Passwords.kdbx", 0.9)]
    [InlineData("backup.sql", 0.6)]
    [InlineData("old-passwords.txt", 0.6)]
    public void SensitiveFileNames_AreDetected(string name, double confidence)
    {
        var f = Assert.Single(ClipboardSensitiveDetector.DetectFiles(new[] { name }, All));
        Assert.Equal(confidence, f.Confidence);
        Assert.DoesNotContain(Path.GetFileNameWithoutExtension(name).Trim('.'), f.MaskedValue.Replace("*.", ""));
    }

    [Fact]
    public void OrdinaryFileNames_AreNotFindings() =>
        Assert.Empty(ClipboardSensitiveDetector.DetectFiles(new[] { "report.docx", "photo.jpg", "notes.txt" }, All));

    // ------------------------------------------------------------------
    // False-positive suite: ordinary content must stay clean
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("Hi team, the quarterly review moved to Thursday at 3pm. Please bring your notes.")]
    [InlineData("for (int i = 0; i < 1000000000000000; i++) { total += i; }")]
    [InlineData("Order #1234567890123 shipped via courier, ETA 2026-10-09.")]
    [InlineData("SELECT id, name FROM customers WHERE created_at > '2026-01-01';")]
    [InlineData("git commit -m \"fix: handle null token in parser\"")]
    [InlineData("The token bucket refills at 100 tokens per second.")]
    [InlineData("Use your password manager to generate a strong passphrase.")]
    [InlineData("https://learn.microsoft.com/en-us/dotnet/api/system.string")]
    [InlineData("ISBN 978-0-306-40615-7 and DOI 10.1000/xyz123")]
    [InlineData("UUID 550e8400-e29b-41d4-a716-446655440000")]
    [InlineData("SHA256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")]
    [InlineData("IP 192.168.10.25 port 8443")]
    [InlineData("Invoice total: 12,345.67 PKR due 2026-11-01")]
    public void OrdinaryContent_HasNoFindings(string text) => Assert.Empty(Detect(text));

    [Fact]
    public void Findings_NeverCarryTheRawValue()
    {
        var token = "gh" + "p_" + "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8";
        var text = $"card 4532 0151 1283 0366 iban GB02NWBK60161331926820 pwd: Kh@n12345 key {token} cnic 35202-8765432-1";
        var all = string.Join("\n", Detect(text).Select(f => f.MaskedValue + " " + f.Reason));
        foreach (var raw in new[] { "4532015112830366", "4532 0151 1283 0366", "NWBK60161331926820", "Kh@n12345", token, token[4..], "8765432" })
        {
            Assert.DoesNotContain(raw, all);
        }
    }

    [Fact]
    public void DisabledDetectors_DoNotRun()
    {
        var onlyEmail = new ClipboardDetectionSettings(new HashSet<string> { ClipboardDetectors.Email }, 0.5);
        var findings = ClipboardSensitiveDetector.Detect("card 4532 0151 1283 0366 mail zara.synthetic@example-corp.test", onlyEmail);
        Assert.Equal(new[] { ClipboardDetectors.Email }, findings.Select(f => f.Detector));
    }

    [Fact]
    public void Detection_IsBounded()
    {
        var huge = string.Concat(Enumerable.Repeat("card 4532 0151 1283 0366 ", 20_000));
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var findings = Detect(huge);
        watch.Stop();
        Assert.True(findings.Count <= ClipboardSensitiveDetector.MaxFindingsPerDetector);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), $"took {watch.Elapsed}");
    }

    // ------------------------------------------------------------------
    // Classification
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("hello world", ClipboardTextTypes.OrdinaryText)]
    [InlineData("https://example.test/page", ClipboardTextTypes.Url)]
    [InlineData("public static void Main()\n{\n    Console.WriteLine(1);\n}\n", ClipboardTextTypes.SourceCode)]
    [InlineData("", ClipboardTextTypes.None)]
    public void TextType_WithoutFindings(string text, string expected) =>
        Assert.Equal(expected, ClipboardContentClassifier.TextType(text, Array.Empty<ClipboardFinding>()));

    [Fact]
    public void TextType_LargeCsv_IsStructuredData()
    {
        var csv = string.Join("\n", Enumerable.Range(0, 30).Select(i => $"row{i},value{i},{i * 3}"));
        Assert.Equal(ClipboardTextTypes.StructuredData, ClipboardContentClassifier.TextType(csv, Array.Empty<ClipboardFinding>()));
    }

    [Fact]
    public void TextType_FollowsTheMostSevereFinding()
    {
        var findings = Detect("mail zara.synthetic@example-corp.test key " + "AKIA" + "Z7Q4N2X8LMRT5WVB");
        Assert.Equal(ClipboardTextTypes.ApiKey, ClipboardContentClassifier.TextType("x", findings));
    }

    [Theory]
    [InlineData(true, false, false, false, false, false, "text", ClipboardContentKinds.Text)]
    [InlineData(true, false, false, false, false, false, "https://x.test/a", ClipboardContentKinds.Url)]
    [InlineData(true, true, false, false, false, false, "x", ClipboardContentKinds.Html)]
    [InlineData(true, false, true, false, false, false, "x", ClipboardContentKinds.Rtf)]
    [InlineData(false, false, false, true, false, false, null, ClipboardContentKinds.Files)]
    [InlineData(false, false, false, false, true, false, null, ClipboardContentKinds.Image)]
    [InlineData(true, false, false, true, false, false, "x", ClipboardContentKinds.Mixed)]
    [InlineData(false, false, false, false, false, true, null, ClipboardContentKinds.Excluded)]
    [InlineData(false, false, false, false, false, false, null, ClipboardContentKinds.Unknown)]
    public void ContentKind(bool unicode, bool html, bool rtf, bool files, bool image, bool excluded, string? text, string expected)
    {
        var formats = new ClipboardFormatInfo(HasUnicodeText: unicode, HasHtml: html, HasRtf: rtf, HasFiles: files, HasImage: image, Excluded: excluded);
        Assert.Equal(expected, ClipboardContentClassifier.Classify(formats, text, Array.Empty<ClipboardFinding>()).ContentKind);
    }

    // ------------------------------------------------------------------
    // Destination applications
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("chrome.exe", "chrome.exe", "browser")]
    [InlineData("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe", "browser")]
    [InlineData("MSEDGE.EXE", "msedge.exe", "browser")]
    [InlineData("outlook", "outlook.exe", "email")]
    [InlineData("powershell.exe", "powershell.exe", "terminal")]
    [InlineData("cmd.exe", "cmd.exe", "terminal")]
    [InlineData("Code.exe", "code.exe", "ide")]
    [InlineData("mstsc.exe", "mstsc.exe", "remote_desktop")]
    [InlineData("slack.exe", "slack.exe", "messaging")]
    [InlineData("OneDrive.exe", "onedrive.exe", "cloud_storage")]
    [InlineData("myapp.exe", "myapp.exe", "other")]
    [InlineData("", "unknown", "unknown")]
    [InlineData(null, "unknown", "unknown")]
    [InlineData("unknown", "unknown", "unknown")]
    [InlineData("bad<name>.exe", "unknown", "unknown")]
    public void Applications_AreNormalizedToExecutableNames(string? input, string normalized, string category)
    {
        Assert.Equal(normalized, ClipboardApplications.Normalize(input));
        Assert.Equal(category, ClipboardApplications.CategoryOf(input));
    }

    [Theory]
    [InlineData("slack.exe", "everywhere", "slack.exe", "slack.exe", "Block", "blocked_app")]   // 1. blocked app wins
    [InlineData("code.exe", "everywhere", "code.exe", null, "Allow", "allowed_app")]           // 2. allowed app
    [InlineData("notepad.exe", "everywhere", null, null, "Block", "default_block")]           // 3. default
    [InlineData("notepad.exe", "listed_apps_only", null, null, "Allow", "default_allow")]
    [InlineData("unknown", "everywhere", "unknown", null, "Block", "default_block")]          // unknown never matches a list
    public void DestinationPrecedence(string destination, string mode, string? allowed, string? blocked, string decision, string reason)
    {
        var d = ClipboardApplications.Decide(destination,
            blocked is null ? Array.Empty<string>() : new[] { blocked },
            allowed is null ? Array.Empty<string>() : new[] { allowed }, mode);
        Assert.Equal((decision, reason), (d.Decision.ToString(), d.Reason));
    }

    // ------------------------------------------------------------------
    // Risk scoring
    // ------------------------------------------------------------------

    private static ClipboardFinding F(string detector, double confidence) =>
        new(detector, ClipboardDetectors.CategoryOf(detector), confidence, "****", "test");

    private static readonly ClipboardBehavior Quiet = new(1, 0, false, false);

    [Fact]
    public void Risk_IsDeterministic_Bounded_AndExplained()
    {
        var findings = new[] { F(ClipboardDetectors.PrivateKey, 0.99), F(ClipboardDetectors.CardNumber, 0.95) };
        var a = ClipboardRiskScorer.Score(findings, ClipboardOperations.PasteBlocked, "mstsc.exe",
            new ClipboardApplications.AppDecision(ClipboardApplications.Decision.Block, "blocked_app"), new ClipboardBehavior(5, 5, true, true));
        var b = ClipboardRiskScorer.Score(findings, ClipboardOperations.PasteBlocked, "mstsc.exe",
            new ClipboardApplications.AppDecision(ClipboardApplications.Decision.Block, "blocked_app"), new ClipboardBehavior(5, 5, true, true));
        Assert.Equal(a.Score, b.Score);
        Assert.Equal(100, a.Score); // capped
        Assert.Equal("critical", a.Band);
        Assert.Equal(new[] { "content:private_key", "operation:paste_blocked", "destination:blocked_app",
            "behavior:repeated_sensitive_copies", "behavior:repeated_sensitive_pastes", "behavior:rapid_copy_paste", "behavior:large_volume" },
            a.Reasons.Select(r => r.Code));
    }

    [Theory]
    [InlineData(ClipboardDetectors.PrivateKey, 0.99, 60)]
    [InlineData(ClipboardDetectors.ApiKey, 0.95, 54)]
    [InlineData(ClipboardDetectors.CardNumber, 0.95, 49)]
    [InlineData(ClipboardDetectors.Iban, 0.95, 44)]
    [InlineData(ClipboardDetectors.NationalId, 0.85, 37)]
    [InlineData(ClipboardDetectors.Email, 0.6, 12)]
    public void Risk_ContentPoints_ScaleWithConfidence(string detector, double confidence, int expected) =>
        Assert.Equal(expected, ClipboardRiskScorer.Score(new[] { F(detector, confidence) }, ClipboardOperations.Copy, null, null, Quiet).Score);

    [Fact]
    public void Risk_Bands()
    {
        Assert.Equal(new[] { "low", "low", "medium", "medium", "high", "high", "critical", "critical" },
            new[] { 0, 24, 25, 49, 50, 74, 75, 100 }.Select(ClipboardRiskScorer.BandOf));
    }

    [Fact]
    public void Risk_LowConfidence_IsNeverHighOrCritical()
    {
        var weak = new[] { F(ClipboardDetectors.PrivateKey, 0.3) };
        var r = ClipboardRiskScorer.Score(weak, ClipboardOperations.PasteBlocked, "cmd.exe", null, new ClipboardBehavior(9, 9, true, true));
        Assert.Equal(49, r.Score);
        Assert.Equal("medium", r.Band);
        Assert.True(r.Confidence < 0.5);
    }

    [Fact]
    public void Risk_DestinationFactors()
    {
        var card = new[] { F(ClipboardDetectors.CardNumber, 0.95) };
        int Paste(string exe, ClipboardApplications.AppDecision? d = null) =>
            ClipboardRiskScorer.Score(card, ClipboardOperations.Paste, exe, d, Quiet).Score;
        var notepad = Paste("notepad.exe");
        Assert.Equal(notepad + 15, Paste("powershell.exe"));
        Assert.Equal(notepad + 15, Paste("mstsc.exe"));
        Assert.Equal(notepad + 10, Paste("chrome.exe"));
        Assert.Equal(notepad + 10, Paste("unknown"));
        Assert.Equal(notepad - 10, Paste("code.exe", new(ClipboardApplications.Decision.Allow, "allowed_app")));
    }

    [Fact]
    public void Risk_Confidence_IsNoisyOr()
    {
        var r = ClipboardRiskScorer.Score(new[] { F(ClipboardDetectors.Email, 0.6), F(ClipboardDetectors.Phone, 0.5) },
            ClipboardOperations.Copy, null, null, Quiet);
        Assert.Equal(0.8, r.Confidence);
    }

    [Fact]
    public void Risk_NoFindings_IsZero()
    {
        var r = ClipboardRiskScorer.Score(Array.Empty<ClipboardFinding>(), ClipboardOperations.Paste, "cmd.exe", null, new ClipboardBehavior(9, 9, true, true));
        Assert.Equal((0, "low"), (r.Score, r.Band)); // operation, destination and behaviour only add to a finding
    }

    // ------------------------------------------------------------------
    // HTML / RTF text extraction (no execution, no loading)
    // ------------------------------------------------------------------

    private static byte[] CfHtml(string fragment)
    {
        const string header = "Version:0.9\r\nStartHTML:{0:D10}\r\nEndHTML:{1:D10}\r\nStartFragment:{2:D10}\r\nEndFragment:{3:D10}\r\n";
        var pre = "<html><body><!--StartFragment-->";
        var post = "<!--EndFragment--></body></html>";
        var headerLength = string.Format(header, 0, 0, 0, 0).Length;
        var startHtml = headerLength;
        var startFragment = startHtml + Encoding.UTF8.GetByteCount(pre);
        var endFragment = startFragment + Encoding.UTF8.GetByteCount(fragment);
        var endHtml = endFragment + Encoding.UTF8.GetByteCount(post);
        return Encoding.UTF8.GetBytes(string.Format(header, startHtml, endHtml, startFragment, endFragment) + pre + fragment + post);
    }

    [Fact]
    public void Html_VisibleTextOnly_ScriptsAndStylesDropped()
    {
        var html = CfHtml("<p>Card <b>4532 0151 1283 0366</b></p><script>alert('x');fetch('https://evil.test')</script><style>p{}</style><img src=\"https://tracker.test/p.gif\">");
        var text = ClipboardMarkup.HtmlToText(html, 1000, out var truncated);
        Assert.NotNull(text);
        Assert.Contains("4532 0151 1283 0366", text);
        Assert.DoesNotContain("alert", text);
        Assert.DoesNotContain("fetch", text);
        Assert.False(truncated);
        Assert.Single(Detect(text!), f => f.Detector == ClipboardDetectors.CardNumber);
    }

    [Fact]
    public void Html_IsBoundedByMaxChars()
    {
        var text = ClipboardMarkup.HtmlToText(CfHtml("<p>" + new string('a', 5000) + "</p>"), 100, out var truncated);
        Assert.Equal(100, text!.Length);
        Assert.True(truncated);
    }

    [Fact]
    public void Rtf_PlainText_WithoutControlWordsOrEmbeddedObjects()
    {
        var rtf = Encoding.ASCII.GetBytes(
            @"{\rtf1\ansi\deff0{\fonttbl{\f0 Calibri;}}{\colortbl;\red0\green0\blue0;}" +
            @"{\*\generator Synthetic 1.0;}\pard IBAN GB02NWBK60161331926820\par " +
            @"{\object\objemb{\*\objdata 0105000002000000}}Caf\'e9 \u8364? ok}");
        var text = ClipboardMarkup.RtfToText(rtf, 1000, out _);
        Assert.NotNull(text);
        Assert.Contains("IBAN GB02NWBK60161331926820", text);
        Assert.Contains("Café", text);
        Assert.Contains("€", text);
        Assert.DoesNotContain("Calibri", text);
        Assert.DoesNotContain("Synthetic", text);
        Assert.DoesNotContain("0105000002", text);
        Assert.DoesNotContain(@"\par", text);
    }

    [Fact]
    public void Rtf_NotRtf_OrPathologicalNesting_IsRejected()
    {
        Assert.Null(ClipboardMarkup.RtfToText(Encoding.ASCII.GetBytes("plain text"), 100, out _));
        var deep = Encoding.ASCII.GetBytes(@"{\rtf1" + new string('{', 2000) + "x" + new string('}', 2000) + "}");
        Assert.Null(ClipboardMarkup.RtfToText(deep, 100, out _));
    }

    // ------------------------------------------------------------------
    // Event building and privacy
    // ------------------------------------------------------------------

    [Fact]
    public void Event_CannotBeBuiltWithoutFindings_AndPastesNeedADestination()
    {
        var classification = new ClipboardClassification(ClipboardContentKinds.Text, ClipboardTextTypes.OrdinaryText, 5);
        var meta = new ClipboardContentMeta(5, false, "unicode", "ok", 1, false, false, 0, null, null, null, null, null, null);
        var p = new TextFindingProvenance(1, "u", null, DateTimeOffset.UnixEpoch);
        var risk = new ClipboardRiskResult(0, "low", 0, Array.Empty<ClipboardRiskReason>());
        Assert.Throws<ArgumentException>(() => ClipboardEventItem.ForOperation("copy", classification, Array.Empty<ClipboardFinding>(), risk,
            "logged", "copy", null, null, meta, p, null));
        Assert.ThrowsAny<ArgumentException>(() => ClipboardEventItem.ForOperation("paste", classification, new[] { F(ClipboardDetectors.Email, 0.6) }, risk,
            "allowed", "blocking_off", null, "keyboard", meta, p, null));
    }

    [Fact]
    public void Sensitivity_Levels()
    {
        Assert.Equal("restricted", ClipboardSensitivityLevels.Of(new[] { F(ClipboardDetectors.Email, 1), F(ClipboardDetectors.Jwt, 1) }));
        Assert.Equal("confidential", ClipboardSensitivityLevels.Of(new[] { F(ClipboardDetectors.NationalId, 1) }));
        Assert.Equal("internal", ClipboardSensitivityLevels.Of(new[] { F(ClipboardDetectors.SuspiciousUrl, 1) }));
    }
}
