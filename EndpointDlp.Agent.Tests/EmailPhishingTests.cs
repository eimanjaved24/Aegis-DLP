using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Email phishing end to end inside the agent: the MIME parser, email
// features, the CEAS-trained email model, EmailPhishingAnalyzer (with the
// existing URL pipeline) and EmailPhishingWorker's drop-folder ingestion to
// the encrypted phishing queue and upload. Every message is synthetic:
// reserved .example/.test domains, documentation IP ranges, invented names.
public class EmailPhishingTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisEmail_" + Guid.NewGuid().ToString("N"));

    public EmailPhishingTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* best effort */ }
    }

    private static byte[] Raw(string s) => Encoding.UTF8.GetBytes(s.Replace("\n", "\r\n"));

    private static ParsedEmail Parse(string s) => EmailMessageParser.Parse(Raw(s));

    // --- synthetic messages ----------------------------------------------------------------

    internal const string CredentialPhish =
        "From: \"PayPal Security\" <security@paypa1-support.example>\n" +
        "Reply-To: verify-team@collect-desk.example\n" +
        "To: employee@company.test\n" +
        "Subject: URGENT: Your account has been suspended - verify within 24 hours\n" +
        "Message-ID: <synthetic-cred-001@paypa1-support.example>\n" +
        "Date: Mon, 05 Oct 2026 09:00:00 +0000\n" +
        "MIME-Version: 1.0\n" +
        "Content-Type: text/html; charset=utf-8\n\n" +
        "<html><body><p>Dear customer,</p><p>We detected unusual activity and your account has been suspended. " +
        "You must verify your account immediately or it will be permanently closed.</p>" +
        "<p><a href=\"http://198.51.100.23/paypal/webscr/login.php?cmd=_login\">https://www.paypal.com/signin</a></p>" +
        "<p>Confirm your password and login details within 24 hours.</p></body></html>\n";

    internal const string FinancialPhish =
        "From: \"Accounts Payable\" <ap@invoice-settlement.example>\n" +
        "Reply-To: payments@wire-desk.example\n" +
        "To: finance@company.test\n" +
        "Subject: Overdue invoice #448213 - immediate wire transfer required\n" +
        "Message-ID: <synthetic-fin-002@invoice-settlement.example>\n" +
        "Content-Type: text/plain; charset=us-ascii\n\n" +
        "Hello,\n\nYour payment for invoice 448213 is overdue. To avoid a penalty and legal action, " +
        "send a wire transfer of $14,850.00 USD immediately to our new bank account. " +
        "Click here to confirm your billing and banking details: http://203.0.113.77/billing/update/payment.php\n" +
        "This is your final notice.\n";

    internal const string PasswordResetPhish =
        "From: \"Microsoft 365 Admin\" <no-reply@m365-helpdesk.example>\n" +
        "To: employee@company.test\n" +
        "Subject: Password expires today - action required\n" +
        "Message-ID: <synthetic-reset-003@m365-helpdesk.example>\n" +
        "MIME-Version: 1.0\n" +
        "Content-Type: multipart/alternative; boundary=\"b1\"\n\n" +
        "--b1\nContent-Type: text/plain; charset=utf-8\n\n" +
        "Your password will expire today. Reset your password now to keep access: " +
        "https://microsoft-office365-login.example.top/owa/auth/login.php\nVerify your login immediately.\n" +
        "--b1\nContent-Type: text/html; charset=utf-8\n\n" +
        "<p>Your password will expire today. <a href=\"https://microsoft-office365-login.example.top/owa/auth/login.php\">Reset password</a></p>\n" +
        "--b1--\n";

    internal const string BenignColleague =
        "From: \"Sana Malik\" <sana.malik@company.test>\n" +
        "To: team@company.test\n" +
        "Subject: Notes from Tuesday's planning meeting\n" +
        "Message-ID: <synthetic-benign-004@company.test>\n" +
        "Content-Type: text/plain; charset=utf-8\n\n" +
        "Hi all,\n\nThanks for joining the planning meeting. I've put the notes and the draft roadmap in the team folder. " +
        "Let's review the timeline for the Q4 release next week and agree owners for each milestone.\n\nBest,\nSana\n";

    internal const string BenignNewsletter =
        "From: \"Python Weekly\" <newsletter@pythonweekly.example>\n" +
        "To: subscriber@company.test\n" +
        "Subject: Python Weekly - Issue 712\n" +
        "Message-ID: <synthetic-news-005@pythonweekly.example>\n" +
        "Content-Type: text/plain; charset=utf-8\n\n" +
        "This week's articles: understanding asyncio task groups, a tour of the new type parameter syntax, " +
        "and profiling memory in long-running services. Read more at https://www.pythonweekly.example/issues/712\n" +
        "You are receiving this because you subscribed. Unsubscribe: https://www.pythonweekly.example/unsubscribe\n";

    // --- parser ---------------------------------------------------------------------------------

    [Fact]
    public void Parser_PlainText_Headers()
    {
        var e = Parse(BenignColleague);
        Assert.Equal(("Sana Malik", "sana.malik@company.test", "company.test"), (e.From!.DisplayName, e.From.Address, e.From.Domain));
        Assert.Equal("team@company.test", Assert.Single(e.To).Address);
        Assert.Equal("Notes from Tuesday's planning meeting", e.Subject);
        Assert.Equal("<synthetic-benign-004@company.test>", e.MessageId);
        Assert.Contains("planning meeting", e.PlainText);
        Assert.Empty(e.Warnings);
        Assert.False(e.Truncated);
    }

    [Fact]
    public void Parser_Html_TextLinksHiddenFormsScripts_NothingExecuted()
    {
        var e = Parse(
            "From: a@b.example\nSubject: x\nContent-Type: text/html\n\n" +
            "<html><head><title>T</title><style>.x{color:red}</style><script>alert('no')</script></head><body>" +
            "<p>Visible &amp; decoded</p><div style=\"display:none\">hidden filler text that is invisible to the reader here</div>" +
            "<span style='font-size:0px'>more hidden words for the filter</span>" +
            "<a href=\"https://evil.example/login\">www.bank.example</a><a href='http://ok.example/x'>Click</a>" +
            "<form action=\"https://evil.example/post\"><input name=p></form><script src=\"https://cdn.example/a.js\"></script></body></html>");
        Assert.Contains("Visible & decoded", e.HtmlText);
        Assert.DoesNotContain("alert", e.HtmlText);
        Assert.DoesNotContain("color:red", e.HtmlText);
        Assert.DoesNotContain("hidden filler", e.HtmlText);
        Assert.True(e.HiddenHtmlChars > 40);
        Assert.Equal((1, 2), (e.HtmlForms, e.HtmlScripts));
        Assert.Equal(new[] { ("https://evil.example/login", "www.bank.example"), ("http://ok.example/x", "Click") },
            e.HtmlLinks.Select(l => (l.Href, l.VisibleText)));
        Assert.Equal(e.HtmlText, e.BodyText);
    }

    [Fact]
    public void Parser_MultipartAlternative_QuotedPrintableAndBase64_Charsets()
    {
        var html = Convert.ToBase64String(Encoding.UTF8.GetBytes("<p>Caf" + (char)0xE9 + " HTML part</p>"));
        var e = Parse(
            "From: a@b.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=XYZ\n\n" +
            "preamble\n--XYZ\nContent-Type: text/plain; charset=iso-8859-1\nContent-Transfer-Encoding: quoted-printable\n\n" +
            "Caf=E9 plain part with a soft=\nbreak\n--XYZ\nContent-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: base64\n\n" +
            html + "\n--XYZ--\nepilogue\n");
        Assert.Equal("Caf" + (char)0xE9 + " plain part with a softbreak", e.PlainText.Trim());
        Assert.Contains("Caf" + (char)0xE9 + " HTML part", e.HtmlText);
        Assert.Equal(e.PlainText, e.BodyText); // plain preferred
    }

    [Fact]
    public void Parser_EncodedWordHeaders()
    {
        var e = Parse("From: =?UTF-8?B?" + Convert.ToBase64String(Encoding.UTF8.GetBytes("Zo" + (char)0xEB + " Support")) + "?= <z@s.example>\n" +
                      "Subject: =?iso-8859-1?Q?Caf=E9_menu?= =?UTF-8?B?" + Convert.ToBase64String(Encoding.UTF8.GetBytes(" today")) + "?=\n\nbody");
        Assert.Equal("Caf" + (char)0xE9 + " menu today", e.Subject);
        Assert.Equal("Zo" + (char)0xEB + " Support", e.From!.DisplayName);
    }

    [Fact]
    public void Parser_Attachments_AreMetadataOnly()
    {
        var payload = Convert.ToBase64String(new byte[3000]);
        var e = Parse(
            "From: a@b.example\nSubject: files\nContent-Type: multipart/mixed; boundary=\"m\"\n\n" +
            "--m\nContent-Type: text/plain\n\nSee attached.\n" +
            "--m\nContent-Type: application/octet-stream; name=\"invoice.pdf.exe\"\nContent-Disposition: attachment; filename=\"invoice.pdf.exe\"\nContent-Transfer-Encoding: base64\n\n" + payload + "\n" +
            "--m\nContent-Type: application/pdf\nContent-Disposition: attachment; filename*=utf-8''Q4%20report.pdf\n\nRAWPDF\n" +
            "--m\nContent-Type: text/html; name=\"login.html\"\nContent-Disposition: attachment; filename=\"..\\\\..\\\\login.html\"\n\n<form></form>\n" +
            "--m--\n");
        Assert.Equal("See attached.", e.PlainText.Trim());
        Assert.Equal(new[] { ("invoice.pdf.exe", "exe"), ("Q4 report.pdf", "pdf"), ("login.html", "html") },
            e.Attachments.Select(a => (a.FileName, a.Extension)));
        Assert.Equal(3000, e.Attachments[0].Size);
        Assert.Equal(0, e.HtmlForms); // an attached HTML page is never parsed as the message body
        Assert.DoesNotContain("RAWPDF", e.BodyText);
    }

    [Theory]
    [InlineData("no headers and no blank line at all, just text")]
    [InlineData("From: a@b.example\nBroken Header Without Colon\n: empty name\nSubject: s\n\nbody")]
    [InlineData("From: a@b.example\nContent-Type: multipart/mixed; boundary=zz\n\n--zz\nContent-Type: text/plain\n\nunterminated part")]
    [InlineData("From: a@b.example\nContent-Type: multipart/mixed\n\nno boundary given")]
    [InlineData("From: a@b.example\nContent-Type: text/plain; charset=x-unknown-charset\nContent-Transfer-Encoding: base64\n\n@@@not base64###")]
    [InlineData("From: <<<>>>\nTo: ,,,\nSubject: =?bogus?X?abc?=\n\n")]
    public void Parser_MalformedInput_NeverThrows(string message)
    {
        var e = Parse(message);
        Assert.NotNull(e);
    }

    [Fact]
    public void Parser_MissingHeaders_AndReplyTo()
    {
        var bare = Parse("\n\njust a body");
        Assert.Null(bare.From);
        Assert.Equal("", bare.Subject);
        var withReply = Parse("From: a@one.example\nReply-To: \"X\" <b@two.example>\n\nhi");
        Assert.Equal("two.example", withReply.ReplyTo!.Domain);
    }

    [Fact]
    public void Parser_Limits_Size_Depth_Parts()
    {
        var huge = "From: a@b.example\nSubject: big\n\n" + new string('x', EmailMessageParser.MaxMessageBytes + 1000);
        var big = Parse(huge);
        Assert.True(big.Truncated);
        Assert.True(big.PlainText.Length <= EmailMessageParser.MaxBodyChars);

        var sb = new StringBuilder("From: a@b.example\nSubject: deep\n");
        for (var i = 0; i < 20; i++) sb.Append($"Content-Type: multipart/mixed; boundary=b{i}\n\n--b{i}\n");
        sb.Append("Content-Type: text/plain\n\ninnermost\n");
        var deep = Parse(sb.ToString());
        Assert.True(deep.Truncated);
        Assert.Contains(deep.Warnings, w => w.Contains("nesting"));

        var many = new StringBuilder("From: a@b.example\nContent-Type: multipart/mixed; boundary=p\n\n");
        for (var i = 0; i < 300; i++) many.Append("--p\nContent-Type: text/plain\n\npart\n");
        many.Append("--p--\n");
        Assert.True(Parse(many.ToString()).Truncated);
    }

    [Fact]
    public void Parser_RandomBytes_NeverThrow()
    {
        var rng = new Random(11);
        for (var i = 0; i < 200; i++)
        {
            var bytes = new byte[rng.Next(0, 4000)];
            rng.NextBytes(bytes);
            EmailMessageParser.Parse(bytes);
        }
    }

    // --- features / model -------------------------------------------------------------------------

    [Fact]
    public void Features_AreDeterministic_AndCarryBodyUrls()
    {
        var input = new EmailFeatureInput("x@paypa1-support.example", "PayPal", "Verify your account", "Click here http://198.51.100.1/login now");
        var a = EmailFeatureExtractor.Extract(input);
        var b = EmailFeatureExtractor.Extract(input);
        Assert.Equal(a.Dense, b.Dense);
        Assert.Equal(a.HashedTokens, b.HashedTokens);
        Assert.Equal(EmailFeatureExtractor.DenseNames.Count, a.Dense.Length);
        Assert.Equal("http://198.51.100.1/login", Assert.Single(a.UrlsInBody));
        Assert.All(a.HashedTokens, t => Assert.InRange(t, 0, EmailFeatureExtractor.HashBuckets - 1));
        Assert.Equal(EmailFeatureExtractor.Bucket("b:verify"), EmailFeatureExtractor.Bucket("b:verify"));
    }

    [Fact]
    public void ShippedEmailModel_LoadsPinned_AndSeparatesPhishingFromBenign()
    {
        var model = EmailMlModel.LoadDefault();
        Assert.True(model.IsLoaded, model.Reason);
        Assert.Equal(EmailModelManifest.ModelVersion, model.ModelVersion);
        double Score(string m)
        {
            var e = Parse(m);
            return model.Predict(EmailFeatureExtractor.Extract(new EmailFeatureInput(e.From?.Address, e.From?.DisplayName, e.Subject, e.BodyText)))!.Probability;
        }
        Assert.True(Score(CredentialPhish) > 0.5);
        Assert.True(Score(FinancialPhish) > 0.5);
        Assert.True(Score(BenignColleague) < 0.5);
        Assert.Equal(Score(CredentialPhish), Score(CredentialPhish));
    }

    [Fact]
    public void EmailModel_MissingCorruptTamperedIncompatible_IsUnavailable()
    {
        Assert.Equal(PhishingModelStatus.Missing, EmailMlModel.Load(Path.Combine(_dir, "none.json"), null).Status);
        var shipped = Path.Combine(AppContext.BaseDirectory, EmailMlModel.RelativePath);
        Assert.Equal(PhishingModelStatus.IntegrityMismatch, EmailMlModel.Load(shipped, new string('0', 64)).Status);
        var corrupt = Path.Combine(_dir, "c.json");
        File.WriteAllText(corrupt, "{ nope");
        Assert.Equal(PhishingModelStatus.Corrupt, EmailMlModel.Load(corrupt, null).Status);
        var incompatible = Path.Combine(_dir, "i.json");
        File.WriteAllText(incompatible, File.ReadAllText(shipped).Replace("\"email-v1\"", "\"email-v0\""));
        Assert.Equal(PhishingModelStatus.Incompatible, EmailMlModel.Load(incompatible, null).Status);
        var truncated = Path.Combine(_dir, "t.json");
        File.WriteAllText(truncated, File.ReadAllText(shipped).Replace("\"hash_buckets\":4096", "\"hash_buckets\":4095"));
        Assert.Equal(PhishingModelStatus.Incompatible, EmailMlModel.Load(truncated, null).Status);
        Assert.Null(EmailMlModel.Unavailable(PhishingModelStatus.Missing, "x").Predict(EmailFeatureExtractor.Extract(new("a@b.c", null, "s", "b"))));
    }

    // --- analyzer ---------------------------------------------------------------------------------

    private static EmailPhishingAnalyzer Analyzer(Func<string, bool>? knownBad = null, EmailMlModel? model = null) => new(
        new PhishingAnalyzer(new HostPredicateThreatLookup(knownBad ?? (_ => false)), PhishingMlModel.Shared),
        () => model ?? EmailMlModel.Shared());

    private static readonly EmailPhishingSettings On = EmailPhishingSettings.Default with { Enabled = true };

    private static EmailPhishingAnalysis Analyze(string message, EmailPhishingAnalyzer? analyzer = null, EmailPhishingSettings? s = null)
    {
        var raw = Raw(message);
        var e = EmailMessageParser.Parse(raw);
        return (analyzer ?? Analyzer()).Analyze(e, EmailPhishingAnalyzer.MessageHash(e, raw), s ?? On, PhishingAnalysisSettings.Default);
    }

    [Fact]
    public void CredentialPhishing_IsDetected_WithExplainedEvidence()
    {
        var a = Analyze(CredentialPhish);
        Assert.True(a.IsDetection, a.Notes);
        Assert.True(a.Confidence >= 0.9);
        Assert.Equal("critical", a.RiskBand);
        var codes = a.Evidence.Select(e => e.Code).ToList();
        foreach (var expected in new[] { "email_model", "reply_to_mismatch", "display_name_impersonation", "link_text_mismatch", "credential_request" })
        {
            Assert.Contains(expected, codes);
        }
        Assert.Equal("paypa1-support.example", a.SenderDomain);
        Assert.Equal(PhishingUrlMatchType.EmailModel, a.MatchType); // email classifier + indicators, ahead of the URL model alone
        Assert.NotNull(a.EmailModelScore);
        // The link's visible text is itself a URL: the shown one and the real target.
        Assert.Equal(2, a.UrlCount);
        Assert.Equal("198.51.100.23", a.PrimaryUrl!.Url.Host);
    }

    [Theory]
    [InlineData(FinancialPhish)]
    [InlineData(PasswordResetPhish)]
    public void FinancialAndPasswordResetPhishing_AreDetected(string message)
    {
        var a = Analyze(message);
        Assert.True(a.IsDetection, a.Notes);
        Assert.True(a.RiskScore >= 50, a.Notes);
    }

    [Theory]
    [InlineData(BenignColleague)]
    [InlineData(BenignNewsletter)]
    public void BenignMail_IsNotDetected_AndStaysLow(string message)
    {
        var a = Analyze(message);
        Assert.False(a.IsDetection, a.Notes);
        Assert.True(a.Confidence < 0.5, a.Notes);
        Assert.True(a.RiskScore <= 49);
    }

    [Fact]
    public void BenignMarketing_WithAnOffer_IsNotDetected()
    {
        var a = Analyze(
            "From: \"Northwind Outdoor\" <deals@northwind-outdoor.example>\nTo: subscriber@company.test\n" +
            "Subject: Autumn sale: 20% off hiking boots\nContent-Type: text/plain\n\n" +
            "Our autumn sale is on. Take 20% off hiking boots and rain jackets this week. " +
            "Shop the collection: https://www.northwind-outdoor.example/autumn-sale\nManage preferences or unsubscribe at any time.\n");
        Assert.False(a.IsDetection, a.Notes);
    }

    [Fact]
    public void ImpersonationAndThreatLanguage_AreEvidence()
    {
        var a = Analyze(
            "From: \"Netflix Billing\" <billing@stream-renewals.example>\nTo: user@company.test\n" +
            "Subject: Final notice: account will be terminated\n\n" +
            "Your membership will be terminated and your account permanently closed unless you update your payment today.\n");
        var codes = a.Evidence.Select(e => e.Code).ToList();
        Assert.Contains("display_name_impersonation", codes);
        Assert.Contains("urgency_or_threat", codes);
    }

    [Fact]
    public void UrlInEmail_FeedMatch_TyposquatLink_MultipleUrls_NoUrls()
    {
        const string Body = "From: \"IT\" <it@company.test>\nTo: u@company.test\nSubject: Shared document\n\nThe document is ready: ";
        var feed = Analyze(Body + "https://listed-phish.example/doc\n", Analyzer(h => h == "listed-phish.example"));
        Assert.True(feed.IsDetection);
        Assert.Equal((PhishingUrlMatchType.Blocklist, "urlhaus"), (feed.MatchType, feed.BlocklistSource));
        Assert.Contains(feed.Evidence, e => e.Code == "threat_feed:urlhaus");

        var typo = Analyze(Body + "https://paypa1.com/doc\n");
        Assert.Equal((true, PhishingUrlMatchType.Typosquat, "paypal.com"), (typo.IsDetection, typo.MatchType, typo.MatchedBrand));

        var many = Analyze(Body + "https://listed-phish.example/a https://paypa1.com/b https://docs.example.org/c\n", Analyzer(h => h == "listed-phish.example"));
        Assert.Equal(3, many.UrlCount);
        Assert.Contains(many.Evidence, e => e.Code == "multiple_suspicious_urls");

        var none = Analyze(BenignColleague);
        Assert.Equal(0, none.UrlCount);
        Assert.Null(none.PrimaryUrl);
    }

    [Fact]
    public void SenderLookalikeDomain_IsATyposquatDetection()
    {
        var a = Analyze("From: billing@paypal-support.example\nTo: u@company.test\nSubject: receipt\n\nThanks for your purchase.\n");
        Assert.Equal((true, PhishingUrlMatchType.Typosquat), (a.IsDetection, a.MatchType));
        Assert.Contains(a.Evidence, e => e.Code == "sender_lookalike");
    }

    [Fact]
    public void DangerousAttachments_AreStaticMetadataEvidence()
    {
        var a = Analyze(
            "From: a@shipping-notice.example\nTo: u@company.test\nSubject: Delivery documents\nContent-Type: multipart/mixed; boundary=q\n\n" +
            "--q\nContent-Type: text/plain\n\nOpen the attachment to confirm your delivery.\n" +
            "--q\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=\"waybill.pdf.exe\"\n\nMZ\n--q--\n");
        var codes = a.Evidence.Select(e => e.Code).ToList();
        Assert.Contains("dangerous_attachment", codes);
        Assert.Contains("double_extension_attachment", codes);
        Assert.Equal("waybill.pdf.exe", Assert.Single(a.Attachments).FileName);
    }

    [Fact]
    public void ModelOff_UrlChecksOff_AndModelUnavailable()
    {
        var off = Analyze(CredentialPhish, s: On with { ModelEnabled = false });
        Assert.Equal("disabled", off.EmailModelEnabledStatus());
        Assert.DoesNotContain(off.Evidence, e => e.Code == "email_model");

        var noUrls = Analyze("From: \"IT\" <it@company.test>\nSubject: doc\n\nhttps://listed-phish.example/doc\n",
            Analyzer(h => h == "listed-phish.example"), On with { UrlChecksEnabled = false });
        Assert.False(noUrls.IsDetection);
        Assert.DoesNotContain(noUrls.Evidence, e => e.Code.StartsWith("threat_feed", StringComparison.Ordinal));

        var missing = Analyze(CredentialPhish, Analyzer(model: EmailMlModel.Unavailable(PhishingModelStatus.Missing, "test")));
        Assert.Equal("unavailable:Missing", missing.EmailModelStatus);
        Assert.Null(missing.EmailModelScore);
        // Deterministic indicators and the URL pipeline still work without the model.
        Assert.Contains(missing.Evidence, e => e.Code == "reply_to_mismatch");
        Assert.True(missing.Confidence > 0.5);
    }

    [Fact]
    public void ModelAlone_WithoutAConcreteIndicator_IsNotADetection()
    {
        // Spam-like wording, but no link, no credential request, no mismatch,
        // no attachment: the model may score it high, yet it is not reported.
        var a = Analyze("From: promo@deals-today.example\nSubject: WIN BIG CASH PRIZE NOW!!!\n\nCongratulations winner! Free prize money bonus, limited time only!!!\n");
        Assert.False(a.IsDetection, a.Notes);
    }

    [Fact]
    public void MinConfidence_Applies()
    {
        Assert.False(Analyze(CredentialPhish, s: On with { MinConfidence = 1.0 }).IsDetection);
        Assert.True(Analyze(CredentialPhish, s: On with { MinConfidence = 0.5 }).IsDetection);
    }

    [Fact]
    public void Privacy_SubjectMasked_NoBodyOrAddressesInEvidence()
    {
        Assert.Equal("Invoice ###### for [email] see [url]", EmailPhishingAnalyzer.MaskSubject("Invoice 448213 for jane.doe@company.test see https://x.example/y"));
        var a = Analyze(CredentialPhish);
        var json = JsonSerializer.Serialize(a.Evidence);
        Assert.DoesNotContain("employee@company.test", json);
        Assert.DoesNotContain("unusual activity", json);
        Assert.DoesNotContain("cmd=_login", json);
    }

    [Fact]
    public void MessageHashAndEventId_AreStablePerMessage()
    {
        var e = Parse(CredentialPhish);
        var h1 = EmailPhishingAnalyzer.MessageHash(e, Raw(CredentialPhish));
        var h2 = EmailPhishingAnalyzer.MessageHash(Parse(CredentialPhish + "\nextra trailing text"), Raw(CredentialPhish + "\nextra trailing text"));
        Assert.Equal(h1, h2); // same Message-ID
        Assert.Matches("^[0-9a-f]{64}$", h1);
        Assert.Equal(EmailPhishingAnalyzer.EventIdFor(h1), EmailPhishingAnalyzer.EventIdFor(h2));
        Assert.True(Guid.TryParse(EmailPhishingAnalyzer.EventIdFor(h1), out _));
        var noId = Parse("From: a@b.example\n\nx");
        Assert.NotEqual(EmailPhishingAnalyzer.MessageHash(noId, Raw("From: a@b.example\n\nx")),
            EmailPhishingAnalyzer.MessageHash(noId, Raw("From: a@b.example\n\ny")));
    }

    [Theory]
    [InlineData(null, null, null, null, null, false, true, true, 0.0, 0)]
    [InlineData(true, false, false, 0.6, 40, true, false, false, 0.6, 40)]
    [InlineData(true, null, null, 9.0, 999, true, true, true, 1.0, 100)]
    public void EmailSettings_FromPolicy(bool? on, bool? model, bool? urls, double? minC, int? minR,
        bool eOn, bool eModel, bool eUrls, double eMinC, int eMinR)
    {
        var cfg = on is null && model is null && urls is null && minC is null && minR is null
            ? null
            : new PhishingConfig(EmailScanningEnabled: on, EmailModelEnabled: model, EmailUrlChecksEnabled: urls, EmailMinConfidence: minC, EmailMinAlertRisk: minR);
        Assert.Equal(new EmailPhishingSettings(eOn, eModel, eUrls, eMinC, eMinR), EmailPhishingSettings.From(cfg));
    }

    // --- worker: drop folder -> queue -> upload -------------------------------------------------

    private sealed class FakeManager : HttpMessageHandler
    {
        public List<JsonElement> Events { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = await request.Content!.ReadAsByteArrayAsync(ct);
            var events = JsonDocument.Parse(body).RootElement.GetProperty("events").EnumerateArray().Select(e => e.Clone()).ToList();
            Events.AddRange(events);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { ok = true, inserted = events.Count }) };
        }
    }

    private (EmailPhishingWorker Worker, PhishingUrlEventQueue Queue, PhishingDetectionState State, string Inbox, PhishingUrlDetector Detector, FakeManager Manager) Harness()
    {
        var inbox = Directory.CreateDirectory(Path.Combine(_dir, "inbox")).FullName;
        var options = new TestOptionsMonitor<AgentOptions>(new AgentOptions { ManagerBaseUrl = "http://manager.test", EmailDropFolder = inbox, PhishingUrlBatchSize = 1 });
        var state = new PhishingDetectionState { Enabled = true, PolicyId = "44444444-4444-4444-4444-444444444444", EmailSettings = On };
        var queue = new PhishingUrlEventQueue(_dir);
        var feeds = new PhishingThreatFeeds(
            new PhishingBlocklistFeed(NullLogger.Instance, new HttpClient(), cacheDirectory: null),
            new PhishTankFeed(NullLogger.Instance, new HttpClient(), cacheDirectory: null));
        var urlAnalyzer = new PhishingAnalyzer(feeds, PhishingMlModel.Shared);
        var worker = new EmailPhishingWorker(NullLogger<EmailPhishingWorker>.Instance, state,
            new EmailPhishingAnalyzer(urlAnalyzer, EmailMlModel.Shared), queue, options);
        var configStore = new ConfigStore(_dir);
        configStore.Save(new AgentIdentity("d", "t", "e"));
        var manager = new FakeManager();
        var detector = new PhishingUrlDetector(NullLogger<PhishingUrlDetector>.Instance, new ManagerApiClient(new HttpClient(manager), options),
            configStore, state, feeds, urlAnalyzer, queue, options);
        return (worker, queue, state, inbox, detector, manager);
    }

    [Fact]
    public void Worker_PolicyOff_ReadsNothing()
    {
        var h = Harness();
        File.WriteAllText(Path.Combine(h.Inbox, "a.eml"), CredentialPhish);

        h.State.Enabled = false;
        Assert.Empty(h.Worker.PollOnce());
        h.State.Enabled = true;
        h.State.EmailSettings = On with { Enabled = false };
        Assert.Empty(h.Worker.PollOnce());

        Assert.True(File.Exists(Path.Combine(h.Inbox, "a.eml"))); // untouched
        Assert.Equal(0, h.Queue.Count());
    }

    [Fact]
    public async Task Worker_PolicyOn_QueuesOneEmailEvent_RemovesMessages_UploadsWithoutBody()
    {
        var h = Harness();
        File.WriteAllText(Path.Combine(h.Inbox, "1-phish.eml"), CredentialPhish);
        File.WriteAllText(Path.Combine(h.Inbox, "2-benign.eml"), BenignColleague);
        File.WriteAllText(Path.Combine(h.Inbox, "ignored.txt"), "not an email");

        var results = h.Worker.PollOnce();

        Assert.Equal(2, results.Count);
        Assert.Empty(Directory.GetFiles(h.Inbox, "*.eml"));
        Assert.True(File.Exists(Path.Combine(h.Inbox, "ignored.txt")));
        var e = Assert.Single(h.Queue.PeekBatch(10));
        Assert.Equal(("email", "paypa1-support.example", null, null), (e.Source, e.EmailSenderDomain, e.BrowserProcessName, e.BrowserProcessId));
        Assert.Equal("198.51.100.23", e.Host);
        Assert.Equal("http://198.51.100.23/paypal/webscr/login.php?cmd=*", e.Url);
        Assert.NotNull(e.EmailModelScore);
        Assert.Equal(EmailFeatureExtractor.FeatureVersion, e.FeatureVersion);
        Assert.Equal(EmailPhishingAnalyzer.EventIdFor(e.EmailMessageHash!), e.EventId);

        await h.Detector.MaybeFlushAsync(CancellationToken.None);
        var sent = Assert.Single(h.Manager.Events).GetRawText();
        Assert.Contains("\"source\":\"email\"", sent);
        Assert.DoesNotContain("unusual activity", sent);   // body
        Assert.DoesNotContain("employee@company.test", sent); // recipient
        Assert.DoesNotContain("security@", sent);           // sender local part
    }

    [Fact]
    public void Worker_DuplicateMessage_IsScannedOnce_WithTheSameEventId()
    {
        var h = Harness();
        File.WriteAllText(Path.Combine(h.Inbox, "a.eml"), CredentialPhish);
        h.Worker.PollOnce();
        File.WriteAllText(Path.Combine(h.Inbox, "a-again.eml"), CredentialPhish);
        Assert.Empty(h.Worker.PollOnce());
        Assert.Single(h.Queue.PeekBatch(10));
    }

    [Fact]
    public void Worker_ALockedFile_IsRetriedLater()
    {
        var h = Harness();
        var path = Path.Combine(h.Inbox, "locked.eml");
        File.WriteAllText(path, CredentialPhish);
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.Empty(h.Worker.PollOnce());
        }
        Assert.Single(h.Worker.PollOnce());
        Assert.Single(h.Queue.PeekBatch(10));
    }
}

internal static class EmailAnalysisTestExtensions
{
    public static string EmailModelEnabledStatus(this EmailPhishingAnalysis a) => a.EmailModelStatus;
}
