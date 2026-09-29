using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using EndpointDlp.Agent.Services;
using Xunit;
using static EndpointDlp.Agent.Tests.TestDocuments;

namespace EndpointDlp.Agent.Tests;

// DOCX / XLSX / PDF text extraction feeding the EXISTING detector
// (PiiDiscoveryDetector) -- plus every way a document can be empty,
// malformed, encrypted, oversized or hostile: a status, never an exception.
public class DocumentTextExtractionTests : IDisposable
{
    // The same values the existing detector tests use.
    private const string Card = "4111 1111 1111 1111";
    private const string Iban = "GB29NWBK60161331926819";
    private const string Cnic = "42101-1234567-1";
    private const string Phone = "03001234567";
    private const string Passport = "AB1234567";

    private static readonly PiiDiscoveryDetector.DetectorConfig AllOn =
        new(CardNumber: true, Iban: true, NationalId: true, Phone: true, PassportNumber: true);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisDlpExtract_" + Guid.NewGuid());

    public DocumentTextExtractionTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); }
        catch { /* best-effort cleanup */ }
    }

    private string P_(string name) => Path.Combine(_dir, name);

    private static HashSet<string> Detected(string text) =>
        PiiDiscoveryDetector.Scan(text, AllOn).Select(m => m.DetectionType).ToHashSet();

    private static TextExtractionResult Extract(string path, TextExtractionLimits? limits = null) =>
        DocumentTextExtractors.Extract(path, Path.GetExtension(path).TrimStart('.'), limits);

    // --- DOCX -------------------------------------------------------------------

    [Fact]
    public void Docx_ParagraphsTablesAndHeader_FeedTheExistingDetectors()
    {
        var path = P_("customer.docx");
        Docx(path,
            P("Quarterly customer summary. Card ", "4111 1111", " 1111 1111", " on file.") + // split across runs, as Word does
            Table(new[] { "Account", "IBAN" }, new[] { "Main", Iban }) +
            P($"Mobile {Phone}"),
            headerText: $"CNIC {Cnic}");

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Extracted, r.Status);
        Assert.False(r.Truncated);
        Assert.Contains("Quarterly customer summary", r.Text);
        Assert.Contains(Card, r.Text);                // runs joined as Word displays them
        Assert.DoesNotContain("<w:", r.Text);         // text only, never markup
        Assert.Superset(new HashSet<string> { "card_number", "iban", "national_id", "phone" }, Detected(r.Text));
    }

    [Fact]
    public void Docx_TabsBreaksAndTrackedDeletions_AreReadCorrectly()
    {
        var path = P_("tracked.docx");
        Docx(path,
            "<w:p><w:r><w:t>Name</w:t><w:tab/><w:t>Passport</w:t></w:r></w:p>" +
            $"<w:p><w:del><w:r><w:delText>Old passport {Passport}</w:delText></w:r></w:del></w:p>");

        var r = Extract(path);

        Assert.Contains("Name\tPassport", r.Text); // the tab right after a run is not skipped
        Assert.Contains(Passport, r.Text);         // deleted from view but still in the file
        Assert.Contains("passport_number", Detected(r.Text));
    }

    [Fact]
    public void Docx_WithNoSensitiveData_ExtractsText_AndDetectsNothing()
    {
        var path = P_("memo.docx");
        Docx(path, P("Team lunch is on Friday at noon."));

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Extracted, r.Status);
        Assert.Empty(Detected(r.Text));
    }

    [Fact]
    public void EmptyDocx_IsExtracted_AsNoText()
    {
        var path = P_("empty.docx");
        Docx(path, "");

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Extracted, r.Status);
        Assert.Equal("", r.Text.Trim());
    }

    // --- XLSX -------------------------------------------------------------------

    [Fact]
    public void Xlsx_SharedInlineNumberAndFormulaCells_AcrossSheets_FeedTheDetectors()
    {
        var path = P_("payroll.xlsx");
        Xlsx(path,
            new[] { "Employee", "IBAN", Iban },
            new[]
            {
                new[] { SharedCell(0), SharedCell(1) },
                new[] { InlineCell($"CNIC {Cnic}"), SharedCell(2) },
                new[] { NumberCell("42"), FormulaStringCell("CONCAT(A1,B1)", $"Card {Card}") },
            },
            new[] { new[] { InlineCell($"Passport {Passport}"), InlineCell($"Phone {Phone}") } }); // a second (e.g. hidden) sheet

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Extracted, r.Status);
        Assert.Contains("42", r.Text);
        Assert.DoesNotContain("CONCAT", r.Text); // formulas aren't content; their cached results are
        Assert.Superset(new HashSet<string> { "card_number", "iban", "national_id", "phone", "passport_number" }, Detected(r.Text));
    }

    [Fact]
    public void Xlsx_OverTheCellLimit_IsTruncated_NotUnbounded()
    {
        var path = P_("big.xlsx");
        var rows = Enumerable.Range(0, 500).Select(i => new[] { InlineCell($"row {i}"), NumberCell(i.ToString()) }).ToArray();
        Xlsx(path, Array.Empty<string>(), rows);

        var r = Extract(path, new TextExtractionLimits { MaxCells = 100 });

        Assert.Equal(TextExtractionStatus.Extracted, r.Status);
        Assert.True(r.Truncated);
        Assert.Contains("row 0", r.Text);
        Assert.DoesNotContain("row 499", r.Text);
    }

    [Fact]
    public void Xlsx_OverTheWorksheetLimit_IsTruncated()
    {
        var path = P_("many-sheets.xlsx");
        var sheets = Enumerable.Range(0, 5).Select(i => new[] { new[] { InlineCell($"sheet {i}") } }).ToArray();
        Xlsx(path, Array.Empty<string>(), sheets);

        var r = Extract(path, new TextExtractionLimits { MaxWorksheets = 2 });

        Assert.True(r.Truncated);
        Assert.Contains("sheet 0", r.Text);
        Assert.DoesNotContain("sheet 4", r.Text);
    }

    // --- PDF --------------------------------------------------------------------

    [Fact]
    public void Pdf_Text_FeedsTheExistingDetectors()
    {
        var path = P_("statement.pdf");
        Pdf(path, $"Card {Card} and IBAN {Iban}", $"Contact {Phone}");

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Extracted, r.Status);
        Assert.Superset(new HashSet<string> { "card_number", "iban", "phone" }, Detected(r.Text));
    }

    [Fact]
    public void Pdf_WithoutText_IsExtracted_AsNoText_NotOcr()
    {
        var path = P_("scan.pdf");
        Pdf(path, ""); // a page with no text layer, like a scanned image

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Extracted, r.Status);
        Assert.Equal("", r.Text.Trim());
    }

    [Fact]
    public void Pdf_OverThePageLimit_IsTruncated()
    {
        var path = P_("long.pdf");
        Pdf(path, Enumerable.Range(1, 6).Select(i => $"page {i}").ToArray());

        var r = Extract(path, new TextExtractionLimits { MaxPdfPages = 2 });

        Assert.True(r.Truncated);
        Assert.Contains("page 2", r.Text);
        Assert.DoesNotContain("page 3", r.Text);
    }

    [Fact]
    public void Pdf_PasswordProtected_IsEncrypted_NotACrash()
    {
        var path = P_("locked.pdf");
        Pdf(path, $"Card {Card}");
        AddStandardEncryption(path);

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Encrypted, r.Status);
        Assert.Equal("", r.Text);
    }

    // Appends an incremental update giving the PDF a Standard security
    // handler /Encrypt dictionary whose user password isn't empty -- what a
    // real "password to open" PDF has.
    private static void AddStandardEncryption(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var text = Encoding.Latin1.GetString(bytes);
        var root = Regex.Match(text, @"/Root (\d+) 0 R").Groups[1].Value;
        var size = int.Parse(Regex.Matches(text, @"/Size (\d+)").Last().Groups[1].Value);
        var prevXref = Regex.Matches(text, @"startxref\s+(\d+)").Last().Groups[1].Value;

        var objOffset = bytes.Length + 1;
        var hex32 = string.Concat(Enumerable.Repeat("5a", 32));
        var obj = $"\n{size} 0 obj\n<< /Filter /Standard /V 1 /R 2 /O <{hex32}> /U <{hex32}> /P -44 >>\nendobj\n";
        var xrefOffset = bytes.Length + Encoding.Latin1.GetByteCount(obj);
        var tail = $"xref\n{size} 1\n{objOffset:D10} 00000 n \ntrailer\n<< /Size {size + 1} /Root {root} 0 R /Prev {prevXref} /Encrypt {size} 0 R " +
                   "/ID [<00112233445566778899aabbccddeeff> <00112233445566778899aabbccddeeff>] >>\n" +
                   $"startxref\n{xrefOffset}\n%%EOF\n";
        File.WriteAllBytes(path, bytes.Concat(Encoding.Latin1.GetBytes(obj + tail)).ToArray());
    }

    // --- malformed, encrypted Office, unsupported ----------------------------

    [Fact]
    public void MalformedDocx_BrokenXml_IsCorrupt()
    {
        var path = P_("broken.docx");
        WriteZip(path, new[] { ("[Content_Types].xml", "<Types/>"), ("word/document.xml", "<w:document><w:body><w:p>unterminated") });

        Assert.Equal(TextExtractionStatus.Corrupt, Extract(path).Status);
    }

    [Fact]
    public void Docx_WhoseBytesAreNotAZip_IsUnsupported()
    {
        var path = P_("fake.docx");
        File.WriteAllText(path, "just text wearing a .docx extension");

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Unsupported, r.Status);
        Assert.Contains("content is text", r.Reason);
    }

    [Fact]
    public void TruncatedZip_IsHandled_NotThrown()
    {
        var good = P_("good.docx");
        Docx(good, P("hello"));
        var path = P_("cut.docx");
        File.WriteAllBytes(path, File.ReadAllBytes(good)[..200]);

        var r = Extract(path);

        Assert.NotEqual(TextExtractionStatus.Extracted, r.Status);
    }

    [Fact]
    public void PasswordProtectedOfficeFile_IsUnsupported()
    {
        // Encrypted DOCX/XLSX are OLE2 containers holding an EncryptedPackage, not ZIPs.
        var path = P_("protected.docx");
        File.WriteAllBytes(path, new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }.Concat(new byte[504]).ToArray());

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Unsupported, r.Status);
        Assert.Contains("encrypted or legacy", r.Reason);
    }

    [Fact]
    public void UnsupportedFormats_AreNotDocuments()
    {
        Assert.False(DocumentTextExtractors.IsDocument("pptx"));
        Assert.False(DocumentTextExtractors.IsDocument("doc"));
        Assert.False(DocumentTextExtractors.IsDocument("txt")); // plain text keeps its own, unchanged path
        Assert.Equal(TextExtractionStatus.Unsupported, DocumentTextExtractors.Extract(P_("x.pptx"), "pptx").Status);
    }

    [Fact]
    public void LockedDocument_IsUnreadable()
    {
        var path = P_("open.docx");
        Docx(path, P("hello"));
        using var exclusive = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        Assert.Equal(TextExtractionStatus.Unreadable, Extract(path).Status);
    }

    // --- hostile documents ----------------------------------------------------

    // A document.xml of ~40MB of repetitive XML compresses to a few hundred
    // KB: a decompression-bomb shape.
    private static void WriteBombDocx(string path, int megabytes)
    {
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        using (var w = new StreamWriter(zip.CreateEntry("[Content_Types].xml").Open())) w.Write("<Types/>");
        using var s = new StreamWriter(zip.CreateEntry("word/document.xml", CompressionLevel.SmallestSize).Open());
        s.Write("<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p>");
        var chunk = string.Concat(Enumerable.Repeat("<w:r><w:t>AAAAAAAAAAAAAAAA</w:t></w:r>", 1000));
        for (long written = 0; written < megabytes * 1024L * 1024; written += chunk.Length) s.Write(chunk);
        s.Write("</w:p></w:body></w:document>");
    }

    [Fact]
    public void DecompressionBomb_IsRefusedByItsCompressionRatio_WithoutInflatingIt()
    {
        var path = P_("bomb.docx");
        WriteBombDocx(path, 40);

        var before = GC.GetAllocatedBytesForCurrentThread();
        var r = Extract(path);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal(TextExtractionStatus.TooLarge, r.Status);
        Assert.Contains("compression ratio", r.Reason);
        Assert.True(allocated < 8 * 1024 * 1024, $"allocated {allocated} bytes");
    }

    [Fact]
    public void PartOverTheDecompressedByteCap_IsStoppedWhileStreaming()
    {
        var path = P_("bomb2.docx");
        WriteBombDocx(path, 40);

        // Ratio check disabled: the hard cap on the decompressed stream must still stop it.
        var r = Extract(path, new TextExtractionLimits { MaxCompressionRatio = int.MaxValue, MaxPartBytes = 2 * 1024 * 1024 });

        Assert.Equal(TextExtractionStatus.TooLarge, r.Status);
        Assert.Contains("decompressed", r.Reason);
    }

    [Fact]
    public void ExcessiveText_IsTruncatedAtTheCharacterLimit()
    {
        var path = P_("long.docx");
        Docx(path, string.Concat(Enumerable.Range(0, 2000).Select(i => P($"paragraph {i} with some ordinary words"))));

        var r = Extract(path, new TextExtractionLimits { MaxExtractedChars = 5000 });

        Assert.Equal(TextExtractionStatus.Extracted, r.Status);
        Assert.True(r.Truncated);
        Assert.Equal(5000, r.Text.Length);
    }

    [Fact]
    public void ExternalEntity_IsNeverResolved()
    {
        var secret = P_("secret.txt");
        File.WriteAllText(secret, $"Card {Card}");
        var path = P_("xxe.docx");
        WriteZip(path, new[]
        {
            ("[Content_Types].xml", "<Types/>"),
            ("word/document.xml",
                $"<?xml version=\"1.0\"?><!DOCTYPE d [<!ENTITY x SYSTEM \"file:///{secret.Replace('\\', '/')}\">]>" +
                "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>&x;</w:t></w:r></w:p></w:body></w:document>"),
        });

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Corrupt, r.Status); // DTDs are prohibited outright
        Assert.DoesNotContain(Card, r.Text);
    }

    [Fact]
    public void DeeplyNestedXml_IsStreamed_NotRecursed()
    {
        var path = P_("deep.docx");
        const int depth = 100_000;
        var body = new StringBuilder();
        for (var i = 0; i < depth; i++) body.Append("<w:sdt>");
        body.Append(P($"Card {Card}"));
        for (var i = 0; i < depth; i++) body.Append("</w:sdt>");
        Docx(path, body.ToString());

        var r = Extract(path);

        Assert.Equal(TextExtractionStatus.Extracted, r.Status);
        Assert.Contains("card_number", Detected(r.Text));
    }

    [Fact]
    public void ArchiveWithTooManyEntries_IsRefused()
    {
        var path = P_("many.docx");
        Docx(path, P("x"), extraParts: Enumerable.Range(0, 50).Select(i => ($"customXml/item{i}.xml", "<x/>")));

        var r = Extract(path, new TextExtractionLimits { MaxZipEntries = 20 });

        Assert.Equal(TextExtractionStatus.TooLarge, r.Status);
    }
}
