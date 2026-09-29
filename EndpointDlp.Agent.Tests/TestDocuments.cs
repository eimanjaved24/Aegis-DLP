using System.IO.Compression;
using System.Security;
using System.Text;
using UglyToad.PdfPig.Fonts.Standard14Fonts;
using UglyToad.PdfPig.Writer;

namespace EndpointDlp.Agent.Tests;

// Builds real DOCX / XLSX / PDF files for extraction tests. DOCX and XLSX
// are written as genuine Office Open XML packages (content types,
// relationships, the parts Word/Excel read, correct namespaces); PDFs are
// produced by PdfPig's own document builder.
internal static class TestDocuments
{
    private const string WordNs = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    private const string SheetNs = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";

    public static string Esc(string s) => SecurityElement.Escape(s)!;

    public static void WriteZip(string path, IEnumerable<(string Name, string Content)> parts)
    {
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var (name, content) in parts)
        {
            using var w = new StreamWriter(zip.CreateEntry(name).Open(), new UTF8Encoding(false));
            w.Write(content);
        }
    }

    // bodyXml: the inside of <w:body>. Optional header text becomes header1.xml.
    public static void Docx(string path, string bodyXml, string? headerText = null, IEnumerable<(string, string)>? extraParts = null)
    {
        var parts = new List<(string, string)>
        {
            ("[Content_Types].xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">" +
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>" +
                "<Default Extension=\"xml\" ContentType=\"application/xml\"/>" +
                "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>" +
                "</Types>"),
            ("_rels/.rels",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
                "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>" +
                "</Relationships>"),
            ("word/document.xml",
                $"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:document xmlns:w=\"{WordNs}\"><w:body>{bodyXml}</w:body></w:document>"),
        };
        if (headerText is not null)
        {
            parts.Add(("word/header1.xml", $"<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:hdr xmlns:w=\"{WordNs}\"><w:p><w:r><w:t>{Esc(headerText)}</w:t></w:r></w:p></w:hdr>"));
        }
        if (extraParts is not null) parts.AddRange(extraParts);
        WriteZip(path, parts);
    }

    public static string P(params string[] runs) =>
        "<w:p>" + string.Concat(runs.Select(r => $"<w:r><w:t xml:space=\"preserve\">{Esc(r)}</w:t></w:r>")) + "</w:p>";

    public static string Table(params string[][] rows) =>
        "<w:tbl>" + string.Concat(rows.Select(r => "<w:tr>" + string.Concat(r.Select(c => $"<w:tc>{P(c)}</w:tc>")) + "</w:tr>")) + "</w:tbl>";

    // sheets: each sheet's rows of cell XML (see the helpers below).
    public static void Xlsx(string path, string[] sharedStrings, params string[][][] sheets)
    {
        var parts = new List<(string, string)>
        {
            ("[Content_Types].xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">" +
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>" +
                "<Default Extension=\"xml\" ContentType=\"application/xml\"/>" +
                "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>" +
                "</Types>"),
            ("_rels/.rels",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
                "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>" +
                "</Relationships>"),
            ("xl/workbook.xml",
                $"<?xml version=\"1.0\" encoding=\"UTF-8\"?><workbook xmlns=\"{SheetNs}\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets>" +
                string.Concat(sheets.Select((_, i) => $"<sheet name=\"Sheet{i + 1}\" sheetId=\"{i + 1}\" r:id=\"rId{i + 1}\"/>")) +
                "</sheets></workbook>"),
            ("xl/sharedStrings.xml",
                $"<?xml version=\"1.0\" encoding=\"UTF-8\"?><sst xmlns=\"{SheetNs}\" count=\"{sharedStrings.Length}\" uniqueCount=\"{sharedStrings.Length}\">" +
                string.Concat(sharedStrings.Select(s => $"<si><t xml:space=\"preserve\">{Esc(s)}</t></si>")) + "</sst>"),
        };
        for (var i = 0; i < sheets.Length; i++)
        {
            var rows = string.Concat(sheets[i].Select((cells, r) => $"<row r=\"{r + 1}\">{string.Concat(cells)}</row>"));
            parts.Add(($"xl/worksheets/sheet{i + 1}.xml", $"<?xml version=\"1.0\" encoding=\"UTF-8\"?><worksheet xmlns=\"{SheetNs}\"><sheetData>{rows}</sheetData></worksheet>"));
        }
        WriteZip(path, parts);
    }

    public static string SharedCell(int index) => $"<c t=\"s\"><v>{index}</v></c>";
    public static string InlineCell(string text) => $"<c t=\"inlineStr\"><is><t>{Esc(text)}</t></is></c>";
    public static string NumberCell(string number) => $"<c><v>{number}</v></c>";
    public static string FormulaStringCell(string formula, string cachedResult) => $"<c t=\"str\"><f>{Esc(formula)}</f><v>{Esc(cachedResult)}</v></c>";

    // One line of text per page.
    public static void Pdf(string path, params string[] pages)
    {
        var builder = new PdfDocumentBuilder();
        var font = builder.AddStandard14Font(Standard14Font.Helvetica);
        foreach (var text in pages)
        {
            var page = builder.AddPage(UglyToad.PdfPig.Content.PageSize.A4);
            if (text.Length > 0)
            {
                page.AddText(text, 11, new UglyToad.PdfPig.Core.PdfPoint(40, 780), font);
            }
        }
        File.WriteAllBytes(path, builder.Build());
    }
}
