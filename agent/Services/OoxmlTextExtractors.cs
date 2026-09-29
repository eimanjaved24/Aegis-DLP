using System.IO.Compression;
using System.Xml;

namespace EndpointDlp.Agent.Services;

// DOCX / XLSX text extraction with only in-box .NET (System.IO.Compression
// + a streaming XmlReader) -- no Office dependency, and full control of the
// limits. Both formats are ZIPs of XML parts; the shared reader below is
// where the defenses live:
//   * the archive's entry count and each part's declared compression ratio
//     are checked before anything is decompressed (decompression bombs);
//   * every part is read through a hard byte cap, enforced on the
//     decompressed stream itself, so an archive lying about sizes still
//     can't make it read more than MaxPartBytes;
//   * XML is read forward-only, with DTD processing prohibited and no
//     resolver (no external entities, no entity expansion), so nesting
//     depth costs no stack and nothing outside the part is ever fetched;
//   * only text-bearing elements are taken -- never markup, attributes or
//     formulas.
internal static class OoxmlReader
{
    private static readonly XmlReaderSettings Settings = new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        IgnoreComments = true,
        IgnoreProcessingInstructions = true,
        IgnoreWhitespace = false,
        CloseInput = true,
    };

    internal sealed class LimitExceededException : Exception
    {
        public LimitExceededException(string message) : base(message) { }
    }

    public static ZipArchive Open(string path, TextExtractionLimits limits)
    {
        var archive = new ZipArchive(
            new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, FileOptions.RandomAccess),
            ZipArchiveMode.Read);
        var entries = archive.Entries.Count;
        if (entries > limits.MaxZipEntries)
        {
            archive.Dispose();
            throw new LimitExceededException($"archive has {entries} entries, over the {limits.MaxZipEntries} limit");
        }
        return archive;
    }

    // Null if the part doesn't exist.
    public static XmlReader? OpenPart(ZipArchive archive, string name, TextExtractionLimits limits)
    {
        var entry = archive.GetEntry(name);
        if (entry is null)
        {
            return null;
        }
        if (entry.Length > 1024 * 1024 && entry.CompressedLength > 0 && entry.Length / entry.CompressedLength > limits.MaxCompressionRatio)
        {
            throw new LimitExceededException($"part {name} declares a {entry.Length / entry.CompressedLength}:1 compression ratio");
        }
        return XmlReader.Create(new CappedStream(entry.Open(), limits.MaxPartBytes), Settings);
    }

    // Reads at most `cap` bytes, then throws -- regardless of what the ZIP
    // header claimed the part's size to be.
    private sealed class CappedStream : Stream
    {
        private readonly Stream _inner;
        private readonly long _cap;
        private long _read;

        public CappedStream(Stream inner, long cap)
        {
            _inner = inner;
            _cap = cap;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = _inner.Read(buffer, offset, (int)Math.Min(count, _cap - _read + 1));
            _read += n;
            if (_read > _cap)
            {
                throw new LimitExceededException($"a document part is over {_cap} bytes decompressed");
            }
            return n;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _read; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing) _inner.Dispose();
            base.Dispose(disposing);
        }
    }

    // ReadElementContentAsString() leaves the reader ON the node after the
    // element, so the caller must not Read() again before looking at it --
    // otherwise that node (a tab, a break, a closing </si>...) is skipped.
    // Loops below use this: `consumed` = the reader already moved.
    public static bool Next(XmlReader reader, ref bool consumed)
    {
        if (consumed)
        {
            consumed = false;
            return !reader.EOF;
        }
        return reader.Read();
    }

    // Runs `extract`, mapping every way a hostile or broken document can
    // fail onto a status; never throws.
    public static TextExtractionResult Guard(Func<TextExtractionResult> extract)
    {
        try
        {
            return extract();
        }
        catch (LimitExceededException ex)
        {
            return TextExtractionResult.Fail(TextExtractionStatus.TooLarge, ex.Message);
        }
        catch (Exception ex) when (ex is InvalidDataException or XmlException or FormatException or OverflowException)
        {
            return TextExtractionResult.Fail(TextExtractionStatus.Corrupt, $"malformed document ({ex.GetType().Name})");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return TextExtractionResult.Fail(TextExtractionStatus.Unreadable, "file could not be read (locked or access denied)");
        }
    }
}

// Word: the main document plus headers, footers, footnotes, endnotes and
// comments -- paragraph text (runs joined as Word displays them, so a value
// split across runs stays intact), tabs and breaks, table cells, and tracked
// deletions (w:delText: removed from view but still in the file).
internal sealed class DocxTextExtractor : IFileTextExtractor
{
    private const string W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

    public string Source => "docx";

    public TextExtractionResult Extract(string path, TextExtractionLimits limits) => OoxmlReader.Guard(() =>
    {
        using var archive = OoxmlReader.Open(path, limits);
        if (archive.GetEntry("word/document.xml") is null)
        {
            return TextExtractionResult.Fail(TextExtractionStatus.Corrupt, "no word/document.xml part");
        }

        var parts = new List<string> { "word/document.xml" };
        parts.AddRange(archive.Entries
            .Select(e => e.FullName)
            .Where(n => n.StartsWith("word/", StringComparison.Ordinal) && n.EndsWith(".xml", StringComparison.Ordinal)
                && (n.StartsWith("word/header", StringComparison.Ordinal) || n.StartsWith("word/footer", StringComparison.Ordinal)
                    || n is "word/footnotes.xml" or "word/endnotes.xml" or "word/comments.xml"))
            .OrderBy(n => n, StringComparer.Ordinal));

        var text = new BoundedText(limits.MaxExtractedChars);
        foreach (var part in parts)
        {
            using var reader = OoxmlReader.OpenPart(archive, part, limits);
            if (reader is null) continue;
            var consumed = false;
            while (!text.Full && OoxmlReader.Next(reader, ref consumed))
            {
                if (reader.NamespaceURI != W) continue;
                if (reader.NodeType == XmlNodeType.Element)
                {
                    switch (reader.LocalName)
                    {
                        case "t":
                        case "delText":
                            text.Append(reader.ReadElementContentAsString());
                            consumed = true;
                            break;
                        case "tab":
                            text.Append('\t');
                            break;
                        case "br":
                        case "cr":
                            text.Append('\n');
                            break;
                        case "p" when reader.IsEmptyElement:
                            text.Append('\n');
                            break;
                    }
                }
                else if (reader.NodeType == XmlNodeType.EndElement)
                {
                    if (reader.LocalName is "p" or "tr") text.Append('\n');
                    else if (reader.LocalName == "tc") text.Append('\t');
                }
            }
            if (text.Full) break;
        }
        return TextExtractionResult.Ok(text.ToString(), text.Full);
    });
}

// Excel: every worksheet's cell values (shared strings, inline strings,
// formula results as cached in the file, numbers and booleans as written),
// tab-separated by cell and newline-separated by row. Formulas themselves
// are not content and are skipped. Hidden sheets are included.
internal sealed class XlsxTextExtractor : IFileTextExtractor
{
    private const string S = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";

    public string Source => "xlsx";

    public TextExtractionResult Extract(string path, TextExtractionLimits limits) => OoxmlReader.Guard(() =>
    {
        using var archive = OoxmlReader.Open(path, limits);
        var sheets = archive.Entries
            .Select(e => e.FullName)
            .Where(n => n.StartsWith("xl/worksheets/sheet", StringComparison.Ordinal) && n.EndsWith(".xml", StringComparison.Ordinal))
            .OrderBy(n => n.Length).ThenBy(n => n, StringComparer.Ordinal) // sheet2 before sheet10
            .ToList();
        if (archive.GetEntry("xl/workbook.xml") is null)
        {
            return TextExtractionResult.Fail(TextExtractionStatus.Corrupt, "no xl/workbook.xml part");
        }

        var truncated = sheets.Count > limits.MaxWorksheets;
        var shared = ReadSharedStrings(archive, limits, ref truncated);
        var text = new BoundedText(limits.MaxExtractedChars);
        var cells = 0;

        foreach (var sheet in sheets.Take(limits.MaxWorksheets))
        {
            using var reader = OoxmlReader.OpenPart(archive, sheet, limits);
            if (reader is null) continue;
            string? cellType = null;
            var consumed = false;
            while (!text.Full && OoxmlReader.Next(reader, ref consumed))
            {
                if (reader.NamespaceURI != S) continue;
                if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "c")
                {
                    if (++cells > limits.MaxCells)
                    {
                        truncated = true;
                        break;
                    }
                    cellType = reader.GetAttribute("t");
                }
                else if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "v")
                {
                    var raw = reader.ReadElementContentAsString();
                    consumed = true;
                    if (cellType == "s")
                    {
                        // Shared-string index; an out-of-range one is just skipped.
                        if (int.TryParse(raw, out var i) && i >= 0 && i < shared.Count) text.Append(shared[i]);
                    }
                    else
                    {
                        text.Append(raw); // number, bool, str (formula result), error code
                    }
                }
                else if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "t" && cellType == "inlineStr")
                {
                    text.Append(reader.ReadElementContentAsString()); // rich-text runs join, like Excel shows them
                    consumed = true;
                }
                else if (reader.NodeType == XmlNodeType.EndElement && reader.LocalName == "c")
                {
                    text.Append('\t');
                }
                else if (reader.NodeType == XmlNodeType.EndElement && reader.LocalName == "row")
                {
                    text.Append('\n');
                }
            }
            if (text.Full || cells > limits.MaxCells) break;
            text.Append('\n');
        }
        return TextExtractionResult.Ok(text.ToString(), truncated || text.Full);
    });

    // Each <si> is one string, possibly split into rich-text runs (<r><t>);
    // phonetic hints (<rPh>) are skipped.
    private static List<string> ReadSharedStrings(ZipArchive archive, TextExtractionLimits limits, ref bool truncated)
    {
        var strings = new List<string>();
        using var reader = OoxmlReader.OpenPart(archive, "xl/sharedStrings.xml", limits);
        if (reader is null) return strings;

        var budget = limits.MaxExtractedChars; // shared strings count against the same text budget
        System.Text.StringBuilder? current = null;
        var inPhonetic = false;
        var consumed = false;
        while (OoxmlReader.Next(reader, ref consumed))
        {
            if (reader.NamespaceURI != S) continue;
            if (reader.NodeType == XmlNodeType.Element)
            {
                if (reader.LocalName == "si" && !reader.IsEmptyElement) current = new System.Text.StringBuilder();
                else if (reader.LocalName == "si") strings.Add(string.Empty);
                else if (reader.LocalName == "rPh" && !reader.IsEmptyElement) inPhonetic = true;
                else if (reader.LocalName == "t" && current is not null && !inPhonetic)
                {
                    var t = reader.ReadElementContentAsString();
                    consumed = true;
                    budget -= t.Length;
                    if (budget < 0)
                    {
                        truncated = true;
                        break;
                    }
                    current.Append(t);
                }
            }
            else if (reader.NodeType == XmlNodeType.EndElement)
            {
                if (reader.LocalName == "rPh") inPhonetic = false;
                else if (reader.LocalName == "si" && current is not null)
                {
                    strings.Add(current.ToString());
                    current = null;
                    if (strings.Count >= limits.MaxSharedStrings)
                    {
                        truncated = true;
                        break;
                    }
                }
            }
        }
        return strings;
    }
}
