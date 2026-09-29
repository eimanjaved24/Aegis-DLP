namespace EndpointDlp.Agent.Services;

// Text extraction for PII/sensitive-data discovery: turns a supported
// document into plain text that the EXISTING detector
// (PiiDiscoveryDetector.Scan) runs over unchanged. Only the text goes to
// the detector; nothing extracted is ever stored or sent -- a detection
// is reported as its masked value, exactly as for plain-text files.
//
// Defensive by design: every extractor enforces TextExtractionLimits while
// streaming (never loads a whole document into memory beyond the caller's
// file-size cap), and never throws -- a malformed, encrypted, oversized or
// hostile file comes back as a non-Extracted status with a short reason
// (no file content in it). A failed extraction only means no PII scan for
// that file: the file-activity event was already recorded independently.

internal enum TextExtractionStatus
{
    Extracted,     // Text holds what was extracted (possibly Truncated at a limit)
    Unsupported,   // not a format this can read (e.g. content isn't what the extension says, legacy/encrypted Office)
    Encrypted,     // password-protected
    Corrupt,       // malformed / unparseable
    TooLarge,      // refused before reading: over a structural limit (entry count, suspicious compression ratio...)
    Unreadable,    // I/O: gone, locked, access denied
}

internal sealed record TextExtractionResult(TextExtractionStatus Status, string Text, bool Truncated, string? Reason)
{
    public static TextExtractionResult Ok(string text, bool truncated) => new(TextExtractionStatus.Extracted, text, truncated, truncated ? "extraction stopped at a limit" : null);
    public static TextExtractionResult Fail(TextExtractionStatus status, string reason) => new(status, string.Empty, false, reason);
}

// Bounds for one document. File size is capped by the caller before any
// extractor runs (AgentOptions.PiiDocumentMaxFileSizeBytes).
internal sealed record TextExtractionLimits
{
    // Extracted text handed to the detector, all formats.
    public int MaxExtractedChars { get; init; } = 2_000_000;

    // OOXML (DOCX/XLSX): a ZIP of XML parts.
    public int MaxZipEntries { get; init; } = 10_000;
    public long MaxPartBytes { get; init; } = 64L * 1024 * 1024;   // decompressed bytes read from any one part
    public int MaxCompressionRatio { get; init; } = 200;             // declared, for parts over 1MB -- a bomb signature
    public int MaxWorksheets { get; init; } = 50;
    public int MaxCells { get; init; } = 1_000_000;
    public int MaxSharedStrings { get; init; } = 1_000_000;

    // PDF.
    public int MaxPdfPages { get; init; } = 500;
    public TimeSpan PdfTimeBudget { get; init; } = TimeSpan.FromSeconds(30); // checked between pages

    public static readonly TextExtractionLimits Default = new();
}

internal interface IFileTextExtractor
{
    // "docx", "xlsx", "pdf" -- recorded as the detection's content_source.
    string Source { get; }

    TextExtractionResult Extract(string path, TextExtractionLimits limits);
}

// Picks the extractor for a document extension, and confirms from the
// file's bytes (FileTypeDetector) that it really is that format before
// parsing it -- a .docx that is actually something else isn't fed to the
// DOCX parser. Plain-text formats never come through here: they keep the
// scan hook's original File.ReadAllText path, unchanged.
internal static class DocumentTextExtractors
{
    private static readonly Dictionary<string, IFileTextExtractor> ByExtension = new(StringComparer.OrdinalIgnoreCase)
    {
        ["docx"] = new DocxTextExtractor(),
        ["xlsx"] = new XlsxTextExtractor(),
        ["pdf"] = new PdfTextExtractor(),
    };

    public static bool IsDocument(string? extension) => extension is not null && ByExtension.ContainsKey(extension);

    public static string? SourceFor(string? extension) =>
        extension is not null && ByExtension.TryGetValue(extension, out var e) ? e.Source : null;

    public static TextExtractionResult Extract(string path, string extension, TextExtractionLimits? limits = null)
    {
        if (!ByExtension.TryGetValue(extension, out var extractor))
        {
            return TextExtractionResult.Fail(TextExtractionStatus.Unsupported, $"no extractor for .{extension}");
        }

        var detected = FileTypeDetector.Detect(path);
        if (detected is null)
        {
            return TextExtractionResult.Fail(TextExtractionStatus.Unreadable, "file could not be opened (gone, locked or access denied)");
        }
        if (detected != extractor.Source)
        {
            // Encrypted Office documents are OLE2 containers, not ZIPs.
            return detected == "ole2"
                ? TextExtractionResult.Fail(TextExtractionStatus.Unsupported, "encrypted or legacy (pre-2007) Office file")
                : TextExtractionResult.Fail(TextExtractionStatus.Unsupported, $"content is {detected}, not {extractor.Source}");
        }

        try
        {
            return extractor.Extract(path, limits ?? TextExtractionLimits.Default);
        }
        catch (Exception ex)
        {
            // Extractors handle their own failures; this is the last line so a
            // parser bug can never escape into the watcher.
            return TextExtractionResult.Fail(TextExtractionStatus.Corrupt, $"extraction failed ({ex.GetType().Name})");
        }
    }
}

// Accumulates extracted text up to MaxExtractedChars, then refuses more.
internal sealed class BoundedText
{
    private readonly System.Text.StringBuilder _sb = new();
    private readonly int _max;

    public BoundedText(int max) => _max = max;

    public bool Full { get; private set; }

    public void Append(string? s)
    {
        if (Full || string.IsNullOrEmpty(s)) return;
        var room = _max - _sb.Length;
        if (s.Length > room)
        {
            _sb.Append(s, 0, Math.Max(0, room));
            Full = true;
            return;
        }
        _sb.Append(s);
    }

    public void Append(char c)
    {
        if (Full) return;
        if (_sb.Length >= _max)
        {
            Full = true;
            return;
        }
        _sb.Append(c);
    }

    public override string ToString() => _sb.ToString();
}
