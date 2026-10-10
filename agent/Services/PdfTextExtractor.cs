using System.Diagnostics;
using UglyToad.PdfPig;
using UglyToad.PdfPig.DocumentLayoutAnalysis.TextExtractor;
using UglyToad.PdfPig.Exceptions;

namespace EndpointDlp.Agent.Services;

// PDF text extraction via PdfPig (Apache-2.0, pure managed code -- no native
// renderer, nothing executed). Reads the text the PDF itself contains, in
// content order, page by page, up to MaxPdfPages and MaxExtractedChars; the
// PdfTimeBudget is checked between pages, so a pathological page can still
// take a while on its own, but a document can't keep the scan going
// indefinitely page after page. The caller has already capped the file's
// size (AgentOptions.PiiDocumentMaxFileSizeBytes), which also bounds what
// PdfPig reads into memory.
//
// Not OCR: an image-only (scanned) PDF has no text to extract and comes
// back Extracted with empty text. A password-protected PDF is Encrypted;
// a malformed one is Corrupt. A PDF with only an owner password (no
// password needed to open it) is read normally.
internal sealed class PdfTextExtractor : IFileTextExtractor
{
    public string Source => "pdf";

    public TextExtractionResult Extract(string path, TextExtractionLimits limits)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            return ExtractStream(stream, limits);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return TextExtractionResult.Fail(TextExtractionStatus.Unreadable, "file could not be read (locked or access denied)");
        }
    }

    // Same extraction over an already-open, seekable stream (print spool
    // data read into memory by PrintContentInspector).
    public static TextExtractionResult ExtractStream(Stream stream, TextExtractionLimits limits)
    {
        try
        {
            using var document = PdfDocument.Open(stream, new ParsingOptions { UseLenientParsing = true, SkipMissingFonts = true });

            var text = new BoundedText(limits.MaxExtractedChars);
            var clock = Stopwatch.StartNew();
            var pages = Math.Min(document.NumberOfPages, limits.MaxPdfPages);
            var truncated = document.NumberOfPages > limits.MaxPdfPages;

            for (var i = 1; i <= pages && !text.Full; i++)
            {
                if (clock.Elapsed > limits.PdfTimeBudget)
                {
                    truncated = true;
                    break;
                }
                text.Append(ContentOrderTextExtractor.GetText(document.GetPage(i)));
                text.Append('\n');
            }
            return TextExtractionResult.Ok(text.ToString(), truncated || text.Full);
        }
        catch (PdfDocumentEncryptedException)
        {
            return TextExtractionResult.Fail(TextExtractionStatus.Encrypted, "password-protected PDF");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return TextExtractionResult.Fail(TextExtractionStatus.Unreadable, "file could not be read (locked or access denied)");
        }
        catch (Exception ex)
        {
            // PdfPig reports malformed input with several exception types.
            return TextExtractionResult.Fail(TextExtractionStatus.Corrupt, $"malformed PDF ({ex.GetType().Name})");
        }
    }
}
