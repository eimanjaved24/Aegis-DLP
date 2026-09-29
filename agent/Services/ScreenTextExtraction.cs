using System.Text;

namespace EndpointDlp.Agent.Services;

// One captured frame, held only in memory: 32-bit BGRA pixels, row-major,
// Stride bytes per row. Never written to disk and never uploaded -- it
// exists just long enough to be OCR'd, then Clear() zeroes the pixels so a
// screenshot doesn't linger in a pooled or not-yet-collected buffer.
public sealed class ScreenFrame
{
    // Larger than any real monitor arrangement a single capture targets;
    // anything bigger is a bug or a hostile value, not a screen.
    public const int MaxDimension = 16_384;

    public int Width { get; }
    public int Height { get; }
    public int Stride { get; }
    public byte[] Pixels { get; }

    public ScreenFrame(int width, int height, int stride, byte[] pixels)
    {
        ArgumentNullException.ThrowIfNull(pixels);
        if (width <= 0 || height <= 0 || width > MaxDimension || height > MaxDimension)
        {
            throw new ArgumentOutOfRangeException(nameof(width), "Frame dimensions are out of range.");
        }
        if (stride < width * 4)
        {
            throw new ArgumentOutOfRangeException(nameof(stride), "Stride is smaller than one row of BGRA pixels.");
        }
        if ((long)stride * height > pixels.Length)
        {
            throw new ArgumentException("Pixel buffer is smaller than stride * height.", nameof(pixels));
        }

        Width = width;
        Height = height;
        Stride = stride;
        Pixels = pixels;
    }

    public void Clear() => Array.Clear(Pixels);
}

public enum ScreenTextStatus
{
    Extracted,   // text found (possibly truncated)
    Empty,       // OCR ran, found no usable text
    Unavailable, // no OCR engine usable here (e.g. missing tessdata) -- not an error per frame
    Failed,      // OCR threw or returned garbage for this frame
}

// Status and Reason are safe to log. Text is the OCR output and must never
// be logged or persisted -- it goes to the detectors and nowhere else.
public sealed record ScreenTextResult(ScreenTextStatus Status, string Text, bool Truncated, string? Reason)
{
    public static ScreenTextResult Unavailable(string reason) => new(ScreenTextStatus.Unavailable, "", false, reason);
    public static ScreenTextResult Failed(string reason) => new(ScreenTextStatus.Failed, "", false, reason);
    public static readonly ScreenTextResult Empty = new(ScreenTextStatus.Empty, "", false, null);
}

// An OCR engine. Implementations return raw engine output in
// ScreenTextResult.Text; ScreenTextExtraction.Run is what callers use, and
// it sanitizes and bounds that output and turns exceptions into Failed.
public interface IScreenTextExtractor
{
    // Checked before any capture happens, so an endpoint without a working
    // engine never takes a screenshot it can't read. Null when ready,
    // otherwise a loggable reason.
    string? UnavailableReason { get; }

    ScreenTextResult Extract(ScreenFrame frame, CancellationToken ct);
}

// The default until a real engine is configured: always unavailable, so
// detect_screen_text on an endpoint without OCR support does nothing
// rather than capturing frames that can't be read.
public sealed class UnavailableScreenTextExtractor : IScreenTextExtractor
{
    public string? UnavailableReason => "No OCR engine is configured on this agent.";

    public ScreenTextResult Extract(ScreenFrame frame, CancellationToken ct) =>
        ScreenTextResult.Unavailable(UnavailableReason!);
}

public static class ScreenTextExtraction
{
    public const int DefaultMaxChars = 100_000;

    public static ScreenTextResult Run(IScreenTextExtractor extractor, ScreenFrame frame, int maxChars, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(extractor);
        ArgumentNullException.ThrowIfNull(frame);

        var unavailable = extractor.UnavailableReason;
        if (unavailable is not null)
        {
            return ScreenTextResult.Unavailable(unavailable);
        }

        ScreenTextResult raw;
        try
        {
            raw = extractor.Extract(frame, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Type name only: an engine's exception message could quote
            // recognized text.
            return ScreenTextResult.Failed($"OCR engine threw {ex.GetType().Name}.");
        }

        if (raw is null)
        {
            return ScreenTextResult.Failed("OCR engine returned no result.");
        }
        if (raw.Status != ScreenTextStatus.Extracted)
        {
            return raw with { Text = "" };
        }

        var (text, truncated) = ScreenTextSanitizer.Sanitize(raw.Text, maxChars);
        return text.Length == 0
            ? ScreenTextResult.Empty
            : new ScreenTextResult(ScreenTextStatus.Extracted, text, truncated || raw.Truncated, raw.Reason);
    }
}

// Makes OCR output safe to hand to the regex detectors: drops control
// characters (keeping tab and newline), unpaired surrogates and U+FFFD,
// normalizes line endings, and caps the length. Whitespace-only output
// becomes empty.
public static class ScreenTextSanitizer
{
    public static (string Text, bool Truncated) Sanitize(string? raw, int maxChars)
    {
        if (string.IsNullOrEmpty(raw) || maxChars <= 0)
        {
            return ("", !string.IsNullOrEmpty(raw));
        }

        var sb = new StringBuilder(Math.Min(raw.Length, maxChars));
        var truncated = false;

        for (var i = 0; i < raw.Length; i++)
        {
            if (sb.Length >= maxChars)
            {
                truncated = true;
                break;
            }

            var c = raw[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < raw.Length && char.IsLowSurrogate(raw[i + 1]))
                {
                    if (sb.Length + 2 > maxChars)
                    {
                        truncated = true;
                        break;
                    }
                    sb.Append(c).Append(raw[i + 1]);
                    i++;
                }
                continue; // unpaired high surrogate
            }
            if (char.IsLowSurrogate(c) || c == '\uFFFD')
            {
                continue;
            }
            if (c == '\r')
            {
                sb.Append('\n');
                if (i + 1 < raw.Length && raw[i + 1] == '\n') i++;
                continue;
            }
            if (c == '\n' || c == '\t' || !char.IsControl(c))
            {
                sb.Append(c);
            }
        }

        var text = sb.ToString();
        return (string.IsNullOrWhiteSpace(text) ? "" : text, truncated);
    }
}
