using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace EndpointDlp.Agent.Services;

// What one read of the clipboard found (helper side). Text is the best text
// the formats offered (see ClipboardFormatInfo.TextSource); Files are base
// names only; Formats describes the rest without content.
public sealed record ClipboardSnapshot(
    uint Sequence, string Kind, string? Text, bool TextTruncated, IReadOnlyList<string>? Files = null, ClipboardFormatInfo? Formats = null)
{
    // Plain text only (Unicode/ANSI/OEM/locale): the only content the
    // clipboard guard can re-offer faithfully.
    public bool IsPlainTextOnly => Formats is { } f && f.TextSource is "unicode" or "ansi" && !f.HasHtml && !f.HasRtf && !f.HasFiles && !f.HasImage
        && !f.Excluded && Text is not null && !TextTruncated;
}

public interface IClipboardReader
{
    uint CurrentSequence();

    // Null if the clipboard couldn't be opened (another process holds it).
    ClipboardSnapshot? Read(IntPtr owner, int maxTextChars);

    // Whether the clipboard is currently owned by this window (the clipboard
    // guard's own changes are never reported as new content).
    bool IsOwnedBy(IntPtr window) => false;
}

// Content extraction for clipboard security. Reads, in order of preference:
//   CF_UNICODETEXT, CF_TEXT (ANSI code page), "HTML Format" (visible text of
//   the copied fragment via EmailHtml -- a tag scanner: no script runs,
//   nothing is fetched), "Rich Text Format" (plain text via RtfText),
//   CF_HDROP (base names only -- the files themselves are never opened),
//   CF_DIBV5 / CF_DIB / "PNG" (dimensions, bit depth and byte size only --
//   no pixels are read, no OCR).
// Every read is bounded: text by maxTextChars, HTML/RTF by MaxMarkupBytes,
// files by MaxFiles, format enumeration by MaxFormats. Content a source
// marks with ExcludeClipboardContentFromMonitorProcessing / Clipboard Viewer
// Ignore (password managers) is never read.
[SupportedOSPlatform("windows")]
public sealed class WindowsClipboardReader : IClipboardReader
{
    public const int MaxMarkupBytes = 1024 * 1024;
    public const int MaxFormats = 128;
    private const uint CF_TEXT = 1;
    private const uint CF_BITMAP = 2;
    private const uint CF_DIB = 8;
    private const uint CF_UNICODETEXT = 13;
    private const uint CF_HDROP = 15;
    private const uint CF_DIBV5 = 17;
    private const uint CF_OEMTEXT = 7;
    private const uint CF_LOCALE = 16;
    private const int OpenAttempts = 10;

    private static readonly uint ExcludeFromMonitoring = RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing");
    private static readonly uint ClipboardViewerIgnore = RegisterClipboardFormatW("Clipboard Viewer Ignore");
    private static readonly uint HtmlFormat = RegisterClipboardFormatW("HTML Format");
    private static readonly uint RtfFormat = RegisterClipboardFormatW("Rich Text Format");
    private static readonly uint PngFormat = RegisterClipboardFormatW("PNG");

    // CF_TEXT is in the system ANSI code page, which .NET only decodes with
    // the code-pages provider registered.
    static WindowsClipboardReader() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    public uint CurrentSequence() => GetClipboardSequenceNumber();

    public bool IsOwnedBy(IntPtr window) => window != IntPtr.Zero && GetClipboardOwner() == window;

    public ClipboardSnapshot? Read(IntPtr owner, int maxTextChars)
    {
        var opened = false;
        for (var i = 0; i < OpenAttempts && !(opened = OpenClipboard(owner)); i++)
        {
            Thread.Sleep(20); // the copying application may still hold it
        }
        if (!opened)
        {
            return null;
        }

        try
        {
            var sequence = GetClipboardSequenceNumber();
            if (Has(ExcludeFromMonitoring) || Has(ClipboardViewerIgnore))
            {
                return new ClipboardSnapshot(sequence, ClipboardContent.Other, null, false, null,
                    new ClipboardFormatInfo(Excluded: true, ExtractionStatus: ClipboardExtractionStatus.Excluded));
            }

            var formatCount = 0;
            var hasOther = false;
            for (uint f = 0; formatCount < MaxFormats && (f = EnumClipboardFormats(f)) != 0; formatCount++)
            {
                hasOther |= f is not (CF_TEXT or CF_UNICODETEXT or CF_OEMTEXT or CF_LOCALE);
            }

            var info = new ClipboardFormatInfo(
                HasUnicodeText: Has(CF_UNICODETEXT),
                HasAnsiText: Has(CF_TEXT),
                HasHtml: Has(HtmlFormat),
                HasRtf: Has(RtfFormat),
                HasFiles: Has(CF_HDROP),
                HasImage: Has(CF_DIBV5) || Has(CF_DIB) || Has(CF_BITMAP) || Has(PngFormat),
                FormatCount: formatCount);

            string? text = null;
            var truncated = false;
            string? source = null;
            try
            {
                if (info.HasUnicodeText && (text = ReadUnicode(CF_UNICODETEXT, maxTextChars, out truncated)) is not null) source = "unicode";
                else if (info.HasHtml && (text = ReadHtml(maxTextChars, out truncated)) is not null) source = "html";
                else if (info.HasRtf && (text = ReadRtf(maxTextChars, out truncated)) is not null) source = "rtf";
                else if (info.HasAnsiText && (text = ReadAnsi(maxTextChars, out truncated)) is not null) source = "ansi";
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                text = null;
                info = info with { ExtractionStatus = ClipboardExtractionStatus.Failed };
            }

            List<string>? files = info.HasFiles ? ReadFileNames() : null;
            if (files is { Count: 0 }) files = null;

            if (info.HasImage) info = WithImageInfo(info);

            info = info with
            {
                TextSource = source,
                ExtractionStatus = info.ExtractionStatus != ClipboardExtractionStatus.Ok ? info.ExtractionStatus
                    : truncated ? ClipboardExtractionStatus.Truncated
                    : text is null && files is null && !info.HasImage ? (hasOther ? ClipboardExtractionStatus.Unsupported : ClipboardExtractionStatus.Empty)
                    : ClipboardExtractionStatus.Ok,
            };

            var kind = text is not null ? ClipboardContent.Text : files is not null ? ClipboardContent.Files : ClipboardContent.Other;
            return new ClipboardSnapshot(sequence, kind, text, truncated, files, info);
        }
        finally
        {
            CloseClipboard();
        }
    }

    private static bool Has(uint format) => format != 0 && IsClipboardFormatAvailable(format);

    private static string? ReadUnicode(uint format, int maxChars, out bool truncated)
    {
        truncated = false;
        var bytes = ReadBytes(format, (maxChars + 1L) * 2);
        if (bytes is null) return null;
        var chars = MemoryMarshal.Cast<byte, char>(bytes.AsSpan(0, bytes.Length & ~1));
        var length = chars.IndexOf('\0');
        if (length < 0) length = chars.Length;
        truncated = length > maxChars;
        var text = new string(chars[..Math.Min(length, maxChars)]);
        Array.Clear(bytes);
        return text;
    }

    private static string? ReadAnsi(int maxChars, out bool truncated)
    {
        truncated = false;
        var bytes = ReadBytes(CF_TEXT, maxChars + 1L);
        if (bytes is null) return null;
        var length = Array.IndexOf(bytes, (byte)0);
        if (length < 0) length = bytes.Length;
        truncated = length > maxChars;
        var text = Encoding.GetEncoding(0).GetString(bytes, 0, Math.Min(length, maxChars)); // the system ANSI code page
        Array.Clear(bytes);
        return text;
    }

    private static string? ReadHtml(int maxChars, out bool truncated)
    {
        truncated = false;
        var bytes = ReadBytes(HtmlFormat, MaxMarkupBytes);
        if (bytes is null) return null;
        var text = ClipboardMarkup.HtmlToText(bytes, maxChars, out truncated);
        Array.Clear(bytes);
        return text;
    }

    private static string? ReadRtf(int maxChars, out bool truncated)
    {
        truncated = false;
        var bytes = ReadBytes(RtfFormat, MaxMarkupBytes);
        if (bytes is null) return null;
        var text = ClipboardMarkup.RtfToText(bytes, maxChars, out truncated);
        Array.Clear(bytes);
        return text;
    }

    // Copies at most maxBytes of a global-memory clipboard format, bounded by
    // the allocation's real size.
    private static byte[]? ReadBytes(uint format, long maxBytes)
    {
        var handle = GetClipboardData(format);
        if (handle == IntPtr.Zero) return null;
        var ptr = GlobalLock(handle);
        if (ptr == IntPtr.Zero) return null;
        try
        {
            var size = (long)GlobalSize(handle).ToUInt64();
            var length = (int)Math.Min(size, maxBytes);
            var buffer = new byte[length];
            Marshal.Copy(ptr, buffer, 0, length);
            return buffer;
        }
        finally
        {
            GlobalUnlock(handle);
        }
    }

    private static List<string> ReadFileNames()
    {
        var names = new List<string>();
        var drop = GetClipboardData(CF_HDROP);
        if (drop == IntPtr.Zero) return names;
        var count = DragQueryFileW(drop, 0xFFFFFFFF, null, 0);
        var buffer = new StringBuilder(SessionHelperProtocol.MaxPathChars + 1);
        for (uint i = 0; i < count && names.Count < SessionHelperProtocol.MaxFiles; i++)
        {
            buffer.Clear();
            if (DragQueryFileW(drop, i, buffer, (uint)buffer.Capacity) == 0) continue;
            var name = Path.GetFileName(buffer.ToString().TrimEnd('\\'));
            if (name.Length is > 0 and <= SessionHelperProtocol.MaxFileNameChars && name.IndexOfAny(new[] { '\\', '/', ':', '\0' }) < 0)
            {
                names.Add(name);
            }
        }
        return names;
    }

    // BITMAPINFOHEADER / BITMAPV5HEADER: width, height, bit count. The
    // pixels are never read.
    private static ClipboardFormatInfo WithImageInfo(ClipboardFormatInfo info)
    {
        foreach (var (format, name) in new[] { (CF_DIBV5, "dibv5"), (CF_DIB, "dib") })
        {
            if (!Has(format)) continue;
            var handle = GetClipboardData(format);
            if (handle == IntPtr.Zero) continue;
            var ptr = GlobalLock(handle);
            if (ptr == IntPtr.Zero) continue;
            try
            {
                var size = (long)GlobalSize(handle).ToUInt64();
                if (size < 16) continue;
                var width = Marshal.ReadInt32(ptr, 4);
                var height = Marshal.ReadInt32(ptr, 8);
                var bits = Marshal.ReadInt16(ptr, 14);
                return info with
                {
                    ImageFormat = Has(PngFormat) ? "png" : name,
                    ImageWidth = Math.Clamp(width, 0, 1_000_000),
                    ImageHeight = Math.Clamp(Math.Abs(height), 0, 1_000_000),
                    ImageBitsPerPixel = Math.Clamp((int)bits, 0, 64),
                    ImageBytes = size,
                };
            }
            finally
            {
                GlobalUnlock(handle);
            }
        }
        return info with { ImageFormat = Has(PngFormat) ? "png" : "bitmap" };
    }

    [DllImport("user32.dll")]
    private static extern uint GetClipboardSequenceNumber();

    [DllImport("user32.dll")]
    private static extern IntPtr GetClipboardOwner();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr owner);

    [DllImport("user32.dll")]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll")]
    private static extern bool IsClipboardFormatAvailable(uint format);

    [DllImport("user32.dll")]
    private static extern uint EnumClipboardFormats(uint format);

    [DllImport("user32.dll")]
    private static extern IntPtr GetClipboardData(uint format);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterClipboardFormatW(string name);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint DragQueryFileW(IntPtr drop, uint index, StringBuilder? file, uint size);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalLock(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern bool GlobalUnlock(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern UIntPtr GlobalSize(IntPtr handle);
}

// Markup -> plain text for detection. Static scanners only: nothing is
// rendered, executed, resolved or fetched (no DOM, no RTF objects, no
// embedded pictures).
public static class ClipboardMarkup
{
    // CF_HTML: an ASCII header ("Version:0.9\r\nStartHTML:...\r\n
    // StartFragment:000123\r\nEndFragment:000456\r\n") then UTF-8 HTML.
    // Only the copied fragment is used when the offsets are sane.
    public static string? HtmlToText(byte[] bytes, int maxChars, out bool truncated)
    {
        truncated = false;
        var length = Array.IndexOf(bytes, (byte)0);
        if (length < 0) length = bytes.Length;
        var start = HeaderOffset(bytes, length, "StartFragment:");
        var end = HeaderOffset(bytes, length, "EndFragment:");
        if (start < 0 || end <= start || end > length)
        {
            start = HeaderOffset(bytes, length, "StartHTML:");
            end = length;
            if (start < 0 || start >= length) start = 0;
        }
        var html = Encoding.UTF8.GetString(bytes, start, end - start);
        var text = EmailHtml.Extract(html, out _, out _, out _, out _).Trim();
        if (text.Length == 0) return null;
        truncated = text.Length > maxChars;
        return truncated ? text[..maxChars] : text;
    }

    private static int HeaderOffset(byte[] bytes, int length, string key)
    {
        var header = Encoding.ASCII.GetString(bytes, 0, Math.Min(length, 512));
        var at = header.IndexOf(key, StringComparison.Ordinal);
        if (at < 0) return -1;
        var digits = new string(header.Skip(at + key.Length).TakeWhile(char.IsAsciiDigit).Take(10).ToArray());
        return int.TryParse(digits, out var v) && v >= 0 && v <= length ? v : -1;
    }

    // Destinations whose content is never text: font/colour tables,
    // stylesheets, document info, pictures, embedded objects, fields' code
    // part, and any {\* ...} extension group.
    private static readonly HashSet<string> SkipDestinations = new(StringComparer.Ordinal)
    {
        "fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "objdata", "fldinst", "themedata", "colorschememapping",
        "datastore", "latentstyles", "listtable", "listoverridetable", "rsidtbl", "generator", "xmlnstbl", "header", "footer",
        "bkmkstart", "bkmkend", "filetbl", "revtbl", "mmathPr", "pgdsctbl",
    };

    public static string? RtfToText(byte[] bytes, int maxChars, out bool truncated)
    {
        truncated = false;
        var length = Array.IndexOf(bytes, (byte)0);
        if (length < 0) length = bytes.Length;
        if (length < 5 || bytes[0] != '{' || bytes[1] != '\\') return null;

        var cp1252 = Encoding.Latin1; // \'hh bytes: close enough for detection (digits/ASCII are identical)
        var output = new StringBuilder(Math.Min(length, maxChars + 1));
        var skipStack = new Stack<bool>();
        var skipping = false;
        var ucSkip = 1;
        var pendingSkip = 0;
        var i = 0;
        var depthLimit = 512;

        while (i < length && output.Length <= maxChars)
        {
            var c = (char)bytes[i];
            if (c == '{')
            {
                if (skipStack.Count >= depthLimit) return null;
                skipStack.Push(skipping);
                i++;
                if (i + 1 < length && bytes[i] == '\\' && bytes[i + 1] == '*') skipping = true;
                continue;
            }
            if (c == '}')
            {
                skipping = skipStack.Count > 0 && skipStack.Pop();
                i++;
                continue;
            }
            if (c == '\\')
            {
                i++;
                if (i >= length) break;
                var n = (char)bytes[i];
                if (n is '\\' or '{' or '}')
                {
                    if (!skipping) Emit(output, n, ref pendingSkip);
                    i++;
                    continue;
                }
                if (n == '\'')
                {
                    if (i + 2 < length && byte.TryParse(Encoding.ASCII.GetString(bytes, i + 1, 2), System.Globalization.NumberStyles.HexNumber, null, out var b))
                    {
                        if (!skipping) Emit(output, cp1252.GetString(new[] { b })[0], ref pendingSkip);
                    }
                    i += 3;
                    continue;
                }
                if (!char.IsAsciiLetter(n))
                {
                    if (n == '~' && !skipping) Emit(output, ' ', ref pendingSkip);
                    i++;
                    continue;
                }
                var wordStart = i;
                while (i < length && char.IsAsciiLetter((char)bytes[i]) && i - wordStart < 32) i++;
                var word = Encoding.ASCII.GetString(bytes, wordStart, i - wordStart);
                var negative = i < length && bytes[i] == '-';
                if (negative) i++;
                var numStart = i;
                while (i < length && char.IsAsciiDigit((char)bytes[i]) && i - numStart < 10) i++;
                int? param = i > numStart && int.TryParse(Encoding.ASCII.GetString(bytes, numStart, i - numStart), out var p) ? (negative ? -p : p) : null;
                if (i < length && bytes[i] == ' ') i++; // the delimiter space belongs to the control word

                if (SkipDestinations.Contains(word)) { skipping = true; continue; }
                if (skipping) continue;
                switch (word)
                {
                    case "par" or "line" or "row" or "sect" or "page": Emit(output, '\n', ref pendingSkip, force: true); break;
                    case "tab" or "cell": Emit(output, '\t', ref pendingSkip, force: true); break;
                    case "uc": ucSkip = Math.Clamp(param ?? 1, 0, 8); break;
                    case "u" when param is { } u:
                        output.Append((char)(u < 0 ? u + 65536 : u));
                        pendingSkip = ucSkip; // the ANSI fallback characters that follow
                        break;
                }
                continue;
            }
            if (c is '\r' or '\n')
            {
                i++;
                continue;
            }
            if (!skipping) Emit(output, c, ref pendingSkip);
            i++;
        }

        truncated = output.Length > maxChars;
        var text = (truncated ? output.ToString(0, maxChars) : output.ToString()).Trim();
        return text.Length == 0 ? null : text;
    }

    private static void Emit(StringBuilder output, char c, ref int pendingSkip, bool force = false)
    {
        if (pendingSkip > 0 && !force)
        {
            pendingSkip--;
            return;
        }
        pendingSkip = 0;
        output.Append(c);
    }
}
