using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace EndpointDlp.Agent.Services;

// Reads the text of a spooled print job, when -- and only when -- the spool
// data is in a format whose text can be recovered reliably:
//
//   xps        XPS spool (v4 / XPS drivers, e.g. Microsoft Print to PDF and
//              XPS Document Writer): the FixedPage markup's Glyphs
//              UnicodeString, including interleaved ("piece") parts.
//   emf_spool  NT EMF spool (most v3 GDI drivers): EMR_EXTTEXTOUTW/A and
//              EMR_SMALLTEXTOUT strings inside the spooled metafiles.
//   pdf        a job whose spool data is a PDF (PdfPig, text layer only).
//   text       plain-text RAW jobs.
// Printer languages (PCL, PostScript, PJL-wrapped data) and anything else are
// reported unsupported_format -- never reconstructed and claimed inspected.
// Text drawn as glyph indices (common for DirectWrite apps in EMF) and images
// can't be read without OCR and make a result partially_inspected.
//
// Nothing is executed and nothing external is resolved: XML is read with DTDs
// prohibited and no resolver; ZIP parts are size- and ratio-capped; the
// whole inspection is bounded by bytes, characters and a time budget. The
// extracted text goes only to PrintSensitiveDetector and is never stored,
// logged or sent.
public sealed record PrintInspectionLimits(
    long MaxSpoolBytes = 50L * 1024 * 1024,
    int MaxChars = 1_000_000,
    TimeSpan? TimeBudget = null,
    int MaxPages = 1000,
    long MaxPartBytes = 64L * 1024 * 1024,
    int MaxCompressionRatio = 200)
{
    public TimeSpan Budget => TimeBudget ?? TimeSpan.FromSeconds(15);
}

public sealed record PrintInspectionResult(
    string Status,
    string? Detail,
    string? SpoolFormat,
    string Text,
    bool Truncated,
    long? SpoolBytes)
{
    public static PrintInspectionResult NotEnabled(string detail) => new(PrintInspectionStatuses.NotEnabled, detail, null, "", false, null);
    public static PrintInspectionResult Unavailable(string detail) => new(PrintInspectionStatuses.SourceUnavailable, detail, null, "", false, null);
    public static PrintInspectionResult Failed(string detail, string? format = null, long? bytes = null) => new(PrintInspectionStatuses.InspectionFailed, detail, format, "", false, bytes);
}

public static class PrintSpoolFormats
{
    public const string Xps = "xps";
    public const string EmfSpool = "emf_spool";
    public const string Emf = "emf";
    public const string Pdf = "pdf";
    public const string PostScript = "postscript";
    public const string Pcl = "pcl";
    public const string Pjl = "pjl";
    public const string Text = "text";
    public const string Unknown = "unknown";

    public static readonly IReadOnlyList<string> All = new[] { Xps, EmfSpool, Emf, Pdf, PostScript, Pcl, Pjl, Text, Unknown };
}

public static class PrintContentInspector
{
    public static string SniffFormat(ReadOnlySpan<byte> head)
    {
        if (head.Length >= 4 && head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4) return PrintSpoolFormats.Xps;
        if (head.Length >= 8 && U32(head, 0) == 0x00010000 && U32(head, 4) is >= 16 and < 0x10000) return PrintSpoolFormats.EmfSpool;
        if (head.Length >= 44 && U32(head, 0) == 1 && U32(head, 40) == 0x464D4520) return PrintSpoolFormats.Emf;
        if (StartsWith(head, "%PDF-")) return PrintSpoolFormats.Pdf;
        if (StartsWith(head, "%!PS") || (head.Length > 1 && head[0] == 0x04 && head[1] == '%')) return PrintSpoolFormats.PostScript;
        var skip = head.Length >= 1 && head[0] == 0x1B && head.Length >= 3 && head[1] == '%' && head[2] == '-' ? 9 : 0; // UEL
        if (StartsWith(head[Math.Min(skip, head.Length)..], "@PJL")) return PrintSpoolFormats.Pjl;
        if (head.Length >= 2 && head[0] == 0x1B && (head[1] == 'E' || head[1] == '&' || head[1] == '*')) return PrintSpoolFormats.Pcl;
        if (head.Length > 0 && LooksLikeText(head)) return PrintSpoolFormats.Text;
        return PrintSpoolFormats.Unknown;
    }

    // open() returns the spool stream (readable; seekable for XPS/PDF) or
    // throws FileNotFound/UnauthorizedAccess/IO exceptions, which become
    // source_unavailable / inspection_failed -- never a crash.
    public static PrintInspectionResult Inspect(Func<Stream> open, PrintInspectionLimits limits, CancellationToken ct = default)
    {
        Stream stream;
        try
        {
            stream = open();
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return PrintInspectionResult.Unavailable("spool file not found (the job finished, was deleted, or is spooled on a print server)");
        }
        catch (UnauthorizedAccessException)
        {
            return PrintInspectionResult.Failed("access denied reading the spool file (the agent must run as LocalSystem)");
        }
        catch (IOException ex)
        {
            return PrintInspectionResult.Failed($"spool file could not be opened ({ex.GetType().Name})");
        }

        using (stream)
        {
            try
            {
                long? length = stream.CanSeek ? stream.Length : null;
                var head = new byte[64];
                var n = ReadAtMost(stream, head);
                if (stream.CanSeek) stream.Position = 0;
                if (n == 0) return new(PrintInspectionStatuses.SourceUnavailable, "spool file is empty", null, "", false, 0);
                var format = SniffFormat(head.AsSpan(0, n));

                switch (format)
                {
                    case PrintSpoolFormats.PostScript or PrintSpoolFormats.Pcl or PrintSpoolFormats.Pjl:
                        return new(PrintInspectionStatuses.UnsupportedFormat, $"printer-language spool data ({format}) is not parsed", format, "", false, length);
                    case PrintSpoolFormats.Unknown:
                        return new(PrintInspectionStatuses.UnsupportedFormat, "unrecognized spool data format", format, "", false, length);
                }

                // Formats that need the whole file (ZIP directory, PDF xref)
                // are refused above the size limit; stream formats are read
                // up to the limit and marked partial.
                if (length > limits.MaxSpoolBytes && format is PrintSpoolFormats.Xps or PrintSpoolFormats.Pdf)
                    return PrintInspectionResult.Failed($"spool file is {length / (1024 * 1024)} MB, over the {limits.MaxSpoolBytes / (1024 * 1024)} MB inspection limit", format, length);

                var clock = Stopwatch.StartNew();
                return format switch
                {
                    PrintSpoolFormats.Xps => InspectXps(stream, length, limits, clock, ct),
                    PrintSpoolFormats.EmfSpool or PrintSpoolFormats.Emf => InspectEmf(stream, format, length, limits, clock, ct),
                    PrintSpoolFormats.Pdf => InspectPdf(stream, length, limits),
                    _ => InspectText(stream, length, limits),
                };
            }
            catch (OperationCanceledException)
            {
                return PrintInspectionResult.Failed("inspection cancelled");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return PrintInspectionResult.Failed($"spool file could not be read ({ex.GetType().Name})");
            }
            catch (Exception ex)
            {
                // Last line: a parser bug never escapes into the monitor.
                return PrintInspectionResult.Failed($"inspection failed ({ex.GetType().Name})");
            }
        }
    }

    // --------------------------------------------------------------------------------------
    // XPS
    // --------------------------------------------------------------------------------------

    private static readonly Regex PiecePattern = new(@"^(?<part>.+)/\[(?<n>\d+)\](?<last>\.last)?\.piece$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static PrintInspectionResult InspectXps(Stream stream, long? length, PrintInspectionLimits limits, Stopwatch clock, CancellationToken ct)
    {
        ZipArchive zip;
        try
        {
            zip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
        }
        catch (InvalidDataException)
        {
            return PrintInspectionResult.Failed("XPS spool data is incomplete or malformed", PrintSpoolFormats.Xps, length);
        }

        using (zip)
        {
            if (zip.Entries.Count > 20_000)
                return PrintInspectionResult.Failed("XPS package has too many parts", PrintSpoolFormats.Xps, length);

            // Part name -> its entries in order (one entry, or interleaved pieces).
            var parts = new Dictionary<string, SortedList<int, ZipArchiveEntry>>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in zip.Entries)
            {
                var name = entry.FullName.TrimStart('/');
                var piece = PiecePattern.Match(name);
                var part = piece.Success ? piece.Groups["part"].Value : name;
                var index = piece.Success ? int.Parse(piece.Groups["n"].Value, System.Globalization.CultureInfo.InvariantCulture) : 0;
                if (!part.EndsWith(".fpage", StringComparison.OrdinalIgnoreCase)) continue;
                if (!parts.TryGetValue(part, out var list)) parts[part] = list = new SortedList<int, ZipArchiveEntry>();
                list.TryAdd(index, entry);
            }
            if (parts.Count == 0)
                return PrintInspectionResult.Failed("XPS package has no fixed pages", PrintSpoolFormats.Xps, length);

            var text = new StringBuilder();
            int glyphRuns = 0, unreadableRuns = 0, images = 0, pages = 0;
            var truncated = false;
            var notes = new List<string>();
            foreach (var (part, entries) in parts.OrderBy(p => p.Key, NaturalOrder.Instance))
            {
                ct.ThrowIfCancellationRequested();
                if (pages >= limits.MaxPages || clock.Elapsed > limits.Budget || text.Length >= limits.MaxChars)
                {
                    truncated = true;
                    break;
                }
                long declared = entries.Values.Sum(e => e.Length);
                long compressed = entries.Values.Sum(e => e.CompressedLength);
                if (declared > limits.MaxPartBytes || (declared > 1024 * 1024 && compressed > 0 && declared / compressed > limits.MaxCompressionRatio))
                {
                    notes.Add("an oversized page part was skipped");
                    truncated = true;
                    continue;
                }
                pages++;
                try
                {
                    using var pageStream = new LimitedStream(new ConcatenatedStream(entries.Values.Select(e => (Func<Stream>)e.Open).ToList()), limits.MaxPartBytes);
                    ReadFixedPage(pageStream, text, limits.MaxChars, ref glyphRuns, ref unreadableRuns, ref images);
                }
                catch (Exception ex) when (ex is XmlException or InvalidDataException)
                {
                    // one malformed page doesn't hide the others' text
                    notes.Add($"page {pages} could not be parsed");
                }
            }

            if (text.Length > limits.MaxChars) text.Length = limits.MaxChars;
            return Classify(PrintSpoolFormats.Xps, text.ToString(), glyphRuns, unreadableRuns, images, truncated, notes, length);
        }
    }

    private static void ReadFixedPage(Stream page, StringBuilder text, int maxChars, ref int glyphRuns, ref int unreadable, ref int images)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
            MaxCharactersInDocument = 64L * 1024 * 1024,
        };
        using var reader = XmlReader.Create(page, settings);
        string? lastY = null;
        while (reader.Read())
        {
            if (reader.NodeType != XmlNodeType.Element) continue;
            if (reader.LocalName == "ImageBrush")
            {
                images++;
                continue;
            }
            if (reader.LocalName != "Glyphs") continue;
            glyphRuns++;
            var unicode = reader.GetAttribute("UnicodeString");
            if (unicode is not null && unicode.StartsWith("{}", StringComparison.Ordinal)) unicode = unicode[2..];
            if (string.IsNullOrEmpty(unicode))
            {
                if (!string.IsNullOrEmpty(reader.GetAttribute("Indices"))) unreadable++;
                continue;
            }
            var y = reader.GetAttribute("OriginY");
            text.Append(text.Length == 0 ? "" : y == lastY ? " " : "\n");
            lastY = y;
            text.Append(unicode);
            if (text.Length >= maxChars) break;
        }
        text.Append('\n');
    }

    // --------------------------------------------------------------------------------------
    // EMF spool / EMF
    // --------------------------------------------------------------------------------------

    private const uint EmrExtTextOutA = 83, EmrExtTextOutW = 84, EmrSmallTextOut = 108, EmrEof = 14;
    private const uint EmrSetDiBitsToDevice = 80, EmrStretchDiBits = 81, EmrAlphaBlend = 114, EmrTransparentBlt = 116, EmrGdiComment = 70;
    private const uint EtoGlyphIndex = 0x10, EtoNoRect = 0x100, EtoSmallChars = 0x200;

    private static PrintInspectionResult InspectEmf(Stream stream, string format, long? length, PrintInspectionLimits limits, Stopwatch clock, CancellationToken ct)
    {
        var state = new EmfText(limits.MaxChars);
        var notes = new List<string>();
        var truncated = false;
        long budget = limits.MaxSpoolBytes;

        if (format == PrintSpoolFormats.Emf)
        {
            var data = ReadBounded(stream, budget, out var cut);
            truncated |= cut;
            ParseEmf(data, state, clock, limits, ct, ref truncated);
        }
        else
        {
            // SPL header: dwVersion, cjSize (header size, incl. doc/output names).
            var header = new byte[8];
            ReadExactly(stream, header);
            var headerSize = U32(header, 4);
            Skip(stream, headerSize - 8);
            long consumed = headerSize;
            var record = new byte[8];
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                if (clock.Elapsed > limits.Budget || state.Full)
                {
                    truncated = true;
                    break;
                }
                var got = ReadAtMost(stream, record);
                if (got == 0) break;
                if (got < 8)
                {
                    notes.Add("spool data ends mid-record");
                    break;
                }
                var id = U32(record, 0);
                var size = U32(record, 4);
                if (id is 0 or > 0x7F || size > int.MaxValue)
                {
                    notes.Add("unrecognized spool record");
                    break;
                }
                consumed += 8 + size;
                if (consumed > budget)
                {
                    truncated = true;
                    break;
                }
                // EMRI_METAFILE / FORM / BW / BW_FORM / METAFILE_DATA carry an EMF.
                if (id is 1 or 9 or 10 or 11 or 12)
                {
                    var data = new byte[size];
                    ReadExactly(stream, data);
                    ParseEmf(data, state, clock, limits, ct, ref truncated);
                }
                else
                {
                    Skip(stream, size); // fonts, devmode, page markers, *_EXT offsets
                }
            }
        }

        return Classify(format, state.ToString(), state.Runs, state.GlyphRuns, state.Images, truncated,
            state.EmfPlus > 0 ? notes.Append("EMF+ records were not parsed").ToList() : notes, length);
    }

    private static void ParseEmf(byte[] d, EmfText state, Stopwatch clock, PrintInspectionLimits limits, CancellationToken ct, ref bool truncated)
    {
        var pos = 0;
        var records = 0;
        while (pos + 8 <= d.Length)
        {
            if ((++records & 0xFFF) == 0)
            {
                ct.ThrowIfCancellationRequested();
                if (clock.Elapsed > limits.Budget)
                {
                    truncated = true;
                    return;
                }
            }
            var type = U32(d, pos);
            var size = U32(d, pos + 4);
            if (size < 8 || size % 4 != 0 || pos + (long)size > d.Length) return;
            var r = d.AsSpan(pos, (int)size);
            switch (type)
            {
                case EmrExtTextOutW or EmrExtTextOutA when size >= 76:
                {
                    var y = (int)U32(r, 40);
                    var chars = U32(r, 44);
                    var offString = U32(r, 48);
                    var options = U32(r, 52);
                    var wide = type == EmrExtTextOutW;
                    if ((options & EtoGlyphIndex) != 0) state.Glyph();
                    else if (chars > 0 && offString + (long)chars * (wide ? 2 : 1) <= size)
                        state.Add(y, wide ? Encoding.Unicode.GetString(r.Slice((int)offString, (int)chars * 2)) : Encoding.Latin1.GetString(r.Slice((int)offString, (int)chars)));
                    break;
                }
                case EmrSmallTextOut when size >= 36:
                {
                    var y = (int)U32(r, 12);
                    var chars = U32(r, 16);
                    var options = U32(r, 20);
                    var offset = 36 + ((options & EtoNoRect) == 0 ? 16 : 0);
                    var small = (options & EtoSmallChars) != 0;
                    if ((options & EtoGlyphIndex) != 0) state.Glyph();
                    else if (chars > 0 && offset + (long)chars * (small ? 1 : 2) <= size)
                        state.Add(y, small ? Encoding.Latin1.GetString(r.Slice(offset, (int)chars)) : Encoding.Unicode.GetString(r.Slice(offset, (int)chars * 2)));
                    break;
                }
                case EmrSetDiBitsToDevice or EmrStretchDiBits or EmrAlphaBlend or EmrTransparentBlt:
                    state.Images++;
                    break;
                case EmrGdiComment when size >= 16 && U32(r, 12) == 0x2B464D45: // "EMF+"
                    state.EmfPlus++;
                    break;
                case EmrEof:
                    return;
            }
            if (state.Full)
            {
                truncated = true;
                return;
            }
            pos += (int)size;
        }
    }

    private sealed class EmfText
    {
        private readonly StringBuilder _sb = new();
        private readonly int _max;
        private int? _lastY;

        public EmfText(int max) => _max = max;
        public int Runs { get; private set; }
        public int GlyphRuns { get; private set; }
        public int Images { get; set; }
        public int EmfPlus { get; set; }
        public bool Full => _sb.Length >= _max;

        public void Glyph()
        {
            Runs++;
            GlyphRuns++;
        }

        public void Add(int y, string s)
        {
            Runs++;
            s = s.Replace('\0', ' ');
            if (_sb.Length > 0) _sb.Append(y == _lastY ? "" : "\n");
            _lastY = y;
            _sb.Append(s.Length > _max - _sb.Length ? s[..Math.Max(0, _max - _sb.Length)] : s);
        }

        public override string ToString() => _sb.ToString();
    }

    // --------------------------------------------------------------------------------------
    // PDF / text
    // --------------------------------------------------------------------------------------

    private static PrintInspectionResult InspectPdf(Stream stream, long? length, PrintInspectionLimits limits)
    {
        using var memory = new MemoryStream(ReadBounded(stream, limits.MaxSpoolBytes, out _), writable: false);
        var result = PdfTextExtractor.ExtractStream(memory, new TextExtractionLimits
        {
            MaxExtractedChars = limits.MaxChars,
            MaxPdfPages = limits.MaxPages,
            PdfTimeBudget = limits.Budget,
        });
        return result.Status switch
        {
            TextExtractionStatus.Extracted when string.IsNullOrWhiteSpace(result.Text) =>
                new(PrintInspectionStatuses.PartiallyInspected, "PDF has no text layer (image-only pages are not OCR'd)", PrintSpoolFormats.Pdf, "", false, length),
            TextExtractionStatus.Extracted => new(result.Truncated ? PrintInspectionStatuses.PartiallyInspected : PrintInspectionStatuses.Inspected,
                result.Truncated ? "stopped at an inspection limit" : null, PrintSpoolFormats.Pdf, result.Text, result.Truncated, length),
            TextExtractionStatus.Encrypted => new(PrintInspectionStatuses.UnsupportedFormat, "encrypted PDF", PrintSpoolFormats.Pdf, "", false, length),
            _ => PrintInspectionResult.Failed(result.Reason ?? "PDF could not be parsed", PrintSpoolFormats.Pdf, length),
        };
    }

    private static PrintInspectionResult InspectText(Stream stream, long? length, PrintInspectionLimits limits)
    {
        var data = ReadBounded(stream, Math.Min(limits.MaxSpoolBytes, (long)limits.MaxChars * 2), out var cut);
        var text = new UTF8Encoding(false, false).GetString(data);
        if (text.Length > limits.MaxChars) text = text[..limits.MaxChars];
        return new(cut ? PrintInspectionStatuses.PartiallyInspected : PrintInspectionStatuses.Inspected,
            cut ? "stopped at an inspection limit" : null, PrintSpoolFormats.Text, text, cut, length);
    }

    // --------------------------------------------------------------------------------------

    private static PrintInspectionResult Classify(string format, string text, int runs, int unreadableRuns, int images, bool truncated, List<string> notes, long? length)
    {
        var hasText = !string.IsNullOrWhiteSpace(text);
        if (!hasText && unreadableRuns > 0 && images == 0)
            return new(PrintInspectionStatuses.UnsupportedFormat,
                $"text is stored as glyph indices ({unreadableRuns} run(s)) and cannot be recovered without OCR", format, "", false, length);

        var gaps = new List<string>(notes);
        if (unreadableRuns > 0) gaps.Add($"{unreadableRuns} of {runs} text run(s) are glyph indices (unreadable)");
        if (images > 0) gaps.Add($"{images} image(s) not inspected (no OCR)");
        if (truncated) gaps.Add("stopped at an inspection limit");
        return gaps.Count == 0
            ? new(PrintInspectionStatuses.Inspected, hasText ? null : "no text in the job", format, text, false, length)
            : new(PrintInspectionStatuses.PartiallyInspected, string.Join("; ", gaps), format, text, truncated, length);
    }

    private static bool LooksLikeText(ReadOnlySpan<byte> b)
    {
        var printable = 0;
        foreach (var c in b)
        {
            if (c == 0 || c == 0x1B) return false;
            if (c is >= 0x20 or (byte)'\n' or (byte)'\r' or (byte)'\t' or 0x0C) printable++;
        }
        return printable >= b.Length * 0.95;
    }

    private static bool StartsWith(ReadOnlySpan<byte> b, string ascii)
    {
        if (b.Length < ascii.Length) return false;
        for (var i = 0; i < ascii.Length; i++)
            if (b[i] != ascii[i]) return false;
        return true;
    }

    private static uint U32(ReadOnlySpan<byte> b, int at) => at + 4 <= b.Length ? BitConverter.ToUInt32(b.Slice(at, 4)) : 0;

    private static int ReadAtMost(Stream s, byte[] buffer)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var n = s.Read(buffer, total, buffer.Length - total);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    private static void ReadExactly(Stream s, byte[] buffer)
    {
        if (ReadAtMost(s, buffer) != buffer.Length) throw new EndOfStreamException();
    }

    private static void Skip(Stream s, long count)
    {
        if (count <= 0) return;
        if (s.CanSeek)
        {
            s.Seek(count, SeekOrigin.Current);
            return;
        }
        var buffer = new byte[81920];
        while (count > 0)
        {
            var n = s.Read(buffer, 0, (int)Math.Min(buffer.Length, count));
            if (n == 0) throw new EndOfStreamException();
            count -= n;
        }
    }

    private static byte[] ReadBounded(Stream s, long max, out bool truncated)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[81920];
        truncated = false;
        while (true)
        {
            var room = max - ms.Length;
            if (room <= 0)
            {
                truncated = s.ReadByte() >= 0;
                break;
            }
            var n = s.Read(buffer, 0, (int)Math.Min(buffer.Length, room));
            if (n == 0) break;
            ms.Write(buffer, 0, n);
        }
        return ms.ToArray();
    }

    // "Pages/2.fpage" before "Pages/10.fpage".
    private sealed class NaturalOrder : IComparer<string>
    {
        public static readonly NaturalOrder Instance = new();
        private static readonly Regex Numbers = new(@"\d+", RegexOptions.CultureInvariant);

        public int Compare(string? x, string? y) =>
            string.CompareOrdinal(Numbers.Replace(x ?? "", m => m.Value.PadLeft(10, '0')), Numbers.Replace(y ?? "", m => m.Value.PadLeft(10, '0')));
    }
}

// Reads several streams (an XPS part's interleaved pieces) as one.
internal sealed class ConcatenatedStream : Stream
{
    private readonly IReadOnlyList<Func<Stream>> _parts;
    private int _index = -1;
    private Stream? _current;

    public ConcatenatedStream(IReadOnlyList<Func<Stream>> parts) => _parts = parts;

    public override int Read(byte[] buffer, int offset, int count)
    {
        while (true)
        {
            if (_current is null)
            {
                if (++_index >= _parts.Count) return 0;
                _current = _parts[_index]();
            }
            var n = _current.Read(buffer, offset, count);
            if (n > 0) return n;
            _current.Dispose();
            _current = null;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _current?.Dispose();
        base.Dispose(disposing);
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

// Throws once more than `max` bytes have been read (a ZIP part that
// decompresses beyond what its header declared).
internal sealed class LimitedStream : Stream
{
    private readonly Stream _inner;
    private readonly long _max;
    private long _read;

    public LimitedStream(Stream inner, long max)
    {
        _inner = inner;
        _max = max;
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        var n = _inner.Read(buffer, offset, count);
        _read += n;
        if (_read > _max) throw new InvalidDataException("part exceeds its size limit");
        return n;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _inner.Dispose();
        base.Dispose(disposing);
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
