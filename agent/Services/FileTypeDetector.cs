using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

namespace EndpointDlp.Agent.Services;

// Identifies a file's type from its BYTES (signatures / "magic numbers"),
// independently of its extension -- so a renamed executable ("report.txt"
// that is really a PE image) is recognized for what it is. The extension is
// still recorded separately; this never replaces it.
//
// Metadata inspection only: bytes are read and compared, never executed,
// loaded as code, decompressed or parsed beyond the fixed headers below.
// Bounded reads, whatever the file size:
//   * the first HeadBytes (8KB) -- every signature checked here, the PE
//     header offset, and the text/CSV/JSON sample;
//   * for ZIP files only, to tell DOCX/XLSX/PPTX from other ZIPs: the last
//     64KB+22 bytes (to find the end-of-central-directory record) and the
//     central directory itself if it is at most CentralDirectoryLimit (1MB)
//     -- entry NAMES only, nothing is decompressed.
//
// Results (see Types): a recognized format, "text"/"csv"/"json" for text
// content, "empty" for a zero-byte file, "unknown" when the bytes were read
// but match nothing here -- or null when the file couldn't be read at all
// (gone, locked, access denied). Text/CSV/JSON are judged from the 8KB
// sample: a heuristic, stated plainly, not a validation of the whole file.
internal static class FileTypeDetector
{
    internal const int HeadBytes = 8 * 1024;
    internal const int CentralDirectoryLimit = 1024 * 1024;
    private const int EocdSearchBytes = 64 * 1024 + 22;

    // Every value this can return -- mirrored by the file_events check
    // constraint (migration 0029) and the ingestion route's validation.
    internal static readonly string[] Types =
    {
        "empty", "text", "csv", "json", "pdf", "png", "jpeg", "gif",
        "zip", "docx", "xlsx", "pptx", "ole2", "exe", "dll", "unknown",
    };

    public static string? Detect(string path)
    {
        try
        {
            using var stream = new FileStream(
                path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 0, FileOptions.RandomAccess);
            return Detect(stream);
        }
        catch (Exception)
        {
            // Gone, locked, access denied, a directory: nothing was inspected.
            return null;
        }
    }

    internal static string Detect(Stream stream)
    {
        var length = stream.Length;
        if (length == 0)
        {
            return "empty";
        }

        var head = new byte[(int)Math.Min(HeadBytes, length)];
        stream.Position = 0;
        stream.ReadExactly(head);
        ReadOnlySpan<byte> h = head;

        if (h.StartsWith("%PDF-"u8)) return "pdf";
        if (h.StartsWith(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A })) return "png";
        if (h.StartsWith(new byte[] { 0xFF, 0xD8, 0xFF })) return "jpeg";
        if (h.StartsWith("GIF87a"u8) || h.StartsWith("GIF89a"u8)) return "gif";
        if (h.StartsWith(new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 })) return "ole2"; // legacy .doc/.xls/.ppt/.msi
        if (h.StartsWith("PK\u0003\u0004"u8) || h.StartsWith("PK\u0005\u0006"u8)) return ClassifyZip(stream, length);
        if (h.StartsWith("MZ"u8) && TryClassifyPe(stream, h, length) is { } pe) return pe;

        return ClassifyText(h, complete: head.Length == length) ?? "unknown";
    }

    // MZ header -> e_lfanew (offset 0x3C) -> "PE\0\0", then the COFF
    // Characteristics flag tells a DLL from an executable. An "MZ" prefix
    // without a valid PE header is not called executable.
    private static string? TryClassifyPe(Stream stream, ReadOnlySpan<byte> head, long length)
    {
        if (head.Length < 0x40)
        {
            return null;
        }
        var peOffset = BinaryPrimitives.ReadInt32LittleEndian(head.Slice(0x3C, 4));
        if (peOffset < 0x40 || peOffset > length - 24 || peOffset > 64 * 1024)
        {
            return null;
        }

        Span<byte> pe = stackalloc byte[24];
        stream.Position = peOffset;
        if (stream.Read(pe) != 24 || !pe.StartsWith("PE\0\0"u8))
        {
            return null;
        }
        const ushort ImageFileDll = 0x2000;
        var characteristics = BinaryPrimitives.ReadUInt16LittleEndian(pe.Slice(22, 2));
        return (characteristics & ImageFileDll) != 0 ? "dll" : "exe";
    }

    // Office Open XML documents are ZIPs with a well-known part; only the
    // central directory's entry names are read.
    private static string ClassifyZip(Stream stream, long length)
    {
        try
        {
            var tailLength = (int)Math.Min(EocdSearchBytes, length);
            var tail = new byte[tailLength];
            stream.Position = length - tailLength;
            stream.ReadExactly(tail);

            var eocd = LastIndexOf(tail, "PK\u0005\u0006"u8);
            if (eocd < 0 || eocd + 22 > tail.Length)
            {
                return "zip";
            }
            var entryCount = BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(eocd + 10, 2));
            var cdSize = BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(eocd + 12, 4));
            var cdOffset = BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(eocd + 16, 4));
            if (cdOffset == uint.MaxValue || cdSize == 0 || cdSize > CentralDirectoryLimit || cdOffset + (long)cdSize > length)
            {
                return "zip"; // ZIP64, empty, or a directory too large to be worth reading
            }

            var cd = new byte[cdSize];
            stream.Position = cdOffset;
            stream.ReadExactly(cd);

            bool word = false, excel = false, powerpoint = false, contentTypes = false;
            var pos = 0;
            for (var i = 0; i < entryCount && pos + 46 <= cd.Length; i++)
            {
                if (BinaryPrimitives.ReadUInt32LittleEndian(cd.AsSpan(pos, 4)) != 0x02014b50)
                {
                    break;
                }
                var nameLength = BinaryPrimitives.ReadUInt16LittleEndian(cd.AsSpan(pos + 28, 2));
                var extraLength = BinaryPrimitives.ReadUInt16LittleEndian(cd.AsSpan(pos + 30, 2));
                var commentLength = BinaryPrimitives.ReadUInt16LittleEndian(cd.AsSpan(pos + 32, 2));
                if (pos + 46 + nameLength > cd.Length)
                {
                    break;
                }
                var name = Encoding.UTF8.GetString(cd, pos + 46, nameLength);
                contentTypes |= name == "[Content_Types].xml";
                word |= name == "word/document.xml";
                excel |= name == "xl/workbook.xml";
                powerpoint |= name == "ppt/presentation.xml";
                pos += 46 + nameLength + extraLength + commentLength;
            }

            if (contentTypes && word) return "docx";
            if (contentTypes && excel) return "xlsx";
            if (contentTypes && powerpoint) return "pptx";
            return "zip";
        }
        catch (Exception)
        {
            return "zip"; // truncated/malformed directory: still a ZIP by its signature
        }
    }

    private static int LastIndexOf(byte[] data, ReadOnlySpan<byte> pattern) => data.AsSpan().LastIndexOf(pattern);

    // Text if the sample decodes as UTF-8 (or carries a UTF-16 BOM) with no
    // NUL bytes and almost no other control characters. Then JSON if the
    // sample tokenizes as JSON starting with an object/array; CSV if its
    // first lines have the same, non-zero number of commas/semicolons/tabs.
    private static string? ClassifyText(ReadOnlySpan<byte> head, bool complete)
    {
        string text;
        if (head.StartsWith(new byte[] { 0xFF, 0xFE }) || head.StartsWith(new byte[] { 0xFE, 0xFF }))
        {
            var bigEndian = head[0] == 0xFE;
            text = (bigEndian ? Encoding.BigEndianUnicode : Encoding.Unicode).GetString(head[2..(head.Length & ~1)]);
        }
        else
        {
            var body = head.StartsWith(new byte[] { 0xEF, 0xBB, 0xBF }) ? head[3..] : head;
            if (body.IndexOf((byte)0) >= 0)
            {
                return null;
            }
            // A sample cut mid-character is fine; anything else invalid is binary.
            var decoder = new UTF8Encoding(false, true);
            var usable = complete ? body : TrimIncompleteUtf8(body);
            try
            {
                text = decoder.GetString(usable);
            }
            catch (DecoderFallbackException)
            {
                return null;
            }
        }

        var controls = 0;
        foreach (var c in text)
        {
            if (char.IsControl(c) && c is not ('\r' or '\n' or '\t' or '\f'))
            {
                controls++;
            }
        }
        if (text.Length == 0 || controls > text.Length / 100)
        {
            return null;
        }

        if (LooksLikeJson(text, complete)) return "json";
        if (LooksLikeCsv(text, complete)) return "csv";
        return "text";
    }

    private static ReadOnlySpan<byte> TrimIncompleteUtf8(ReadOnlySpan<byte> bytes)
    {
        // Drop at most one trailing, partially sampled multi-byte sequence.
        for (var back = 1; back <= Math.Min(3, bytes.Length); back++)
        {
            var b = bytes[^back];
            if ((b & 0xC0) == 0x80) continue;          // continuation byte: keep looking back
            if ((b & 0x80) == 0) return bytes;          // ASCII: nothing cut
            var needed = (b & 0xE0) == 0xC0 ? 2 : (b & 0xF0) == 0xE0 ? 3 : 4;
            return needed > back ? bytes[..^back] : bytes;
        }
        return bytes;
    }

    private static bool LooksLikeJson(string text, bool complete)
    {
        var trimmed = text.TrimStart();
        if (trimmed.Length == 0 || trimmed[0] is not ('{' or '['))
        {
            return false;
        }
        try
        {
            var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(trimmed), isFinalBlock: complete, state: default);
            var tokens = 0;
            while (reader.Read())
            {
                tokens++;
            }
            // A complete sample must be a whole document; a partial one just
            // has to tokenize cleanly as far as it goes.
            return tokens > 0 && (!complete || reader.CurrentDepth == 0);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool LooksLikeCsv(string text, bool complete)
    {
        var lines = text.Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Length > 0).ToList();
        if (!complete && lines.Count > 1)
        {
            lines.RemoveAt(lines.Count - 1); // the sample may have cut the last line
        }
        if (lines.Count < 2)
        {
            return false;
        }
        foreach (var delimiter in new[] { ',', ';', '\t' })
        {
            var counts = lines.Take(20).Select(l => l.Count(c => c == delimiter)).ToList();
            if (counts[0] > 0 && counts.All(c => c == counts[0]))
            {
                return true;
            }
        }
        return false;
    }
}
