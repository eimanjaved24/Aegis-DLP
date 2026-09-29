using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// FileTypeDetector on its own: type from the bytes, not the extension;
// bounded reads whatever the size; "unknown" when unsure, null when the
// file can't be read -- never an exception.
public class FileTypeDetectorTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisDlpFileType_" + Guid.NewGuid());

    public FileTypeDetectorTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); }
        catch { /* best-effort cleanup */ }
    }

    private string Write(string name, byte[] bytes)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private string WriteText(string name, string text) => Write(name, Encoding.UTF8.GetBytes(text));

    private string WriteZip(string name, params string[] entries)
    {
        var path = Path.Combine(_dir, name);
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var entry in entries)
        {
            using var w = new StreamWriter(zip.CreateEntry(entry).Open());
            w.Write("<x/>");
        }
        return path;
    }

    private static string System32(string file) => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), file);

    // --- genuine formats ------------------------------------------------------

    [Fact] public void Pdf() => Assert.Equal("pdf", FileTypeDetector.Detect(Write("a.pdf", Encoding.ASCII.GetBytes("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n"))));

    [Fact] public void Png() => Assert.Equal("png", FileTypeDetector.Detect(Write("a.png", new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52 })));

    [Fact] public void Jpeg() => Assert.Equal("jpeg", FileTypeDetector.Detect(Write("a.jpg", new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 0x4A, 0x46, 0x49, 0x46, 0 })));

    [Fact] public void Gif() => Assert.Equal("gif", FileTypeDetector.Detect(WriteText("a.gif", "GIF89a\u0001\u0000\u0001\u0000")));

    [Fact] public void Zip() => Assert.Equal("zip", FileTypeDetector.Detect(WriteZip("a.zip", "notes.txt", "sub/data.csv")));

    [Fact] public void Docx() => Assert.Equal("docx", FileTypeDetector.Detect(WriteZip("a.docx", "[Content_Types].xml", "_rels/.rels", "word/document.xml")));

    [Fact] public void Xlsx() => Assert.Equal("xlsx", FileTypeDetector.Detect(WriteZip("a.xlsx", "[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/worksheets/sheet1.xml")));

    [Fact] public void Pptx() => Assert.Equal("pptx", FileTypeDetector.Detect(WriteZip("a.pptx", "[Content_Types].xml", "_rels/.rels", "ppt/presentation.xml")));

    [Fact] public void Ole2_LegacyOfficeContainer() => Assert.Equal("ole2", FileTypeDetector.Detect(Write("a.doc", new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0 })));

    [Fact]
    public void RealWindowsExecutable_AndLibrary()
    {
        Assert.Equal("exe", FileTypeDetector.Detect(System32("notepad.exe")));
        Assert.Equal("dll", FileTypeDetector.Detect(System32("kernel32.dll")));
    }

    [Fact] public void PlainText() => Assert.Equal("text", FileTypeDetector.Detect(WriteText("a.txt", "Meeting notes\nCall the bank on Monday.\n")));

    [Fact] public void Utf16Text_WithBom() => Assert.Equal("text", FileTypeDetector.Detect(Write("u16.txt", Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes("héllo wörld\r\n")).ToArray())));

    [Fact] public void Csv() => Assert.Equal("csv", FileTypeDetector.Detect(WriteText("a.csv", "name,phone,city\nAli,03001234567,Lahore\nSara,03007654321,Karachi\n")));

    [Fact] public void Json() => Assert.Equal("json", FileTypeDetector.Detect(WriteText("a.json", "{ \"name\": \"Ali\", \"items\": [1, 2, 3] }")));

    [Fact]
    public void LargeText_SampledMidCharacter_IsStillText()
    {
        var text = string.Concat(Enumerable.Repeat("Ünïcødé 世界 text line\n", 2000)); // multi-byte chars straddle the 8KB cut
        Assert.Equal("text", FileTypeDetector.Detect(WriteText("big.txt", text)));
    }

    // --- extension says one thing, bytes say another ----------------------

    [Fact]
    public void RenamedExecutable_IsDetectedAsExe_WhateverItsExtension()
    {
        var disguised = Path.Combine(_dir, "report.txt");
        File.Copy(System32("notepad.exe"), disguised);
        Assert.Equal("exe", FileTypeDetector.Detect(disguised));
    }

    [Fact]
    public void RenamedPdf_IsDetectedAsPdf()
    {
        Assert.Equal("pdf", FileTypeDetector.Detect(Write("holiday.jpg", Encoding.ASCII.GetBytes("%PDF-1.4\n%%EOF\n"))));
    }

    // --- edge cases: unsure -> "unknown", unreadable -> null --------------

    [Fact] public void EmptyFile() => Assert.Equal("empty", FileTypeDetector.Detect(Write("e.bin", Array.Empty<byte>())));

    [Fact]
    public void TruncatedSignatures_AreNotClaimedAsThatFormat()
    {
        Assert.NotEqual("pdf", FileTypeDetector.Detect(WriteText("t1.pdf", "%PD")));
        Assert.Equal("unknown", FileTypeDetector.Detect(Write("t2.png", new byte[] { 0x89, 0x50, 0x4E })));
        Assert.NotEqual("exe", FileTypeDetector.Detect(WriteText("t3.exe", "MZ")));
    }

    [Fact]
    public void MzHeaderWithoutAValidPeHeader_IsNotAnExecutable()
    {
        var bytes = new byte[512];
        bytes[0] = (byte)'M'; bytes[1] = (byte)'Z';
        BitConverter.GetBytes(0x80).CopyTo(bytes, 0x3C); // points at zeros, not "PE\0\0"
        Assert.Equal("unknown", FileTypeDetector.Detect(Write("fake.exe", bytes)));
    }

    [Fact]
    public void CorruptZip_WithAValidSignature_IsStillJustZip()
    {
        Assert.Equal("zip", FileTypeDetector.Detect(Write("broken.docx", "PK\u0003\u0004garbage-not-a-real-archive"u8.ToArray())));
    }

    [Fact]
    public void UnknownBinary_IsUnknown()
    {
        var bytes = Enumerable.Range(0, 4096).Select(i => (byte)(i % 7 == 0 ? 0 : (i * 37) % 256)).ToArray();
        Assert.Equal("unknown", FileTypeDetector.Detect(Write("blob.dat", bytes)));
    }

    [Fact]
    public void LockedFile_IsNull_NotAGuess()
    {
        var path = WriteText("locked.txt", "hello");
        using var exclusive = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        Assert.Null(FileTypeDetector.Detect(path));
    }

    [Fact]
    public void MissingFile_AndDirectory_AreNull()
    {
        Assert.Null(FileTypeDetector.Detect(Path.Combine(_dir, "nope.txt")));
        Assert.Null(FileTypeDetector.Detect(_dir));
    }

    [Fact]
    public void HugeFile_WithASmallRecognizableHeader_IsDetectedFromBoundedReads()
    {
        var path = Path.Combine(_dir, "huge.png");
        using (var fs = File.Create(path))
        {
            fs.Write(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A });
            fs.SetLength(300L * 1024 * 1024); // 300MB, far beyond the 100MB hashing limit
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        var sw = Stopwatch.StartNew();
        var type = FileTypeDetector.Detect(path);
        sw.Stop();
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal("png", type);
        Assert.True(allocated < 256 * 1024, $"detection allocated {allocated} bytes -- it must read only the header");
        Assert.True(sw.ElapsedMilliseconds < 5000, $"took {sw.ElapsedMilliseconds}ms -- it must not read the whole file");
    }

    [Fact]
    public void EveryResultIsFromTheDeclaredSet()
    {
        var samples = new[]
        {
            Write("1.bin", Array.Empty<byte>()), WriteText("2.txt", "x\n"), WriteText("3.csv", "a,b\n1,2\n"),
            WriteText("4.json", "[1]"), WriteZip("5.zip", "a.txt"), System32("notepad.exe"),
        };
        Assert.All(samples, p => Assert.Contains(FileTypeDetector.Detect(p), FileTypeDetector.Types));
    }
}
