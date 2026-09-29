using System.Security.Cryptography;
using System.Text;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// FileContentHasher on its own: SHA-256 of a file's BYTES, lowercase hex,
// streamed in constant memory, and null (never partial, never a throw) for
// anything it can't hash completely.
public class FileContentHasherTests : IDisposable
{
    private const long NoLimit = long.MaxValue;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisDlpHasher_" + Guid.NewGuid());

    public FileContentHasherTests() => Directory.CreateDirectory(_dir);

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

    private static string Hex(byte[] digest) => Convert.ToHexString(digest).ToLowerInvariant();

    [Fact]
    public void EmptyFile_IsTheWellKnownEmptyDigest()
    {
        var r = FileContentHasher.TryHashFile(Write("empty.bin", Array.Empty<byte>()), NoLimit);
        Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", r.Sha256Hex);
    }

    [Fact]
    public void HelloWorld_MatchesThePublishedDigest_AsLowercaseHex()
    {
        var r = FileContentHasher.TryHashFile(Write("hello.txt", Encoding.ASCII.GetBytes("hello world")), NoLimit);
        Assert.Equal("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9", r.Sha256Hex);
        Assert.Null(r.SkipReason);
    }

    [Fact]
    public void UnicodeText_IsHashedAsItsBytes_NotItsCharacters()
    {
        const string text = "héllo 世界 😀";
        var utf8 = Encoding.UTF8.GetBytes(text);
        var utf16 = Encoding.Unicode.GetBytes(text);

        var fromUtf8 = FileContentHasher.TryHashFile(Write("u8.txt", utf8), NoLimit).Sha256Hex;
        var fromUtf16 = FileContentHasher.TryHashFile(Write("u16.txt", utf16), NoLimit).Sha256Hex;

        Assert.Equal(Hex(SHA256.HashData(utf8)), fromUtf8);
        Assert.Equal(Hex(SHA256.HashData(utf16)), fromUtf16);
        Assert.NotEqual(fromUtf8, fromUtf16); // same characters, different bytes
    }

    [Fact]
    public void BinaryFile_WithEveryByteValue_MatchesAOneShotDigest()
    {
        var bytes = Enumerable.Range(0, 4096).Select(i => (byte)(i * 7 % 256)).ToArray(); // includes 0x00..0xFF
        var r = FileContentHasher.TryHashFile(Write("blob.bin", bytes), NoLimit);
        Assert.Equal(Hex(SHA256.HashData(bytes)), r.Sha256Hex);
    }

    [Fact]
    public void IdenticalBytes_InDifferentFiles_GiveTheSameHash_DifferentBytesDoNot()
    {
        var a = FileContentHasher.TryHashFile(Write("a.txt", Encoding.UTF8.GetBytes("same")), NoLimit).Sha256Hex;
        var b = FileContentHasher.TryHashFile(Write("b.txt", Encoding.UTF8.GetBytes("same")), NoLimit).Sha256Hex;
        var c = FileContentHasher.TryHashFile(Write("c.txt", Encoding.UTF8.GetBytes("same!")), NoLimit).Sha256Hex;
        Assert.Equal(a, b);
        Assert.NotEqual(a, c);
    }

    [Fact]
    public void LargeFileOnDisk_IsHashedCompletely_InConstantMemory()
    {
        const int size = 64 * 1024 * 1024;
        var path = Path.Combine(_dir, "large.bin");
        using var expected = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using (var fs = File.Create(path))
        {
            var block = new byte[1024 * 1024];
            for (var i = 0; i < size / block.Length; i++)
            {
                Array.Fill(block, (byte)i);
                fs.Write(block);
                expected.AppendData(block);
            }
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        var r = FileContentHasher.TryHashFile(path, NoLimit);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal(Hex(expected.GetHashAndReset()), r.Sha256Hex);
        Assert.True(allocated < 1024 * 1024, $"hashing a 64MB file allocated {allocated} bytes -- it must stream, not load the file");
    }

    // A stream far larger than anything we'd want in memory, generated on
    // the fly: proves reads happen in bounded chunks.
    private sealed class SyntheticStream : Stream
    {
        private readonly long _length;
        private long _position;
        public int LargestRead { get; private set; }
        public SyntheticStream(long length) => _length = length;
        public override int Read(byte[] buffer, int offset, int count)
        {
            LargestRead = Math.Max(LargestRead, count);
            var n = (int)Math.Min(count, _length - _position);
            for (var i = 0; i < n; i++) buffer[offset + i] = (byte)((_position + i) % 251);
            _position += n;
            return n;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _length;
        public override long Position { get => _position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public void HashStream_ReadsInBoundedChunks_AndMatchesADifferentlyChunkedDigest()
    {
        const long size = 256L * 1024 * 1024;
        var stream = new SyntheticStream(size);

        var hex = FileContentHasher.HashStream(stream, out var bytesRead);

        // Same bytes fed in a different chunk size -- the digest can't depend on chunking.
        using var expected = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var reference = new SyntheticStream(size);
        var chunk = new byte[1 << 20];
        int n;
        while ((n = reference.Read(chunk, 0, chunk.Length)) > 0) expected.AppendData(chunk, 0, n);

        Assert.Equal(size, bytesRead);
        Assert.Equal(Hex(expected.GetHashAndReset()), hex);
        Assert.True(stream.LargestRead <= FileContentHasher.ChunkSize);
    }

    // --- nothing it can't hash completely gets a hash -------------------

    [Fact]
    public void MissingFile_IsNull_WithAReason()
    {
        var r = FileContentHasher.TryHashFile(Path.Combine(_dir, "nope.txt"), NoLimit);
        Assert.Null(r.Sha256Hex);
        Assert.Equal("file no longer exists", r.SkipReason);
    }

    [Fact]
    public void FileLockedExclusivelyByAnotherHandle_IsNull()
    {
        var path = Write("locked.txt", Encoding.UTF8.GetBytes("secret"));
        using var exclusive = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        var r = FileContentHasher.TryHashFile(path, NoLimit);

        Assert.Null(r.Sha256Hex);
        Assert.NotNull(r.SkipReason);
        Assert.DoesNotContain("secret", r.SkipReason!); // reasons never carry content
    }

    [Fact]
    public void FileMerelyOpenForWritingElsewhere_IsStillHashed()
    {
        // e.g. an editor holding the document open between saves
        var path = Write("open.txt", Encoding.UTF8.GetBytes("hello world"));
        using var held = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);

        var r = FileContentHasher.TryHashFile(path, NoLimit);

        Assert.Equal("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9", r.Sha256Hex);
    }

    [Fact]
    public void Directory_IsNull()
    {
        var r = FileContentHasher.TryHashFile(_dir, NoLimit);
        Assert.Null(r.Sha256Hex);
    }

    [Fact]
    public void SizeLimit_OverIsNull_NeverPartial_ExactlyAtLimitIsHashed()
    {
        var path = Write("eleven.txt", Encoding.ASCII.GetBytes("hello world")); // 11 bytes

        var over = FileContentHasher.TryHashFile(path, 10);
        var atLimit = FileContentHasher.TryHashFile(path, 11);

        Assert.Null(over.Sha256Hex);
        Assert.Contains("hashing limit", over.SkipReason);
        Assert.Equal("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9", atLimit.Sha256Hex);
    }

    [Fact]
    public void LimitOfZero_DisablesHashing()
    {
        var r = FileContentHasher.TryHashFile(Write("x.txt", new byte[] { 1 }), 0);
        Assert.Null(r.Sha256Hex);
        Assert.Equal("file hashing is disabled", r.SkipReason);
    }
}
