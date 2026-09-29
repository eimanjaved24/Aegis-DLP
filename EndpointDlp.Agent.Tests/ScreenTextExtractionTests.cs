using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

public class ScreenTextExtractionTests
{
    // Built from code points rather than escape literals so the intent is
    // unambiguous in the source.
    private const char ReplacementChar = (char)0xFFFD;
    private const char LoneHigh = (char)0xD800;
    private const char LoneLow = (char)0xDC00;
    private static readonly string Emoji = char.ConvertFromUtf32(0x1F600); // a valid surrogate pair

    private sealed class FakeExtractor : IScreenTextExtractor
    {
        public string? UnavailableReason { get; set; }
        public Func<ScreenFrame, ScreenTextResult> Impl { get; set; } = _ => ScreenTextResult.Empty;
        public int Calls { get; private set; }

        public ScreenTextResult Extract(ScreenFrame frame, CancellationToken ct)
        {
            Calls++;
            return Impl(frame);
        }
    }

    private static ScreenFrame Frame() => new(2, 2, 8, new byte[16]);

    private static ScreenTextResult Text(string s) => new(ScreenTextStatus.Extracted, s, false, null);

    private static ScreenTextResult RunWith(string raw, int maxChars = 1000) =>
        ScreenTextExtraction.Run(new FakeExtractor { Impl = _ => Text(raw) }, Frame(), maxChars, default);

    [Fact]
    public void Success_ReturnsSanitizedText()
    {
        var r = RunWith("card 4111\r\n1111");
        Assert.Equal(ScreenTextStatus.Extracted, r.Status);
        Assert.Equal("card 4111\n1111", r.Text);
    }

    [Fact]
    public void Unavailable_EngineIsNeverCalled()
    {
        var fake = new FakeExtractor { UnavailableReason = "tessdata missing" };
        var r = ScreenTextExtraction.Run(fake, Frame(), 1000, default);
        Assert.Equal(ScreenTextStatus.Unavailable, r.Status);
        Assert.Equal("tessdata missing", r.Reason);
        Assert.Equal(0, fake.Calls);
    }

    [Fact]
    public void DefaultExtractor_IsUnavailable()
    {
        var r = ScreenTextExtraction.Run(new UnavailableScreenTextExtractor(), Frame(), 1000, default);
        Assert.Equal(ScreenTextStatus.Unavailable, r.Status);
    }

    [Fact]
    public void EngineThrows_BecomesFailed_WithoutExceptionMessage()
    {
        var r = ScreenTextExtraction.Run(
            new FakeExtractor { Impl = _ => throw new InvalidOperationException("recognized: 4111 1111 1111 1111") },
            Frame(), 1000, default);
        Assert.Equal(ScreenTextStatus.Failed, r.Status);
        Assert.DoesNotContain("4111", r.Reason);
        Assert.Equal("", r.Text);
    }

    [Fact]
    public void EngineReturnsNull_BecomesFailed()
    {
        var r = ScreenTextExtraction.Run(new FakeExtractor { Impl = _ => null! }, Frame(), 1000, default);
        Assert.Equal(ScreenTextStatus.Failed, r.Status);
    }

    [Fact]
    public void Cancellation_Propagates()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => ScreenTextExtraction.Run(
            new FakeExtractor { Impl = _ => throw new OperationCanceledException(cts.Token) }, Frame(), 1000, cts.Token));
    }

    [Fact]
    public void NonExtractedStatus_NeverCarriesText()
    {
        var r = ScreenTextExtraction.Run(
            new FakeExtractor { Impl = _ => new ScreenTextResult(ScreenTextStatus.Failed, "leftover", false, "x") }, Frame(), 1000, default);
        Assert.Equal("", r.Text);
    }

    public static IEnumerable<object[]> BlankOrMalformed() => new[]
    {
        new object[] { "" },
        new object[] { "   \n\t  " },
        new object[] { "\0" + (char)1 + (char)2 },
        new object[] { new string(ReplacementChar, 2) },
        new object[] { new string(new[] { LoneHigh, ' ', LoneLow }) },
    };

    [Theory]
    [MemberData(nameof(BlankOrMalformed))]
    public void MalformedOrBlankOutput_BecomesEmpty(string raw) =>
        Assert.Equal(ScreenTextStatus.Empty, RunWith(raw).Status);

    [Fact]
    public void ValidSurrogatePair_IsKept()
    {
        var r = RunWith(Emoji);
        Assert.Equal(ScreenTextStatus.Extracted, r.Status);
        Assert.Equal(Emoji, r.Text);
    }

    [Fact]
    public void Sanitizer_DropsControlCharsAndLoneSurrogates()
    {
        var raw = "a\0b" + (char)7 + "c" + LoneHigh + "d" + LoneLow + "e\tf\rg" + ReplacementChar;
        var (text, truncated) = ScreenTextSanitizer.Sanitize(raw, 100);
        Assert.Equal("abcde\tf\ng", text);
        Assert.False(truncated);
    }

    [Fact]
    public void Sanitizer_TruncatesWithoutSplittingSurrogatePair()
    {
        var (text, truncated) = ScreenTextSanitizer.Sanitize("ab" + Emoji + "cd", 3);
        Assert.Equal("ab", text);
        Assert.True(truncated);
    }

    [Fact]
    public void OversizedOutput_IsTruncated()
    {
        var r = RunWith(new string('x', 5000), maxChars: 100);
        Assert.Equal(100, r.Text.Length);
        Assert.True(r.Truncated);
    }

    [Theory]
    [InlineData(0, 1, 4, 4)]
    [InlineData(1, 0, 4, 4)]
    [InlineData(ScreenFrame.MaxDimension + 1, 1, (ScreenFrame.MaxDimension + 1) * 4, (ScreenFrame.MaxDimension + 1) * 4)]
    [InlineData(2, 1, 4, 8)]  // stride < width*4
    [InlineData(2, 2, 8, 15)] // buffer too small
    public void Frame_RejectsInvalidGeometry(int w, int h, int stride, int len) =>
        Assert.ThrowsAny<ArgumentException>(() => new ScreenFrame(w, h, stride, new byte[len]));

    [Fact]
    public void Frame_ClearZeroesPixels()
    {
        var f = new ScreenFrame(1, 1, 4, new byte[] { 1, 2, 3, 4 });
        f.Clear();
        Assert.All(f.Pixels, b => Assert.Equal(0, b));
    }
}
