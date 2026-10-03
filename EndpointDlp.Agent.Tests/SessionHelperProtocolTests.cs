using System.Buffers.Binary;
using System.Text;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

public class SessionHelperProtocolTests
{
    private static readonly SessionHelperProtocol.Direction ToService = SessionHelperProtocol.Direction.HelperToService;
    private static readonly SessionHelperProtocol.Direction ToHelper = SessionHelperProtocol.Direction.ServiceToHelper;

    private static async Task<HelperMessage?> RoundTrip(HelperMessage m, SessionHelperProtocol.Direction d)
    {
        using var ms = new MemoryStream();
        await SessionHelperProtocol.WriteAsync(ms, m, default);
        ms.Position = 0;
        return await SessionHelperProtocol.ReadAsync(ms, d, default);
    }

    private static MemoryStream Frame(string json)
    {
        var body = Encoding.UTF8.GetBytes(json);
        var frame = new byte[4 + body.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, body.Length);
        body.CopyTo(frame, 4);
        return new MemoryStream(frame);
    }

    private static Task<HelperMessage?> ReadJson(string json, SessionHelperProtocol.Direction d) =>
        SessionHelperProtocol.ReadAsync(Frame(json), d, default);

    public static IEnumerable<object[]> HelperMessages() => new[]
    {
        new object[] { new HelperHello(1234, 2) },
        new object[] { new ClipboardChanged(7, ClipboardContent.Text, "hello", false, null) },
        new object[] { new ClipboardChanged(8, ClipboardContent.Files, null, false, new List<string> { @"C:\a.txt" }) },
        new object[] { new ClipboardChanged(9, ClipboardContent.Other, null, false, null) },
        new object[] { new PasteAttempted(9, "slack.exe", true) },
        new object[] { new ScreenTextCaptured("text", false, "excel.exe") },
        new object[] { new HelperStatus(true, false, false, "hook failed") },
        new object[] { new SessionEnding() },
    };

    public static IEnumerable<object[]> ServiceMessages() => new[]
    {
        new object[] { new HelperPolicy(true, true, false, 30) },
        new object[] { new ClipboardVerdict(9, true) },
        new object[] { new ClipboardVerdict(9, false) },
        new object[] { new HelperShutdown() },
    };

    [Theory]
    [MemberData(nameof(HelperMessages))]
    public async Task HelperToService_RoundTrips(HelperMessage m)
    {
        var back = await RoundTrip(m, ToService);
        Assert.Equal(m.Type, back!.Type);
        if (m is ClipboardChanged c)
        {
            var b = (ClipboardChanged)back;
            Assert.Equal((c.Sequence, c.Kind, c.Text), (b.Sequence, b.Kind, b.Text));
            Assert.Equal(c.Files, b.Files);
        }
        else
        {
            Assert.Equal(m, back);
        }
    }

    [Theory]
    [MemberData(nameof(ServiceMessages))]
    public async Task ServiceToHelper_RoundTrips(HelperMessage m) => Assert.Equal(m, await RoundTrip(m, ToHelper));

    [Theory]
    [MemberData(nameof(HelperMessages))]
    public async Task HelperMessages_AreRejectedInTheOtherDirection(HelperMessage m) =>
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => RoundTrip(m, ToHelper));

    [Theory]
    [MemberData(nameof(ServiceMessages))]
    public async Task ServiceMessages_AreRejectedInTheOtherDirection(HelperMessage m) =>
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => RoundTrip(m, ToService));

    [Fact]
    public void WireFormat_IsTheDocumentedEnvelope()
    {
        var frame = SessionHelperProtocol.Encode(new PasteAttempted(5, "slack.exe", false));
        var json = Encoding.UTF8.GetString(frame, 4, frame.Length - 4);
        Assert.Equal("""{"v":1,"type":"paste_attempted","body":{"sequence":5,"destination_process":"slack.exe","intercepted":false}}""", json);
        Assert.Equal(json.Length, BinaryPrimitives.ReadInt32LittleEndian(frame));
    }

    [Fact]
    public async Task CleanEof_ReturnsNull() =>
        Assert.Null(await SessionHelperProtocol.ReadAsync(new MemoryStream(), ToService, default));

    [Theory]
    [InlineData(new byte[] { 1, 0 })]            // truncated header
    [InlineData(new byte[] { 0, 0, 0, 0 })]      // zero length
    [InlineData(new byte[] { 255, 255, 255, 255 })] // negative length
    [InlineData(new byte[] { 10, 0, 0, 0, 1, 2 })]  // truncated body
    public async Task BadFraming_Throws(byte[] bytes) =>
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => SessionHelperProtocol.ReadAsync(new MemoryStream(bytes), ToService, default));

    [Fact]
    public async Task OversizedFrame_IsRejectedBeforeReadingIt()
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, SessionHelperProtocol.MaxFrameBytes + 1);
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => SessionHelperProtocol.ReadAsync(new MemoryStream(header), ToService, default));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("""{"v":1,"type":"hello"}""")]                                       // no body
    [InlineData("""{"v":1,"type":"hello","body":[]}""")]                             // body not an object
    [InlineData("""{"v":2,"type":"hello","body":{"process_id":1,"session_id":1}}""")] // version
    [InlineData("""{"v":1,"type":"exec","body":{}}""")]                              // unknown type
    [InlineData("""{"v":1,"type":"hello","body":{"process_id":1,"session_id":1},"extra":1}""")] // unknown envelope field
    [InlineData("""{"v":1,"type":"hello","body":{"process_id":1,"session_id":1,"cmd":"x"}}""")] // unknown body field
    [InlineData("""{"v":1,"type":"hello","body":{"process_id":"1","session_id":1}}""")]         // wrong type
    [InlineData("""{"v":1,"type":"hello","body":{"process_id":0,"session_id":1}}""")]           // out of range
    [InlineData("""{"v":1,"type":"hello","body":{"process_id":1,"session_id":1,"type":"hello"}}""")] // type is envelope-only
    [InlineData("""{"v":1,"type":"clipboard_changed","body":{"sequence":1,"kind":"text","text_truncated":false}}""")] // text missing
    [InlineData("""{"v":1,"type":"clipboard_changed","body":{"sequence":1,"kind":"image","text_truncated":false}}""")] // bad kind
    [InlineData("""{"v":1,"type":"clipboard_changed","body":{"sequence":-1,"kind":"other","text_truncated":false}}""")] // negative uint
    [InlineData("""{"v":1,"type":"clipboard_changed","body":{"sequence":1,"kind":"files","text_truncated":false,"files":[]}}""")]
    [InlineData("""{"v":1,"type":"clipboard_changed","body":{"sequence":1,"kind":"other","text":"x","text_truncated":false}}""")]
    [InlineData("""{"v":1,"type":"paste_attempted","body":{"sequence":1,"destination_process":"","intercepted":true}}""")]
    [InlineData("""{"v":1,"type":"session_ending","body":{"reason":"x"}}""")]                  // carries nothing
    public async Task MalformedOrInvalidMessages_Throw(string json) =>
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => ReadJson(json, ToService));

    [Fact]
    public async Task DeeplyNestedJson_IsRejected()
    {
        var nested = string.Concat(Enumerable.Repeat("[", 100)) + string.Concat(Enumerable.Repeat("]", 100));
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() =>
            ReadJson("""{"v":1,"type":"status","body":{"clipboard_watching":true,"paste_hook_installed":false,"screen_capture_active":false,"reason":""" + nested + "}}", ToService));
    }

    [Fact]
    public async Task TextBounds_AreEnforced()
    {
        var tooLong = new string('x', SessionHelperProtocol.MaxTextChars + 1);
        Assert.Throws<SessionHelperProtocolException>(() =>
            SessionHelperProtocol.Encode(new ClipboardChanged(1, ClipboardContent.Text, tooLong, false, null)));
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() =>
            ReadJson("""{"v":1,"type":"screen_text","body":{"text":""" + "\"" + tooLong + "\"" + ""","truncated":false,"foreground_process":null}}""", ToService));

        var files = Enumerable.Range(0, SessionHelperProtocol.MaxFiles + 1).Select(i => $@"C:\f{i}.txt").ToList();
        Assert.Throws<SessionHelperProtocolException>(() =>
            SessionHelperProtocol.Encode(new ClipboardChanged(1, ClipboardContent.Files, null, false, files)));
        Assert.Throws<SessionHelperProtocolException>(() =>
            SessionHelperProtocol.Encode(new ClipboardChanged(1, ClipboardContent.Files, null, false, new List<string> { "a\0b" })));
    }

    [Fact]
    public void MaxSizeText_StillFitsInOneFrame()
    {
        // Worst case: every char needs a 6-byte JSON escape (\uXXXX).
        var worst = new string((char)1, SessionHelperProtocol.MaxTextChars);
        var frame = SessionHelperProtocol.Encode(new ScreenTextCaptured(worst, true, null));
        Assert.True(frame.Length - 4 <= SessionHelperProtocol.MaxFrameBytes);
    }

    [Fact]
    public void PolicyValidation()
    {
        Assert.NotNull(new HelperPolicy(false, true, false, 30).Validate()); // interception needs watching
        Assert.NotNull(new HelperPolicy(true, false, false, 1).Validate());
        Assert.Null(HelperPolicy.AllOff.Validate());
    }

    [Theory]
    [InlineData("""{"v":1,"type":"clipboard_verdict","body":{"sequence":1,"sensitive":true,"masked_value":"**** 1111"}}""")]
    [InlineData("""{"v":1,"type":"clipboard_verdict","body":{"sequence":1,"sensitive":true,"detection_type":"card_number"}}""")]
    public async Task Verdict_CarriesNoFinding_AnyFindingFieldIsRejected(string json) =>
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => ReadJson(json, ToHelper));

    [Fact]
    public void ProtocolErrors_NeverQuoteTheMessage()
    {
        var ex = Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Decode(
            Encoding.UTF8.GetBytes("""{"v":1,"type":"hello","body":{"process_id":1,"session_id":1,"secret":"4111111111111111"}}"""), ToService));
        Assert.DoesNotContain("4111", ex.Message);
    }
}
