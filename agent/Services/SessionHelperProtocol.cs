using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Services;

// Wire protocol between the service (Session 0, LocalSystem) and the
// per-session helper it launches into each interactive user session.
//
// Deliberately narrow: a fixed set of message types, each with a fixed
// shape, in each direction -- not a generic RPC channel. The helper can
// report what it observed (clipboard content, a paste attempt, screen text,
// its own status); the service can send the effective policy, a verdict for
// a clipboard sequence number, and shutdown. Nothing the helper sends can
// change policy or ask the service to do anything else.
//
// Framing: 4-byte little-endian length, then that many bytes of UTF-8 JSON:
//   {"v":1,"type":"<type>","body":{...}}
// Frames over MaxFrameBytes, unknown types, unknown or missing fields,
// wrong-direction types and out-of-range values are protocol violations:
// the reader throws and the caller drops the connection. Nothing from a
// frame is ever logged -- only the violation's own fixed description.
public static class SessionHelperProtocol
{
    public const int Version = 1;
    // Room for MaxTextChars even if every character needs a 6-byte JSON
    // escape (\uXXXX), plus the envelope.
    public const int MaxFrameBytes = 1024 * 1024;
    public const int MaxTextChars = 100_000;
    public const int MaxFiles = 32;
    public const int MaxPathChars = 1024;
    public const int MaxProcessNameChars = 260;
    public const int MaxDetectionTypeChars = 64;
    public const int MaxMaskedValueChars = 512;
    public const int MaxReasonChars = 256;

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 8,
        NumberHandling = JsonNumberHandling.Strict,
    };

    private static readonly Dictionary<string, Type> HelperToService = new(StringComparer.Ordinal)
    {
        [HelperHello.TypeName] = typeof(HelperHello),
        [ClipboardChanged.TypeName] = typeof(ClipboardChanged),
        [PasteAttempted.TypeName] = typeof(PasteAttempted),
        [ScreenTextCaptured.TypeName] = typeof(ScreenTextCaptured),
        [HelperStatus.TypeName] = typeof(HelperStatus),
        [SessionEnding.TypeName] = typeof(SessionEnding),
    };

    private static readonly Dictionary<string, Type> ServiceToHelper = new(StringComparer.Ordinal)
    {
        [HelperPolicy.TypeName] = typeof(HelperPolicy),
        [ClipboardVerdict.TypeName] = typeof(ClipboardVerdict),
        [HelperShutdown.TypeName] = typeof(HelperShutdown),
    };

    public enum Direction { HelperToService, ServiceToHelper }

    public static byte[] Encode(HelperMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var error = message.Validate();
        if (error is not null)
        {
            throw new SessionHelperProtocolException($"Refusing to send an invalid {message.Type} message: {error}");
        }

        var body = JsonSerializer.SerializeToElement(message, message.GetType(), JsonOptions);
        var json = JsonSerializer.SerializeToUtf8Bytes(new Envelope(Version, message.Type, body), JsonOptions);
        if (json.Length > MaxFrameBytes)
        {
            throw new SessionHelperProtocolException("Message exceeds the maximum frame size.");
        }

        var frame = new byte[4 + json.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, json.Length);
        json.CopyTo(frame, 4);
        return frame;
    }

    // No Flush: on a named pipe that is FlushFileBuffers, which blocks until
    // the peer has read everything -- a peer that stops reading would hang
    // the writer. A byte-mode PipeStream doesn't buffer, so the write alone
    // hands the frame to the pipe.
    public static async Task WriteAsync(Stream stream, HelperMessage message, CancellationToken ct)
    {
        var frame = Encode(message);
        await stream.WriteAsync(frame, ct);
    }

    // Upper bound on any single send. A peer that stops reading fills the
    // pipe buffer; past this the send fails and the connection is dropped
    // rather than blocking the sender.
    public static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(5);

    public static async Task WriteWithTimeoutAsync(Stream stream, HelperMessage message, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(SendTimeout);
        try
        {
            await WriteAsync(stream, message, timeout.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new IOException("The peer did not accept the message in time.");
        }
    }

    // Returns null on a clean end of stream (the peer closed between
    // frames). Throws SessionHelperProtocolException for anything malformed.
    public static async Task<HelperMessage?> ReadAsync(Stream stream, Direction expected, CancellationToken ct)
    {
        var header = new byte[4];
        var got = await ReadUpToAsync(stream, header, ct);
        if (got == 0)
        {
            return null;
        }
        if (got < 4)
        {
            throw new SessionHelperProtocolException("Truncated frame header.");
        }

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxFrameBytes)
        {
            throw new SessionHelperProtocolException("Frame length out of range.");
        }

        var payload = new byte[length];
        if (await ReadUpToAsync(stream, payload, ct) < length)
        {
            throw new SessionHelperProtocolException("Truncated frame body.");
        }

        return Decode(payload, expected);
    }

    public static HelperMessage Decode(ReadOnlySpan<byte> payload, Direction expected)
    {
        Envelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<Envelope>(payload, JsonOptions);
        }
        catch (JsonException)
        {
            throw new SessionHelperProtocolException("Malformed message envelope.");
        }

        // "type" belongs to the envelope only; the serializer would silently
        // ignore it inside a body (it maps to the [JsonIgnore]d property), so
        // it is rejected explicitly to keep bodies strict.
        if (envelope is null || envelope.Type is null || envelope.Body.ValueKind != JsonValueKind.Object
            || envelope.Body.TryGetProperty("type", out _))
        {
            throw new SessionHelperProtocolException("Malformed message envelope.");
        }
        if (envelope.V != Version)
        {
            throw new SessionHelperProtocolException("Unsupported protocol version.");
        }

        var table = expected == Direction.HelperToService ? HelperToService : ServiceToHelper;
        if (!table.TryGetValue(envelope.Type, out var type))
        {
            throw new SessionHelperProtocolException("Unknown or wrong-direction message type.");
        }

        HelperMessage? message;
        try
        {
            message = (HelperMessage?)envelope.Body.Deserialize(type, JsonOptions);
        }
        catch (JsonException)
        {
            throw new SessionHelperProtocolException($"Malformed {envelope.Type} message.");
        }

        if (message is null)
        {
            throw new SessionHelperProtocolException($"Malformed {envelope.Type} message.");
        }
        var error = message.Validate();
        if (error is not null)
        {
            throw new SessionHelperProtocolException($"Invalid {envelope.Type} message: {error}");
        }
        return message;
    }

    private static async Task<int> ReadUpToAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(total), ct);
            if (n == 0)
            {
                break;
            }
            total += n;
        }
        return total;
    }

    private sealed record Envelope(int V, string Type, JsonElement Body);

    internal static string? CheckText(string? value, int max, string field, bool required)
    {
        if (value is null)
        {
            return required ? $"{field} is required" : null;
        }
        return value.Length > max ? $"{field} exceeds {max} characters" : null;
    }
}

public sealed class SessionHelperProtocolException : Exception
{
    public SessionHelperProtocolException(string message) : base(message) { }
}

// Every message validates its own bounds; Validate returns a fixed,
// content-free description or null.
public abstract record HelperMessage
{
    [JsonIgnore] public abstract string Type { get; }
    public abstract string? Validate();
}

// --- helper -> service --------------------------------------------------

public sealed record HelperHello(int ProcessId, int SessionId) : HelperMessage
{
    public const string TypeName = "hello";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() => ProcessId <= 0 || SessionId < 0 ? "ids out of range" : null;
}

public static class ClipboardContent
{
    public const string Text = "text";
    public const string Files = "files";
    public const string Other = "other"; // images, custom formats -- not scanned
}

// The clipboard changed to sequence number Sequence. Text is set for
// Kind=text, Files (full paths, so the service can read them) for
// Kind=files; neither for Kind=other. TextTruncated: the helper cut the
// text at MaxTextChars.
public sealed record ClipboardChanged(uint Sequence, string Kind, string? Text, bool TextTruncated, List<string>? Files) : HelperMessage
{
    public const string TypeName = "clipboard_changed";
    [JsonIgnore] public override string Type => TypeName;

    public override string? Validate() => Kind switch
    {
        ClipboardContent.Text when Text is null => "text is required",
        ClipboardContent.Text when Files is not null => "files not allowed",
        ClipboardContent.Text => SessionHelperProtocol.CheckText(Text, SessionHelperProtocol.MaxTextChars, "text", true),
        ClipboardContent.Files when Text is not null => "text not allowed",
        ClipboardContent.Files when Files is null || Files.Count == 0 => "files are required",
        ClipboardContent.Files when Files.Count > SessionHelperProtocol.MaxFiles => "too many files",
        ClipboardContent.Files when Files.Any(f => string.IsNullOrEmpty(f) || f.Length > SessionHelperProtocol.MaxPathChars || f.Contains('\0'))
            => "invalid file path",
        ClipboardContent.Files => null,
        ClipboardContent.Other when Text is not null || Files is not null => "content not allowed",
        ClipboardContent.Other => null,
        _ => "unknown kind",
    };
}

// A paste keystroke/command reached the helper while clipboard sequence
// Sequence was current. Intercepted: the helper suppressed it.
public sealed record PasteAttempted(uint Sequence, string DestinationProcess, bool Intercepted) : HelperMessage
{
    public const string TypeName = "paste_attempted";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() =>
        string.IsNullOrEmpty(DestinationProcess) ? "destination_process is required"
        : SessionHelperProtocol.CheckText(DestinationProcess, SessionHelperProtocol.MaxProcessNameChars, "destination_process", true);
}

public sealed record ScreenTextCaptured(string Text, bool Truncated, string? ForegroundProcess) : HelperMessage
{
    public const string TypeName = "screen_text";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() =>
        SessionHelperProtocol.CheckText(Text, SessionHelperProtocol.MaxTextChars, "text", true)
        ?? SessionHelperProtocol.CheckText(ForegroundProcess, SessionHelperProtocol.MaxProcessNameChars, "foreground_process", false);
}

// What the helper could actually set up, so the service can log honestly
// that e.g. paste interception is not in effect. Reason is a fixed
// description (never content).
public sealed record HelperStatus(bool ClipboardWatching, bool PasteHookInstalled, bool ScreenCaptureActive, string? Reason) : HelperMessage
{
    public const string TypeName = "status";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() => SessionHelperProtocol.CheckText(Reason, SessionHelperProtocol.MaxReasonChars, "reason", false);
}

// Windows told the helper its session is ending (logoff or shutdown); the
// helper is about to exit. Lets the service tell this exit apart from a
// crash, so it doesn't relaunch a helper into a session that is closing.
// The service treats it as a hint with a time limit, not a command -- see
// SessionHelperSupervisor.SessionEndingGrace.
public sealed record SessionEnding() : HelperMessage
{
    public const string TypeName = "session_ending";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() => null;
}

// --- service -> helper --------------------------------------------------

// The complete set of things the helper may do. Anything false must be
// fully stopped (no clipboard reads, hook removed, no capture).
public sealed record HelperPolicy(bool WatchClipboard, bool InterceptPaste, bool CaptureScreenText, int ScreenIntervalSeconds) : HelperMessage
{
    public const string TypeName = "policy";
    [JsonIgnore] public override string Type => TypeName;

    public static readonly HelperPolicy AllOff = new(false, false, false, 60);

    public override string? Validate() =>
        InterceptPaste && !WatchClipboard ? "paste interception requires clipboard watching"
        : ScreenIntervalSeconds is < 5 or > 86_400 ? "screen interval out of range"
        : null;
}

// The service's verdict for clipboard sequence Sequence. Sensitive=false
// clears any earlier verdict. Only masked detector output is included.
public sealed record ClipboardVerdict(uint Sequence, bool Sensitive, string? DetectionType, string? MaskedValue) : HelperMessage
{
    public const string TypeName = "clipboard_verdict";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() => Sensitive
        ? SessionHelperProtocol.CheckText(DetectionType, SessionHelperProtocol.MaxDetectionTypeChars, "detection_type", true)
          ?? SessionHelperProtocol.CheckText(MaskedValue, SessionHelperProtocol.MaxMaskedValueChars, "masked_value", true)
        : DetectionType is not null || MaskedValue is not null ? "non-sensitive verdict carries a finding" : null;
}

public sealed record HelperShutdown() : HelperMessage
{
    public const string TypeName = "shutdown";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() => null;
}
