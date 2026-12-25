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
    public const int MaxFileNameChars = 260;
    public const int MaxAddressChars = 4096;
    public const int MaxHostChars = 253;
    public const int MaxApps = 200;
    public const int MaxAppNameChars = 64;
    public const int MaxProcessNameChars = 260;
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
        [ScreenshotShortcutObserved.TypeName] = typeof(ScreenshotShortcutObserved),
        [ScreenshotClipboardImage.TypeName] = typeof(ScreenshotClipboardImage),
        [ScreenshotClipboardCleared.TypeName] = typeof(ScreenshotClipboardCleared),
        [UserActivitySample.TypeName] = typeof(UserActivitySample),
        [UserNotificationResult.TypeName] = typeof(UserNotificationResult),
        [BrowserAddressObserved.TypeName] = typeof(BrowserAddressObserved),
        [BrowserFilesSelected.TypeName] = typeof(BrowserFilesSelected),
        [WebcamReport.TypeName] = typeof(WebcamReport),
    };

    private static readonly Dictionary<string, Type> ServiceToHelper = new(StringComparer.Ordinal)
    {
        [HelperPolicy.TypeName] = typeof(HelperPolicy),
        [ClipboardVerdict.TypeName] = typeof(ClipboardVerdict),
        [HelperShutdown.TypeName] = typeof(HelperShutdown),
        [ScreenshotClipboardAction.TypeName] = typeof(ScreenshotClipboardAction),
        [UserNotification.TypeName] = typeof(UserNotification),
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
    public const string Other = "other"; // images, excluded content, custom formats -- no text
}

// What formats were on the clipboard and what the helper could extract,
// without any content: flags, counts and image dimensions only.
//   TextSource: where Text came from -- unicode (CF_UNICODETEXT), ansi
//   (CF_TEXT), html (visible text of "HTML Format", scripts/styles
//   dropped, nothing loaded), rtf (plain text of "Rich Text Format").
//   ExtractionStatus: ok | truncated | excluded (the source asked monitors
//   to skip it) | empty | unsupported | failed.
public sealed record ClipboardFormatInfo(
    bool HasUnicodeText = false,
    bool HasAnsiText = false,
    bool HasHtml = false,
    bool HasRtf = false,
    bool HasFiles = false,
    bool HasImage = false,
    bool Excluded = false,
    int FormatCount = 0,
    string? TextSource = null,
    int? ImageWidth = null,
    int? ImageHeight = null,
    int? ImageBitsPerPixel = null,
    string? ImageFormat = null,
    long? ImageBytes = null,
    string ExtractionStatus = ClipboardExtractionStatus.Ok)
{
    public static readonly IReadOnlySet<string> TextSources = new HashSet<string>(StringComparer.Ordinal) { "unicode", "ansi", "html", "rtf" };
    public static readonly IReadOnlySet<string> ImageFormats = new HashSet<string>(StringComparer.Ordinal) { "dib", "dibv5", "bitmap", "png" };

    public string? Validate() =>
        FormatCount is < 0 or > 1024 ? "format_count out of range"
        : TextSource is not null && !TextSources.Contains(TextSource) ? "unknown text_source"
        : ImageFormat is not null && !ImageFormats.Contains(ImageFormat) ? "unknown image_format"
        : ImageWidth is < 0 or > 1_000_000 || ImageHeight is < -1_000_000 or > 1_000_000 ? "image size out of range"
        : ImageBitsPerPixel is < 0 or > 64 ? "image bit depth out of range"
        : ImageBytes is < 0 or > (1L << 40) ? "image byte size out of range"
        : !ClipboardExtractionStatus.All.Contains(ExtractionStatus) ? "unknown extraction_status"
        : null;
}

public static class ClipboardExtractionStatus
{
    public const string Ok = "ok";
    public const string Truncated = "truncated";
    public const string Excluded = "excluded";
    public const string Empty = "empty";
    public const string Unsupported = "unsupported";
    public const string Failed = "failed";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { Ok, Truncated, Excluded, Empty, Unsupported, Failed };
}

// The clipboard changed to sequence number Sequence.
//   Kind=text: Text is set (from the best text format available); Files
//     may also be set when files were copied along with text.
//   Kind=files: Files is set, no Text.
//   Kind=other: neither (images, excluded content, custom formats).
// Files are BASE NAMES only (never paths): clipboard security judges copied
// files by name/extension and never opens them. Formats describes what was
// on the clipboard (optional for compatibility). TextTruncated: the helper
// cut the text at MaxTextChars.
public sealed record ClipboardChanged(
    uint Sequence, string Kind, string? Text, bool TextTruncated, List<string>? Files,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ClipboardFormatInfo? Formats = null) : HelperMessage
{
    public const string TypeName = "clipboard_changed";
    [JsonIgnore] public override string Type => TypeName;

    public override string? Validate() => Formats?.Validate() ?? (Kind switch
    {
        ClipboardContent.Text when Text is null => "text is required",
        ClipboardContent.Text => SessionHelperProtocol.CheckText(Text, SessionHelperProtocol.MaxTextChars, "text", true) ?? CheckFiles(Files, false),
        ClipboardContent.Files when Text is not null => "text not allowed",
        ClipboardContent.Files => CheckFiles(Files, true),
        ClipboardContent.Other when Text is not null || Files is not null => "content not allowed",
        ClipboardContent.Other => null,
        _ => "unknown kind",
    });

    private static string? CheckFiles(List<string>? files, bool required) =>
        files is null ? (required ? "files are required" : null)
        : files.Count == 0 ? "files are required"
        : files.Count > SessionHelperProtocol.MaxFiles ? "too many files"
        : files.Any(f => string.IsNullOrEmpty(f) || f.Length > SessionHelperProtocol.MaxFileNameChars || f.Contains('\0') || f.Contains('\\') || f.Contains('/') || f.Contains(':'))
            ? "invalid file name"
        : null;
}

// A paste keystroke/command reached the helper while clipboard sequence
// Sequence was current. Intercepted: the helper suppressed it.
//   Method: keyboard (Ctrl+V / Ctrl+Shift+V / Shift+Insert seen by the
//   keyboard hook) or clipboard_read (an application asked the helper's
//   clipboard guard for the guarded text -- menu/right-click paste,
//   toolbar paste, a clipboard manager, or an app reading the clipboard).
public sealed record PasteAttempted(
    uint Sequence, string DestinationProcess, bool Intercepted,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Method = null) : HelperMessage
{
    public const string TypeName = "paste_attempted";
    public const string Keyboard = "keyboard";
    public const string ClipboardRead = "clipboard_read";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() =>
        string.IsNullOrEmpty(DestinationProcess) ? "destination_process is required"
        : Method is not null and not Keyboard and not ClipboardRead ? "unknown method"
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
// Screenshot fields are null when no screenshot policy applies (and from a
// helper that predates them -- the helper is this same executable, so in
// practice both sides always agree).
public sealed record HelperStatus(
    bool ClipboardWatching, bool PasteHookInstalled, bool ScreenCaptureActive, string? Reason,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? ScreenshotHookInstalled = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? ScreenshotClipboardWatching = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? FileDialogWatching = null) : HelperMessage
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

// monitor_user_activity: the session's input-idle state and foreground
// process. Idle: no input for at least the policy's idle threshold;
// IdleSeconds: seconds since the last input. ForegroundProcessId 0 = no
// foreground window (or foreground tracking off). Sent when something changes
// and at least every KeepAliveSeconds (so the service can tell a quiet user
// from a helper that stopped reporting).
public sealed record UserActivitySample(bool Idle, int IdleSeconds, uint ForegroundProcessId, string? ForegroundProcess) : HelperMessage
{
    public const string TypeName = "user_activity";
    public const int KeepAliveSeconds = 60;
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() =>
        IdleSeconds is < 0 or > 31 * 86400 ? "idle seconds out of range"
        : ForegroundProcessId == 0 && ForegroundProcess is not null ? "a process name needs a process id"
        : SessionHelperProtocol.CheckText(ForegroundProcess, SessionHelperProtocol.MaxProcessNameChars, "foreground_process", false);
}

// detect_phishing_url: the address shown by the browser in the foreground.
// It can hold a token in its query, so it is never logged; the service
// analyzes it in memory and stores only a redacted form.
public sealed record BrowserAddressObserved(string Browser, int BrowserProcessId, string Address) : HelperMessage
{
    public const string TypeName = "browser_address";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() =>
        !BrowserProcessMonitor.IsMonitoredName(Browser) ? "unknown browser"
        : BrowserProcessId <= 0 ? "process id out of range"
        : string.IsNullOrWhiteSpace(Address) ? "address is required"
        : SessionHelperProtocol.CheckText(Address, SessionHelperProtocol.MaxAddressChars, "address", true);
}

// monitor_browser_uploads: files named in a browser's file dialog when it
// closed (a selection, not a confirmed upload). Host: the page's host only.
// A path can be a bare file name (multi-select).
public sealed record BrowserFilesSelected(string Browser, int BrowserProcessId, string? Host, List<string> Paths) : HelperMessage
{
    public const string TypeName = "browser_files";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() =>
        !BrowserProcessMonitor.IsMonitoredName(Browser) ? "unknown browser"
        : BrowserProcessId <= 0 ? "process id out of range"
        : Paths is null || Paths.Count == 0 ? "paths are required"
        : Paths.Count > SessionHelperProtocol.MaxFiles ? "too many paths"
        : Paths.Any(p => string.IsNullOrWhiteSpace(p) || p.Length > SessionHelperProtocol.MaxPathChars || p.Any(char.IsControl)) ? "invalid path"
        : SessionHelperProtocol.CheckText(Host, SessionHelperProtocol.MaxHostChars, "host", false);
}

// --- service -> helper --------------------------------------------------

// The complete set of things the helper may do. Anything false must be
// fully stopped (no clipboard reads, hook removed, no capture).
// Clipboard: WatchClipboard (monitor_clipboard or block_sensitive_clipboard)
// and InterceptPaste (block_sensitive_clipboard). Paste carries the
// clipboard policy's destination rules for the helper to apply at paste
// time; absent = defaults (block everywhere, no lists, keyboard + guard).
// Screenshot: monitor_screenshots / block_screenshots (absent = off): the
// shortcuts to report and to suppress, and whether to report clipboard
// images. Nothing about applications or users -- the service decides those.
public sealed record HelperPolicy(
    bool WatchClipboard, bool InterceptPaste, bool CaptureScreenText, int ScreenIntervalSeconds,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] HelperPastePolicy? Paste = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] HelperScreenshotPolicy? Screenshot = null,
    // monitor_user_activity (absent = off): input-idle and foreground
    // application sensing. See UserActivityHelperSensors.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] HelperUserActivityPolicy? UserActivity = null,
    // detect_phishing_url / monitor_browser_uploads (absent = off). See
    // BrowserHelperSensors.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] HelperBrowserPolicy? Browser = null,
    // monitor_webcam (absent = off, and always absent for a session that may
    // not be captured -- see WebcamSessionGate). See WebcamHelperSensors.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] HelperWebcamPolicy? Webcam = null,
    // disable_clipboard (ClipboardLockdownState): block every keyboard paste,
    // whatever the content, until the service clears it. Needs no clipboard
    // watching -- nothing is read; the paste hook refuses the keystroke.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool PasteLockdown = false) : HelperMessage
{
    public const string TypeName = "policy";
    [JsonIgnore] public override string Type => TypeName;

    public static readonly HelperPolicy AllOff = new(false, false, false, 60);

    public override string? Validate() =>
        InterceptPaste && !WatchClipboard ? "paste interception requires clipboard watching"
        : ScreenIntervalSeconds is < 5 or > 86_400 ? "screen interval out of range"
        : Paste?.Validate() ?? Screenshot?.Validate() ?? UserActivity?.Validate() ?? Browser?.Validate() ?? Webcam?.Validate();
}

// ReadAddress: sample the foreground browser's address bar every
// AddressIntervalSeconds. WatchFileDialogs: report files named in browser
// file dialogs.
public sealed record HelperBrowserPolicy(bool ReadAddress, int AddressIntervalSeconds, bool WatchFileDialogs)
{
    public string? Validate() =>
        AddressIntervalSeconds is < 5 or > 300 ? "address interval out of range"
        : !ReadAddress && !WatchFileDialogs ? "nothing to sense"
        : null;
}

// What the helper senses for monitor_user_activity: whether the user is idle
// (seconds since the last input, from GetLastInputInfo -- never the input
// itself) and which process owns the foreground window (its id and
// executable name -- never the window title). Sampled every
// SampleIntervalSeconds; reported on change and at least every
// UserActivitySample.KeepAliveSeconds.
public sealed record HelperUserActivityPolicy(int SampleIntervalSeconds, int IdleThresholdSeconds, bool TrackIdle, bool TrackForeground)
{
    public string? Validate() =>
        SampleIntervalSeconds is < 5 or > 300 ? "sample interval out of range"
        : IdleThresholdSeconds is < 60 or > 7200 ? "idle threshold out of range"
        : !TrackIdle && !TrackForeground ? "nothing to sense"
        : null;
}

public sealed record HelperScreenshotPolicy(List<string> DetectShortcuts, List<string> BlockShortcuts, bool WatchClipboardImages)
{
    public string? Validate() =>
        DetectShortcuts is null || BlockShortcuts is null ? "shortcut lists are required"
        : DetectShortcuts.Count > ScreenshotShortcuts.All.Count || BlockShortcuts.Count > ScreenshotShortcuts.All.Count ? "too many shortcuts"
        : !DetectShortcuts.All(ScreenshotShortcuts.IsKnown) || !BlockShortcuts.All(ScreenshotShortcuts.IsKnown) ? "unknown shortcut"
        : !BlockShortcuts.All(DetectShortcuts.Contains) ? "a blocked shortcut must also be detected"
        : null;

    public bool Equals(HelperScreenshotPolicy? other) =>
        other is not null && WatchClipboardImages == other.WatchClipboardImages
        && DetectShortcuts.SequenceEqual(other.DetectShortcuts) && BlockShortcuts.SequenceEqual(other.BlockShortcuts);

    public override int GetHashCode() => HashCode.Combine(WatchClipboardImages, DetectShortcuts.Count, BlockShortcuts.Count);
}

// --- screenshot security (helper -> service) ----------------------------
// Metadata only. No pixels, no clipboard bytes or text, no window titles,
// no paths: executable names, dimensions and sequence numbers.

// A capture shortcut the shared hook saw. Suppressed: the hook swallowed
// the keystroke (block_shortcuts) -- the keystroke, not the capture, is
// what is known to be stopped. KeyUpOnly: only the release was seen (some
// systems deliver no key-down for PrtScn to a low-level hook), so it could
// not have been suppressed. Injected: synthesized input (SendInput).
public sealed record ScreenshotShortcutObserved(
    string Shortcut, bool Suppressed, bool KeyUpOnly, bool Injected, string? ForegroundProcess) : HelperMessage
{
    public const string TypeName = "screenshot_shortcut";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() =>
        !ScreenshotShortcuts.IsKnown(Shortcut) ? "unknown shortcut"
        : Suppressed && KeyUpOnly ? "a key-up-only shortcut cannot be suppressed"
        : SessionHelperProtocol.CheckText(ForegroundProcess, SessionHelperProtocol.MaxProcessNameChars, "foreground_process", false);
}

// An image arrived on the clipboard (header fields only). OwnerProcessId is
// the clipboard owner's process (0 = no owner window), for the service to
// identify; OwnerProcess its executable name.
public sealed record ScreenshotClipboardImage(
    uint Sequence, string Format, int Width, int Height, int BitsPerPixel, uint OwnerProcessId, string OwnerProcess) : HelperMessage
{
    public const string TypeName = "screenshot_clipboard_image";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() =>
        Sequence == 0 ? "sequence is required"
        : !ClipboardFormatInfo.ImageFormats.Contains(Format) ? "unknown image format"
        : Width is < 0 or > 1_000_000 || Height is < 0 or > 1_000_000 ? "image size out of range"
        : BitsPerPixel is < 0 or > 64 ? "image bit depth out of range"
        : SessionHelperProtocol.CheckText(OwnerProcess, SessionHelperProtocol.MaxProcessNameChars, "owner_process", true);
}

// The outcome of a screenshot_clipboard_action. Cleared is true only when
// the clipboard sequence changed and no image format remains afterwards.
public sealed record ScreenshotClipboardCleared(uint Sequence, bool Cleared, string? FailureReason) : HelperMessage
{
    public const string TypeName = "screenshot_clipboard_cleared";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() =>
        Cleared && FailureReason is not null ? "a cleared result has no failure reason"
        : !Cleared && (FailureReason is null || !ScreenshotFailureReasons.All.Contains(FailureReason)) ? "unknown failure reason"
        : null;
}

// Destination rules for sensitive pastes (see ClipboardApplications.Decide):
// executable names only, already normalized by the service. GuardClipboard:
// also protect plain-text content with the clipboard guard (delayed
// rendering), which covers pastes the keyboard hook cannot see.
public sealed record HelperPastePolicy(string BlockMode, List<string> AllowedApps, List<string> BlockedApps, bool GuardClipboard)
{
    public string? Validate() =>
        BlockMode is not ClipboardBlockModes.Everywhere and not ClipboardBlockModes.ListedAppsOnly ? "unknown block_mode"
        : AllowedApps is null || BlockedApps is null ? "app lists are required"
        : AllowedApps.Count + BlockedApps.Count > 2 * SessionHelperProtocol.MaxApps ? "too many apps"
        : AllowedApps.Concat(BlockedApps).Any(a => ClipboardApplications.Normalize(a) != a || a.Length > SessionHelperProtocol.MaxAppNameChars)
            ? "invalid app name"
        : null;

    // Value equality over the lists (records compare List<T> by reference),
    // so an unchanged policy is not re-sent on every supervisor tick.
    public bool Equals(HelperPastePolicy? other) =>
        other is not null && BlockMode == other.BlockMode && GuardClipboard == other.GuardClipboard
        && AllowedApps.SequenceEqual(other.AllowedApps) && BlockedApps.SequenceEqual(other.BlockedApps);

    public override int GetHashCode() => HashCode.Combine(BlockMode, GuardClipboard, AllowedApps.Count, BlockedApps.Count);
}

// The service's verdict for clipboard sequence Sequence: whether that exact
// content is sensitive. Sensitive=false clears any earlier verdict. Carries
// nothing about the finding -- the helper only enforces the verdict, and the
// masked finding stays in the service for the audit event.
// Sensitive: the service found something the clipboard policy reports, so
// pastes of this sequence are reported. Block: the clipboard policy blocks
// it (block_sensitive_clipboard on and a finding whose category is set to
// block); the helper still applies the destination rules at paste time.
public sealed record ClipboardVerdict(
    uint Sequence, bool Sensitive,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Block = false) : HelperMessage
{
    public const string TypeName = "clipboard_verdict";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() => null;
}

// block_screenshots with clipboard_image_action=clear: remove the image at
// exactly clipboard sequence Sequence -- and nothing else (if the clipboard
// has changed since, the helper leaves it alone and says so).
public sealed record ScreenshotClipboardAction(uint Sequence) : HelperMessage
{
    public const string TypeName = "screenshot_clipboard_action";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() => Sequence == 0 ? "sequence is required" : null;
}

// --- user notifications (Central Enforcement Engine: warn / notify) -----
// The service asks the helper to show one warning in its own session; the
// helper answers with what actually happened. Displayed is true only when
// the helper found the dialog's window on screen -- a message that was sent
// but not seen is never reported as seen. Text is plain, length-bounded and
// written by the service (never file, clipboard or screen content).
public static class UserNotificationSeverities
{
    public const string Info = "info";
    public const string Warning = "warning";
    public const string Critical = "critical";
    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { Info, Warning, Critical };
}

public static class UserNotificationFailures
{
    public const string Busy = "busy";                       // too many dialogs already open
    public const string WindowNotShown = "window_not_shown"; // no dialog window appeared in time
    public const string DisplayFailed = "display_failed";    // the dialog call failed
    public const string NotSupported = "not_supported";      // helper build without a display
    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { Busy, WindowNotShown, DisplayFailed, NotSupported };
}

public sealed record UserNotification(string NotificationId, string Title, string Message, string Severity) : HelperMessage
{
    public const string TypeName = "user_notification";
    public const int MaxTitleChars = 120;
    public const int MaxMessageChars = 600;
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() =>
        !UserNotificationResult.IsValidId(NotificationId) ? "invalid notification id"
        : !UserNotificationSeverities.All.Contains(Severity) ? "unknown severity"
        : SessionHelperProtocol.CheckText(Title, MaxTitleChars, "title", true)
          ?? SessionHelperProtocol.CheckText(Message, MaxMessageChars, "message", true)
          ?? (Title.Length == 0 || Message.Length == 0 || Title.Any(char.IsControl) || Message.Any(c => char.IsControl(c) && c != '\n')
              ? "title and message must be non-empty plain text" : null);
}

public sealed record UserNotificationResult(string NotificationId, bool Displayed, string? FailureReason) : HelperMessage
{
    public const string TypeName = "user_notification_result";
    [JsonIgnore] public override string Type => TypeName;

    public static bool IsValidId(string? id) =>
        !string.IsNullOrEmpty(id) && id.Length <= 64 && id.All(c => char.IsAsciiLetterOrDigit(c) || c == '-');

    public override string? Validate() =>
        !IsValidId(NotificationId) ? "invalid notification id"
        : Displayed && FailureReason is not null ? "a displayed notification has no failure reason"
        : !Displayed && (FailureReason is null || !UserNotificationFailures.All.Contains(FailureReason)) ? "unknown failure reason"
        : null;
}

public sealed record HelperShutdown() : HelperMessage
{
    public const string TypeName = "shutdown";
    [JsonIgnore] public override string Type => TypeName;
    public override string? Validate() => null;
}
