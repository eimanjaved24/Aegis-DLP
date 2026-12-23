using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

// Browser upload security, Phase 2: the protocol between the managed
// browser extension, the native-messaging host and the agent service.
//
//   extension --(Chrome/Edge native messaging, stdin/stdout)--> host
//   host      --(named pipe AegisDlp.BrowserBroker)-----------> agent
//
// Both hops use the same framing: a 4-byte little-endian length (native
// messaging uses native byte order, which is little-endian on every
// Windows target) followed by that many bytes of UTF-8 JSON. Every message
// is {"v":1,"type":...} plus the fields of its type -- nothing else. A
// message over MaxMessageBytes, an unknown type, an unknown or missing
// field, or an out-of-range value is a protocol violation: the receiver
// answers with an error (when it can tell what was asked) or drops the
// connection. Nothing from a message body is logged.
//
// What each side may say (and nothing more):
//   extension -> host:  hello, evaluate, outcome, fallback_report, ping
//   host -> agent:      host_hello, then the extension's messages, with
//                       evaluate.candidates added by the HOST (the paths it
//                       saw selected in the browser's file dialog); an
//                       extension can never supply candidates.
//   agent -> host -> extension: hello_ack, config, decision, ack, error, pong
//
// There is no message that asks the agent to run a command, read an
// arbitrary file, return file contents, or change policy.
public static class BrowserExtensionProtocol
{
    public const int Version = 1;
    public const int MaxMessageBytes = 64 * 1024;
    public const int MaxFiles = 32;
    public const int MaxNameChars = 255;
    public const int MaxCandidatesPerFile = 4;
    public const int MaxPathChars = 1024;

    public static readonly IReadOnlyList<string> Mechanisms = new[] { "file_input", "drag_drop", "paste" };
    public static readonly IReadOnlyList<string> Outcomes = new[]
    {
        "withheld",          // decision block: the files were kept from the page (verified by the extension)
        "released",          // decision allow (or notify-warn): the files were handed to the page
        "user_proceeded",    // decision warn (confirm): the user chose to continue
        "user_cancelled",    // decision warn (confirm): the user cancelled; the files were kept from the page
        "superseded",        // a new selection replaced this one before a decision; nothing was handed over
        "release_failed",    // allowed, but the files could not be handed back to the page
        "withhold_failed",   // the files could not be kept from the page
    };
    public static readonly IReadOnlyList<string> FallbackReasons = new[] { "host_unavailable", "agent_unavailable", "decision_timeout" };
    public static readonly IReadOnlyList<string> FallbackOutcomes = new[] { "withheld", "released" };
    public static readonly IReadOnlyList<string> ErrorCodes = new[]
    {
        "invalid_message", "unsupported_version", "agent_unavailable", "busy", "rate_limited", "unknown_attempt", "internal_error",
    };

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 8,
        NumberHandling = JsonNumberHandling.Strict,
    };

    private static readonly Regex UuidRe = new("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", RegexOptions.CultureInvariant);
    private static readonly Regex OriginRe = new(@"^https?://[a-z0-9.\-\[\]:]{1,260}$", RegexOptions.CultureInvariant);
    private static readonly Regex VersionRe = new(@"^[0-9][0-9.]{0,31}$", RegexOptions.CultureInvariant);
    private static readonly Regex Sha256Re = new("^[0-9a-f]{64}$", RegexOptions.CultureInvariant);
    private static readonly Regex TokenRe = new("^[A-Za-z0-9_-]{16,128}$", RegexOptions.CultureInvariant);
    private static readonly Regex ExtensionOriginRe = new("^chrome-extension://[a-p]{32}/$", RegexOptions.CultureInvariant);

    // ------------------------------------------------------------- framing

    public static async Task WriteAsync(Stream stream, BxMessage message, CancellationToken ct)
    {
        var bytes = Encode(message);
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, bytes.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    public static byte[] Encode(BxMessage message)
    {
        var error = message.Validate();
        if (error is not null)
        {
            throw new BrowserExtensionProtocolException($"refusing to send an invalid {message.Type}: {error}");
        }
        var bytes = JsonSerializer.SerializeToUtf8Bytes(message, message.GetType(), JsonOptions);
        if (bytes.Length > MaxMessageBytes)
        {
            throw new BrowserExtensionProtocolException("message exceeds the maximum size");
        }
        return bytes;
    }

    // Null at end of stream. Throws BrowserExtensionProtocolException on an
    // oversized frame (the stream can't be resynchronized after that).
    public static async Task<byte[]?> ReadFrameAsync(Stream stream, CancellationToken ct)
    {
        var header = new byte[4];
        if (!await ReadExactlyOrEndAsync(stream, header, ct).ConfigureAwait(false))
        {
            return null;
        }
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxMessageBytes)
        {
            throw new BrowserExtensionProtocolException("frame length out of range");
        }
        var body = new byte[length];
        if (!await ReadExactlyOrEndAsync(stream, body, ct).ConfigureAwait(false))
        {
            throw new BrowserExtensionProtocolException("truncated frame");
        }
        return body;
    }

    private static async Task<bool> ReadExactlyOrEndAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read), ct).ConfigureAwait(false);
            if (n == 0)
            {
                if (read == 0) return false;
                throw new BrowserExtensionProtocolException("truncated frame");
            }
            read += n;
        }
        return true;
    }

    // ------------------------------------------------------------- parsing

    public enum Sender { Extension, Host, Agent }

    private static readonly Dictionary<string, Type> FromExtension = new(StringComparer.Ordinal)
    {
        ["hello"] = typeof(BxHello),
        ["evaluate"] = typeof(BxEvaluate),
        ["outcome"] = typeof(BxOutcome),
        ["fallback_report"] = typeof(BxFallbackReport),
        ["ping"] = typeof(BxPing),
        ["email_check"] = typeof(BxEmailCheck),
    };

    private static readonly Dictionary<string, Type> FromHost = new(FromExtension, StringComparer.Ordinal)
    {
        ["host_hello"] = typeof(BxHostHello),
    };

    private static readonly Dictionary<string, Type> FromAgent = new(StringComparer.Ordinal)
    {
        ["hello_ack"] = typeof(BxHelloAck),
        ["config"] = typeof(BxConfigMessage),
        ["decision"] = typeof(BxDecision),
        ["ack"] = typeof(BxAck),
        ["error"] = typeof(BxError),
        ["pong"] = typeof(BxPong),
        ["email_verdict"] = typeof(BxEmailVerdict),
    };

    // Parses and validates one message from `sender`. Throws
    // BrowserExtensionProtocolException with a fixed description (never the
    // message content) when it is not acceptable.
    public static BxMessage Parse(byte[] json, Sender sender)
    {
        if (json.Length > MaxMessageBytes) throw new BrowserExtensionProtocolException("message too large");
        string? type;
        int v;
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object
                || !doc.RootElement.TryGetProperty("type", out var t) || t.ValueKind != JsonValueKind.String
                || !doc.RootElement.TryGetProperty("v", out var ver) || ver.ValueKind != JsonValueKind.Number || !ver.TryGetInt32(out v))
            {
                throw new BrowserExtensionProtocolException("missing v or type");
            }
            type = t.GetString();
        }
        catch (JsonException)
        {
            throw new BrowserExtensionProtocolException("malformed JSON");
        }
        if (v != Version) throw new BrowserExtensionProtocolException("unsupported_version");

        var table = sender switch { Sender.Extension => FromExtension, Sender.Host => FromHost, _ => FromAgent };
        if (type is null || !table.TryGetValue(type, out var clr))
        {
            throw new BrowserExtensionProtocolException("unknown or wrong-direction message type");
        }
        BxMessage? message;
        try
        {
            message = (BxMessage?)JsonSerializer.Deserialize(json, clr, JsonOptions);
        }
        catch (JsonException)
        {
            throw new BrowserExtensionProtocolException($"invalid {type} fields");
        }
        if (message is null) throw new BrowserExtensionProtocolException("empty message");
        var error = message.Validate();
        if (error is not null) throw new BrowserExtensionProtocolException($"invalid {type}: {error}");
        if (sender == Sender.Extension && message is BxEvaluate { Candidates: not null })
        {
            throw new BrowserExtensionProtocolException("invalid evaluate: candidates can only be added by the native host");
        }
        return message;
    }

    // ------------------------------------------------------------ validators

    internal static bool IsUuid(string? s) => s is not null && UuidRe.IsMatch(s);
    internal static bool IsOrigin(string? s) => s is not null && OriginRe.IsMatch(s) && BrowserUploadDestination.NormalizeHost(s) is not null;
    internal static bool IsVersion(string? s) => s is not null && VersionRe.IsMatch(s);
    internal static bool IsTimestamp(string? s) => s is not null && s.Length <= 40 && DateTimeOffset.TryParse(s, out _);
    internal static bool IsToken(string? s) => s is not null && TokenRe.IsMatch(s);
    public static bool IsExtensionOrigin(string? s) => s is not null && ExtensionOriginRe.IsMatch(s);
    internal static bool IsSha256(string? s) => s is not null && Sha256Re.IsMatch(s);

    internal static bool IsFileName(string? s) =>
        s is { Length: > 0 and <= MaxNameChars } && s.IndexOfAny(new[] { '/', '\\', ':' }) < 0 && !s.Any(char.IsControl) && s != "." && s != "..";

    internal static bool IsShortText(string? s, int max) => s is null || (s.Length <= max && !s.Any(char.IsControl));
}

public sealed class BrowserExtensionProtocolException(string message) : Exception(message);

// ---------------------------------------------------------------- messages

public abstract record BxMessage
{
    [JsonPropertyOrder(-2)] public int V { get; init; } = BrowserExtensionProtocol.Version;
    [JsonPropertyOrder(-1)] public abstract string Type { get; init; }
    public abstract string? Validate();
}

public sealed record BxFile(string Name, long Size, long LastModified, string? Mime = null, string? Sha256 = null)
{
    public string? Validate()
    {
        if (!BrowserExtensionProtocol.IsFileName(Name)) return "file name";
        if (Size < 0 || Size > (1L << 53)) return "file size";
        if (LastModified < 0 || LastModified > 32503680000000) return "file last_modified";
        if (!BrowserExtensionProtocol.IsShortText(Mime, 100)) return "file mime";
        if (Sha256 is not null && !BrowserExtensionProtocol.IsSha256(Sha256)) return "file sha256";
        return null;
    }
}

public sealed record BxHello(string Browser, string BrowserVersion, string ExtensionVersion) : BxMessage
{
    public override string Type { get; init; } = "hello";
    public override string? Validate() =>
        Type != "hello" ? "type"
        : Browser is not ("chrome" or "edge") ? "browser"
        : !BrowserExtensionProtocol.IsVersion(BrowserVersion) ? "browser_version"
        : !BrowserExtensionProtocol.IsVersion(ExtensionVersion) ? "extension_version"
        : null;
}

// Sent by the native host to the agent once, before anything it relays.
public sealed record BxHostHello(string HostVersion, string ExtensionOrigin, string Browser, string BrowserVersion, string ExtensionVersion) : BxMessage
{
    public override string Type { get; init; } = "host_hello";
    public override string? Validate() =>
        Type != "host_hello" ? "type"
        : !BrowserExtensionProtocol.IsVersion(HostVersion) ? "host_version"
        : !BrowserExtensionProtocol.IsExtensionOrigin(ExtensionOrigin) ? "extension_origin"
        : new BxHello(Browser, BrowserVersion, ExtensionVersion).Validate();
}

public sealed record BxEvaluate(
    string Id, string Mechanism, string Frame, string? Origin, string? TopOrigin, List<BxFile> Files, string ObservedAt,
    List<List<string>>? Candidates = null) : BxMessage
{
    public override string Type { get; init; } = "evaluate";
    public override string? Validate()
    {
        if (Type != "evaluate") return "type";
        if (!BrowserExtensionProtocol.IsUuid(Id)) return "id";
        if (!BrowserExtensionProtocol.Mechanisms.Contains(Mechanism)) return "mechanism";
        if (Frame is not ("top" or "subframe")) return "frame";
        // null: an opaque origin (sandboxed frame) -- the destination is unknown.
        if (Origin is not null && !BrowserExtensionProtocol.IsOrigin(Origin)) return "origin";
        if (TopOrigin is not null && !BrowserExtensionProtocol.IsOrigin(TopOrigin)) return "top_origin";
        if (Files is null || Files.Count is 0 or > BrowserExtensionProtocol.MaxFiles) return "files";
        foreach (var f in Files) if (f.Validate() is { } e) return e;
        if (!BrowserExtensionProtocol.IsTimestamp(ObservedAt)) return "observed_at";
        if (Candidates is not null)
        {
            if (Candidates.Count != Files.Count) return "candidates";
            foreach (var list in Candidates)
            {
                if (list is null || list.Count > BrowserExtensionProtocol.MaxCandidatesPerFile) return "candidates";
                if (list.Any(p => p is null || p.Length > BrowserExtensionProtocol.MaxPathChars || p.Any(char.IsControl))) return "candidates";
            }
        }
        return null;
    }
}

public sealed record BxOutcome(string Id, string? Token, string Outcome, string? Detail, string At) : BxMessage
{
    public override string Type { get; init; } = "outcome";
    public override string? Validate() =>
        Type != "outcome" ? "type"
        : !BrowserExtensionProtocol.IsUuid(Id) ? "id"
        : Token is not null && !BrowserExtensionProtocol.IsToken(Token) ? "token"
        : !BrowserExtensionProtocol.Outcomes.Contains(Outcome) ? "outcome"
        : !BrowserExtensionProtocol.IsShortText(Detail, 200) ? "detail"
        : !BrowserExtensionProtocol.IsTimestamp(At) ? "at"
        : null;
}

// An attempt the extension had to settle without a decision (host or agent
// unavailable, or the decision did not arrive in time), reported later.
public sealed record BxFallbackReport(
    string Id, string Mechanism, string Frame, string? Origin, string? TopOrigin, List<BxFile> Files, string ObservedAt,
    string Reason, string FallbackMode, string Outcome, string At) : BxMessage
{
    public override string Type { get; init; } = "fallback_report";
    public override string? Validate()
    {
        if (Type != "fallback_report") return "type";
        var e = new BxEvaluate(Id, Mechanism, Frame, Origin, TopOrigin, Files, ObservedAt).Validate();
        if (e is not null) return e;
        if (!BrowserExtensionProtocol.FallbackReasons.Contains(Reason)) return "reason";
        if (FallbackMode is not (BrowserUploadFallbackModes.FailOpen or BrowserUploadFallbackModes.FailClosed)) return "fallback_mode";
        if (!BrowserExtensionProtocol.FallbackOutcomes.Contains(Outcome)) return "outcome";
        // A fallback follows the mode: fail_closed withholds, fail_open releases.
        if ((FallbackMode == BrowserUploadFallbackModes.FailClosed) != (Outcome == "withheld")) return "outcome does not match fallback_mode";
        return BrowserExtensionProtocol.IsTimestamp(At) ? null : "at";
    }
}

public sealed record BxPing : BxMessage
{
    public override string Type { get; init; } = "ping";
    public override string? Validate() => Type == "ping" ? null : "type";
}

public sealed record BxConfig(bool PolicyActive, string Enforcement, string FallbackMode, int DecisionTimeoutMs, string WarnMode, string? PolicyVersion)
{
    public string? Validate() =>
        Enforcement is not (BrowserUploadEnforcementModes.Off or BrowserUploadEnforcementModes.Extension) ? "enforcement"
        : FallbackMode is not (BrowserUploadFallbackModes.FailOpen or BrowserUploadFallbackModes.FailClosed) ? "fallback_mode"
        : DecisionTimeoutMs is < 1000 or > 60000 ? "decision_timeout_ms"
        : WarnMode is not ("confirm" or "notify") ? "warn_mode"
        : !BrowserExtensionProtocol.IsShortText(PolicyVersion, 64) ? "policy_version"
        : null;

    public static BxConfig From(BrowserUploadPolicySnapshot s) => new(
        s.Active, s.Active ? s.Settings.Enforcement : BrowserUploadEnforcementModes.Off, s.Settings.FallbackMode,
        s.Settings.DecisionTimeoutMs, s.Settings.WarnMode, s.PolicyVersion);
}

public sealed record BxHelloAck(int ProtocolVersion, string HostVersion, string Agent, BxConfig? Config) : BxMessage
{
    public override string Type { get; init; } = "hello_ack";
    public override string? Validate() =>
        Type != "hello_ack" ? "type"
        : Agent is not ("connected" or "unavailable") ? "agent"
        : (Agent == "connected") != (Config is not null) ? "config"
        : Config?.Validate();
}

public sealed record BxConfigMessage(BxConfig Config) : BxMessage
{
    public override string Type { get; init; } = "config";
    public override string? Validate() => Type != "config" ? "type" : Config is null ? "config" : Config.Validate();
}

public sealed record BxPiiCount(string Type, int Count);

public sealed record BxDecisionFile(string Name, string Decision, string Classification, string ScanStatus, string FileIdentity, List<BxPiiCount> Pii);

public sealed record BxDecision(
    string Id, string Decision, string EffectiveAction, List<string> Reasons, string Message, int RiskScore, string? PolicyVersion,
    string DecidedAt, string ExpiresAt, string Token, List<BxDecisionFile> Files) : BxMessage
{
    public override string Type { get; init; } = "decision";
    public override string? Validate() =>
        Type != "decision" ? "type"
        : !BrowserExtensionProtocol.IsUuid(Id) ? "id"
        : Decision is not ("allow" or "warn" or "block") ? "decision"
        : EffectiveAction is not ("allow" or "warn" or "block" or "monitor") ? "effective_action"
        : Reasons is null || Reasons.Count > 8 ? "reasons"
        : !BrowserExtensionProtocol.IsShortText(Message, 300) ? "message"
        : RiskScore is < 0 or > 100 ? "risk_score"
        : !BrowserExtensionProtocol.IsToken(Token) ? "token"
        : Files is null || Files.Count > BrowserExtensionProtocol.MaxFiles ? "files"
        : null;
}

public sealed record BxAck(string Id, string Status) : BxMessage
{
    public override string Type { get; init; } = "ack";
    public override string? Validate() => Type == "ack" && BrowserExtensionProtocol.IsUuid(Id) && Status is "recorded" ? null : "ack";
}

public sealed record BxError(string? Id, string Code, string Message) : BxMessage
{
    public override string Type { get; init; } = "error";
    public override string? Validate() =>
        Type != "error" ? "type"
        : Id is not null && !BrowserExtensionProtocol.IsUuid(Id) ? "id"
        : !BrowserExtensionProtocol.ErrorCodes.Contains(Code) ? "code"
        : !BrowserExtensionProtocol.IsShortText(Message, 200) ? "message"
        : null;
}

// Webmail pre-send check (Gmail in the browser): the extension holds the
// Send click and asks the agent whether this message may go. Only what the
// email DLP policy judges is sent: recipient addresses, subject and body
// text (truncated by the extension to MaxEmailBodyChars), and the number of
// attachments (attachments themselves are checked as uploads when attached).
public sealed record BxEmailCheck(string Id, string Origin, List<string> Recipients, string Subject, string Body, int AttachmentCount, string ObservedAt) : BxMessage
{
    public const int MaxRecipients = 100;
    public const int MaxAddressChars = 320;
    public const int MaxSubjectChars = 998;
    public const int MaxEmailBodyChars = 40000;

    public override string Type { get; init; } = "email_check";
    public override string? Validate() =>
        Type != "email_check" ? "type"
        : !BrowserExtensionProtocol.IsUuid(Id) ? "id"
        : !BrowserExtensionProtocol.IsOrigin(Origin) ? "origin"
        : Recipients is null || Recipients.Count > MaxRecipients
          || Recipients.Any(a => a is null || a.Length is 0 or > MaxAddressChars || a.Any(char.IsControl)) ? "recipients"
        : Subject is null || Subject.Length > MaxSubjectChars || Subject.Any(char.IsControl) ? "subject"
        // body text: line breaks and tabs are fine, other control characters are not
        : Body is null || Body.Length > MaxEmailBodyChars || Body.Any(c => char.IsControl(c) && c is not ('\n' or '\r' or '\t')) ? "body"
        : AttachmentCount is < 0 or > 1000 ? "attachment_count"
        : !BrowserExtensionProtocol.IsTimestamp(ObservedAt) ? "observed_at"
        : null;
}

// allow: send it. block: hold it; Message says why, Types names what was found.
public sealed record BxEmailVerdict(string Id, string Decision, string Message, List<string> Types) : BxMessage
{
    public override string Type { get; init; } = "email_verdict";
    public override string? Validate() =>
        Type != "email_verdict" ? "type"
        : !BrowserExtensionProtocol.IsUuid(Id) ? "id"
        : Decision is not ("allow" or "block") ? "decision"
        : !BrowserExtensionProtocol.IsShortText(Message, 300) ? "message"
        : Types is null || Types.Count > 8 || Types.Any(t => t is null || t.Length is 0 or > 40 || t.Any(char.IsControl)) ? "types"
        : null;
}

public sealed record BxPong(string AgentStatus) : BxMessage
{
    public override string Type { get; init; } = "pong";
    public override string? Validate() => Type == "pong" && AgentStatus is "connected" or "unavailable" ? null : "pong";
}
