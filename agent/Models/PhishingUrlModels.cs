using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// How a URL was flagged -- see PhishingUrlReputationChecker. Serialized as
// lowercase text, same "plain string over enum-in-Postgres" convention as
// BrowserUploadConfidence/file_events.event_type, so the manager side is a
// plain check constraint (see migration 0025) rather than a Postgres enum.
[JsonConverter(typeof(PhishingUrlMatchTypeJsonConverter))]
public enum PhishingUrlMatchType
{
    Blocklist,
    Typosquat,
    // No rule matched; the local classifier's score crossed the model's
    // high-precision ML-only threshold (manager migration 0035).
    Ml,
    // An email the CEAS-trained email classifier scored above its threshold,
    // with at least one concrete phishing indicator (migration 0036).
    EmailModel,
    // No rule matched and the classifier is unsure: at least 0.5 but below the
    // ML-only threshold. A warning, not a detection: recorded at low risk, no
    // incident (migration 0089).
    MlSuspicious,
}

public sealed class PhishingUrlMatchTypeJsonConverter : JsonConverter<PhishingUrlMatchType>
{
    public override PhishingUrlMatchType Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.GetString()?.ToLowerInvariant() switch
        {
            "blocklist" => PhishingUrlMatchType.Blocklist,
            "typosquat" => PhishingUrlMatchType.Typosquat,
            "ml" => PhishingUrlMatchType.Ml,
            "email_model" => PhishingUrlMatchType.EmailModel,
            "ml_suspicious" => PhishingUrlMatchType.MlSuspicious,
            var other => throw new JsonException($"Unrecognized PhishingUrlMatchType value: '{other}'."),
        };

    public override void Write(Utf8JsonWriter writer, PhishingUrlMatchType value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value switch
        {
            PhishingUrlMatchType.Blocklist => "blocklist",
            PhishingUrlMatchType.Typosquat => "typosquat",
            PhishingUrlMatchType.Ml => "ml",
            PhishingUrlMatchType.EmailModel => "email_model",
            PhishingUrlMatchType.MlSuspicious => "ml_suspicious",
            _ => throw new JsonException($"Unrecognized PhishingUrlMatchType value: '{value}'."),
        });
}

// One flagged-URL detection event, as both queued locally (see
// PhishingUrlEventQueue, %ProgramData%\EndpointDLP\phishing-url-events-
// queue.jsonl) and sent to the manager. Unlike BrowserUploadEventItem,
// every row here already passed a positive reputation/heuristic check
// client-side (see PhishingUrlDetector); the one lower tier is
// ml_suspicious, a low-risk warning that raises no incident. This is
// detection/logging only and is never used to block navigation -- see the
// root README's phishing-detection section before treating a match here
// as a confirmed-malicious verdict rather than a heuristic/blocklist hit.
public record PhishingUrlEventItem(
    // Redacted (ParsedUrl.RedactedForStorage): query values, fragment and
    // credentials are never sent.
    // Email events: the strongest URL in the message (redacted), or null.
    [property: JsonPropertyName("url")] string? Url,
    // Browser: the URL's host. Email: the flagged URL's host, else the
    // sender's domain.
    [property: JsonPropertyName("host")] string Host,
    // Browser events only (null for source "email").
    [property: JsonPropertyName("browser_process_name")] string? BrowserProcessName,
    [property: JsonPropertyName("browser_process_id")] int? BrowserProcessId,
    [property: JsonPropertyName("match_type")] PhishingUrlMatchType MatchType,
    // Populated only for MatchType.Blocklist -- which feed produced the
    // hit (currently always "urlhaus"; kept as a field rather than a fixed
    // string so a second feed source can be added later without a wire
    // format change).
    [property: JsonPropertyName("blocklist_source")] string? BlocklistSource,
    // Populated only for MatchType.Typosquat -- which known brand domain
    // TyposquatHeuristic matched this host against.
    [property: JsonPropertyName("matched_brand")] string? MatchedBrand,
    [property: JsonPropertyName("notes")] string Notes,
    [property: JsonPropertyName("occurred_at")] string OccurredAt,
    // --- PhishingAnalyzer output (manager migration 0035). Trailing and
    // optional so events queued by an older agent still deserialize. ---
    // 0-1: how sure the agent is this URL is phishing.
    [property: JsonPropertyName("confidence")] double? Confidence = null,
    // 0-100 and its band (low/medium/high/critical): how dangerous it is.
    [property: JsonPropertyName("risk_score")] int? RiskScore = null,
    [property: JsonPropertyName("risk_band")] string? RiskBand = null,
    // Classifier probability; null when the model is disabled/unavailable.
    [property: JsonPropertyName("ml_score")] double? MlScore = null,
    [property: JsonPropertyName("model_version")] string? ModelVersion = null,
    [property: JsonPropertyName("feature_version")] string? FeatureVersion = null,
    // Why: indicator codes, weights and short details -- never the URL.
    [property: JsonPropertyName("evidence")] List<EndpointDlp.Agent.Services.PhishingEvidence>? Evidence = null,
    // The detect_phishing_url policy that enabled detection (its
    // min_alert_risk is applied by the manager's incident trigger).
    [property: JsonPropertyName("policy_id")] string? PolicyId = null,
    // Idempotency key: a re-sent batch never creates a second row/incident.
    [property: JsonPropertyName("event_id")] string? EventId = null,
    // --- Email phishing (migration 0036). Null/absent for browser events. ---
    // "browser" (default when absent) or "email".
    [property: JsonPropertyName("source")] string? Source = null,
    [property: JsonPropertyName("email_sender_domain")] string? EmailSenderDomain = null,
    // Subject with addresses, URLs and digit runs masked (never the body).
    [property: JsonPropertyName("email_subject")] string? EmailSubject = null,
    // SHA-256 of the Message-ID (else of the message bytes): correlation and
    // de-duplication without storing the identifier itself.
    [property: JsonPropertyName("email_message_hash")] string? EmailMessageHash = null,
    [property: JsonPropertyName("email_model_score")] double? EmailModelScore = null,
    [property: JsonPropertyName("email_model_version")] string? EmailModelVersion = null,
    [property: JsonPropertyName("email_url_count")] int? EmailUrlCount = null,
    // Static metadata only: never attachment contents.
    [property: JsonPropertyName("email_attachments")] List<EmailAttachmentMetadata>? EmailAttachments = null,
    // User attribution (manager migration 0058) for browser URL events: the
    // owner of the browser process's token (process_token) or unresolved.
    // Never set on email events. Omitted when null (older managers).
    [property: JsonPropertyName("user_attribution"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? UserAttribution = null,
    [property: JsonPropertyName("user_name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? UserName = null,
    [property: JsonPropertyName("user_sid"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? UserSid = null,
    [property: JsonPropertyName("windows_session_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? WindowsSessionId = null);

public record EmailAttachmentMetadata(
    [property: JsonPropertyName("file_name")] string FileName,
    [property: JsonPropertyName("extension")] string Extension,
    [property: JsonPropertyName("size")] long Size,
    [property: JsonPropertyName("mime_type")] string MimeType,
    [property: JsonPropertyName("dangerous")] bool Dangerous);

public record PhishingUrlEventBatchRequest(
    [property: JsonPropertyName("events")] List<PhishingUrlEventItem> Events);

public record PhishingUrlEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);
