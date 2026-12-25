using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// Outbound email DLP (email_dlp policy, manager migration 0074): what is
// uploaded to POST /api/agents/email-dlp-events. Metadata only -- domains,
// finding types and counts with the detector's masked sample, the decision
// and the message hash. There is no field for a subject, an address or any
// message content, and the manager refuses unknown fields.
public sealed record EmailDlpFinding(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("count")] int Count,
    [property: JsonPropertyName("sample")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Sample);

public sealed record EmailDlpEventItem
{
    [JsonPropertyName("event_id")] public required string EventId { get; init; }
    [JsonPropertyName("occurred_at")] public required string OccurredAt { get; init; }
    // EmailDlpDecisions
    [JsonPropertyName("decision")] public required string Decision { get; init; }
    // untrusted_recipient | trusted_recipients
    [JsonPropertyName("decision_reason")] public required string DecisionReason { get; init; }
    [JsonPropertyName("sender_domain")] public string? SenderDomain { get; init; }
    [JsonPropertyName("recipient_count")] public required int RecipientCount { get; init; }
    [JsonPropertyName("recipient_domains")] public required List<string> RecipientDomains { get; init; }
    [JsonPropertyName("untrusted_domains")] public required List<string> UntrustedDomains { get; init; }
    [JsonPropertyName("findings")] public required List<EmailDlpFinding> Findings { get; init; }
    [JsonPropertyName("attachment_count")] public int AttachmentCount { get; init; }
    [JsonPropertyName("message_hash")] public required string MessageHash { get; init; }
    // The file name in the quarantine folder; quarantined only.
    [JsonPropertyName("quarantine_id")] public string? QuarantineId { get; init; }
    [JsonPropertyName("sender_notified")] public bool SenderNotified { get; init; }
    [JsonPropertyName("policy_id")] public string? PolicyId { get; init; }
    // EmailDlpChannels; omitted for the pickup folder so older managers accept it.
    [JsonPropertyName("channel")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Channel { get; init; }
    // User attribution (manager migration 0090), Gmail checks only: the
    // account of the browser's native-messaging host process (process_token)
    // or unresolved. Omitted when null (older managers).
    [JsonPropertyName("user_attribution"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? UserAttribution { get; init; }
    [JsonPropertyName("user_name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? UserName { get; init; }
    [JsonPropertyName("user_sid"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? UserSid { get; init; }
    [JsonPropertyName("windows_session_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? WindowsSessionId { get; init; }
}

public record EmailDlpEventBatchRequest([property: JsonPropertyName("events")] List<EmailDlpEventItem> Events);

public record EmailDlpEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);

// Settings of an email_dlp policy (all optional; defaults in
// EmailDlpSettings.From). incident_severity is applied by the manager.
public record EmailDlpConfig(
    // quarantine (default) | alert
    [property: JsonPropertyName("action")] string? Action = null,
    [property: JsonPropertyName("trusted_domains")] List<string>? TrustedDomains = null,
    [property: JsonPropertyName("internal_domains")] List<string>? InternalDomains = null,
    // Clean messages to a domain before it counts as trusted; 0 = never learn.
    [property: JsonPropertyName("learn_trusted_after")] int? LearnTrustedAfter = null,
    [property: JsonPropertyName("notify_sender")] bool? NotifySender = null,
    [property: JsonPropertyName("detection_types")] List<string>? DetectionTypes = null,
    [property: JsonPropertyName("min_confidence")] double? MinConfidence = null);
