using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// One Bluetooth device event (POST /api/agents/bluetooth-events, migration
// 0040). The Bluetooth address never leaves the endpoint: device_key is a
// hash of it and address_suffix holds its last two bytes. No pairing keys,
// link keys or PINs are read or sent.
public record BluetoothDeviceEventItem(
    [property: JsonPropertyName("event_id")] string EventId,
    // discovered | paired | removed | connected | disconnected |
    // metadata_updated | policy_applied
    [property: JsonPropertyName("event_type")] string EventType,
    [property: JsonPropertyName("device_key")] string DeviceKey,
    [property: JsonPropertyName("occurred_at")] string OccurredAt,
    // Detected by comparing with the saved inventory when the agent started
    // (it happened while the agent was not running).
    [property: JsonPropertyName("reconciled")] bool Reconciled,
    // A paired event for a device this endpoint had seen before (reappeared).
    [property: JsonPropertyName("seen_before")] bool SeenBefore,
    [property: JsonPropertyName("device")] BluetoothDeviceMeta Device,
    [property: JsonPropertyName("previous_state")] BluetoothStateMeta? PreviousState,
    [property: JsonPropertyName("decision")] string Decision,
    [property: JsonPropertyName("decision_reason")] string DecisionReason,
    [property: JsonPropertyName("matched_rule")] string? MatchedRule,
    [property: JsonPropertyName("would_block")] bool WouldBlock,
    [property: JsonPropertyName("policy_source")] string PolicySource,
    [property: JsonPropertyName("policy_hash")] string? PolicyHash,
    [property: JsonPropertyName("policy_id")] string? PolicyId,
    // none | post_pairing_remediation -- never pre-pairing prevention.
    [property: JsonPropertyName("enforcement_stage")] string EnforcementStage,
    [property: JsonPropertyName("remediation_action")] string RemediationAction,
    [property: JsonPropertyName("enforcement_status")] string EnforcementStatus,
    [property: JsonPropertyName("enforcement_detail")] string? EnforcementDetail,
    [property: JsonPropertyName("risk_score")] int RiskScore,
    [property: JsonPropertyName("risk_band")] string RiskBand,
    [property: JsonPropertyName("risk_factors")] List<BluetoothRiskFactorItem> RiskFactors,
    [property: JsonPropertyName("alert")] bool Alert)
{
    // Decision provenance (manager migration 0060; docs/CENTRAL_POLICY_EVALUATOR.md).
    // Only sent when the manager supplied a policy version.
    [JsonPropertyName("policy_version"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? PolicyVersion { get; init; }
    [JsonPropertyName("policy_content_hash"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? PolicyContentHash { get; init; }
    [JsonPropertyName("policy_decision_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? PolicyDecisionId { get; init; }
}

public record BluetoothDeviceMeta(
    [property: JsonPropertyName("identity_status")] string IdentityStatus,
    [property: JsonPropertyName("address_suffix")] string? AddressSuffix,
    [property: JsonPropertyName("transport")] string Transport,
    [property: JsonPropertyName("name")] string? Name,
    [property: JsonPropertyName("vendor_id")] string? VendorId,
    [property: JsonPropertyName("vendor_id_source")] string? VendorIdSource,
    [property: JsonPropertyName("product_id")] string? ProductId,
    [property: JsonPropertyName("manufacturer")] string Manufacturer,
    [property: JsonPropertyName("class_of_device")] string? ClassOfDevice,
    [property: JsonPropertyName("categories")] List<string> Categories,
    [property: JsonPropertyName("capabilities")] List<BluetoothCapabilityItem> Capabilities,
    [property: JsonPropertyName("service_uuids")] List<string> ServiceUuids,
    [property: JsonPropertyName("paired")] string Paired,
    [property: JsonPropertyName("connected")] string Connected,
    [property: JsonPropertyName("protected")] bool Protected,
    [property: JsonPropertyName("first_seen_at")] string FirstSeenAt,
    [property: JsonPropertyName("last_seen_at")] string LastSeenAt,
    [property: JsonPropertyName("last_changed_at")] string LastChangedAt,
    [property: JsonPropertyName("metadata_sources")] List<string> MetadataSources,
    [property: JsonPropertyName("metadata_status")] string MetadataStatus,
    [property: JsonPropertyName("metadata_errors")] List<string> MetadataErrors);

public record BluetoothStateMeta(
    [property: JsonPropertyName("paired")] string Paired,
    [property: JsonPropertyName("connected")] string Connected,
    [property: JsonPropertyName("categories")] List<string> Categories);

public record BluetoothCapabilityItem(
    [property: JsonPropertyName("category")] string Category,
    // class_of_device | service:<short uuid> | gatt:<short uuid>
    [property: JsonPropertyName("evidence")] string Evidence);

public record BluetoothRiskFactorItem(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("points")] int Points,
    [property: JsonPropertyName("description")] string Description);

public record BluetoothEventBatchRequest(
    [property: JsonPropertyName("events")] List<BluetoothDeviceEventItem> Events);

public record BluetoothEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);
