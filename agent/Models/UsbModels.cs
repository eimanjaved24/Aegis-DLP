using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// One USB device lifecycle event (POST /api/agents/usb-events, migration
// 0039). Identifiers are privacy-preserving: the Windows instance path never
// leaves the endpoint (device_key is a hash of it), and a device-reported
// serial is sent only as a hash plus its last characters.
public record UsbDeviceEventItem(
    [property: JsonPropertyName("event_id")] string EventId,
    // discovered (present when monitoring started) | connected | removed |
    // metadata_updated | policy_applied (decision/enforcement changed)
    [property: JsonPropertyName("event_type")] string EventType,
    [property: JsonPropertyName("device_key")] string DeviceKey,
    [property: JsonPropertyName("connection_id")] string ConnectionId,
    [property: JsonPropertyName("occurred_at")] string OccurredAt,
    [property: JsonPropertyName("device")] UsbDeviceMeta Device,
    [property: JsonPropertyName("decision")] string Decision,
    [property: JsonPropertyName("decision_reason")] string DecisionReason,
    [property: JsonPropertyName("matched_rule")] string? MatchedRule,
    [property: JsonPropertyName("would_block")] bool WouldBlock,
    [property: JsonPropertyName("policy_source")] string PolicySource,
    [property: JsonPropertyName("policy_hash")] string? PolicyHash,
    [property: JsonPropertyName("policy_id")] string? PolicyId,
    [property: JsonPropertyName("enforcement_status")] string EnforcementStatus,
    [property: JsonPropertyName("enforcement_detail")] string? EnforcementDetail,
    [property: JsonPropertyName("enforcement_scope")] string EnforcementScope,
    [property: JsonPropertyName("mount_prevention")] string MountPrevention,
    [property: JsonPropertyName("charging_status")] string ChargingStatus)
{
    // User attribution (manager migration 0058), only while
    // monitor_user_activity is on: console_session (the active, unlocked
    // console user -- an inference, labelled as such on the manager) |
    // no_console_user | console_locked | unavailable. Omitted when null.
    [JsonPropertyName("user_attribution"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? UserAttribution { get; init; }
    [JsonPropertyName("attributed_user_name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? AttributedUserName { get; init; }
    [JsonPropertyName("attributed_user_sid"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? AttributedUserSid { get; init; }
    [JsonPropertyName("attributed_session_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? AttributedSessionId { get; init; }

    // Decision provenance (manager migration 0060; docs/CENTRAL_POLICY_EVALUATOR.md):
    // the version and content hash of the policy the decision was made under
    // and the evaluator's decision id. Only sent when the manager supplied a
    // policy version (so never to a manager that would reject the fields).
    [JsonPropertyName("policy_version"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? PolicyVersion { get; init; }
    [JsonPropertyName("policy_content_hash"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? PolicyContentHash { get; init; }
    [JsonPropertyName("policy_decision_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? PolicyDecisionId { get; init; }
}

public record UsbDeviceMeta(
    [property: JsonPropertyName("vendor_id")] string? VendorId,
    [property: JsonPropertyName("product_id")] string? ProductId,
    [property: JsonPropertyName("revision")] string? Revision,
    [property: JsonPropertyName("serial_status")] string SerialStatus,
    [property: JsonPropertyName("serial_hash")] string? SerialHash,
    [property: JsonPropertyName("serial_suffix")] string? SerialSuffix,
    [property: JsonPropertyName("device_class")] string DeviceClass,
    [property: JsonPropertyName("classes")] List<string> Classes,
    [property: JsonPropertyName("interfaces")] List<UsbInterfaceMeta> Interfaces,
    [property: JsonPropertyName("is_composite")] bool IsComposite,
    [property: JsonPropertyName("is_hub")] bool IsHub,
    [property: JsonPropertyName("parent_device_key")] string? ParentDeviceKey,
    [property: JsonPropertyName("friendly_name")] string? FriendlyName,
    [property: JsonPropertyName("manufacturer")] string? Manufacturer,
    [property: JsonPropertyName("service")] string? Service,
    [property: JsonPropertyName("setup_class")] string? SetupClass,
    [property: JsonPropertyName("storage_driver")] string? StorageDriver,
    [property: JsonPropertyName("is_system_disk")] bool IsSystemDisk,
    [property: JsonPropertyName("essential")] bool Essential,
    [property: JsonPropertyName("essential_reasons")] List<string> EssentialReasons,
    [property: JsonPropertyName("problem_code")] int ProblemCode,
    [property: JsonPropertyName("metadata_source")] string MetadataSource,
    [property: JsonPropertyName("descriptor_access")] string DescriptorAccess,
    [property: JsonPropertyName("metadata_status")] string MetadataStatus,
    [property: JsonPropertyName("metadata_errors")] List<string> MetadataErrors);

public record UsbInterfaceMeta(
    [property: JsonPropertyName("number")] int? Number,
    [property: JsonPropertyName("class")] string Class,
    [property: JsonPropertyName("class_code")] string? ClassCode,
    [property: JsonPropertyName("subclass_code")] string? SubclassCode,
    [property: JsonPropertyName("protocol_code")] string? ProtocolCode,
    [property: JsonPropertyName("service")] string? Service,
    [property: JsonPropertyName("essential")] bool Essential);

public record UsbEventBatchRequest(
    [property: JsonPropertyName("events")] List<UsbDeviceEventItem> Events);

public record UsbEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);
