using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// Network monitoring, Phase 1 (manager migration 0043): metadata about
// connections and DNS lookups -- never packet contents. See
// Services/NetworkMonitoring.cs and docs/network-monitoring.md.
//
// Null means "not observed / not available", never a guess: a UDP endpoint
// without a connected peer has no remote address; a process Windows won't
// describe has no name.
public record NetworkEventItem
{
    [JsonPropertyName("event_id")] public required string EventId { get; init; }
    [JsonPropertyName("schema_version")] public int SchemaVersion { get; init; } = 1;
    // connection_observed | connection_state_changed | connection_closed |
    // udp_endpoint_observed | udp_endpoint_closed | dns_query
    [JsonPropertyName("event_type")] public required string EventType { get; init; }
    // connection_table | etw_kernel_network | etw_dns_client
    [JsonPropertyName("source_type")] public required string SourceType { get; init; }
    [JsonPropertyName("observed_at")] public required string ObservedAt { get; init; }

    [JsonPropertyName("connection_key"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? ConnectionKey { get; init; }
    [JsonPropertyName("protocol"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Protocol { get; init; }
    [JsonPropertyName("address_family"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? AddressFamily { get; init; }
    [JsonPropertyName("local_ip"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? LocalIp { get; init; }
    [JsonPropertyName("local_port"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? LocalPort { get; init; }
    [JsonPropertyName("local_scope"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? LocalScope { get; init; }
    [JsonPropertyName("remote_ip"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? RemoteIp { get; init; }
    [JsonPropertyName("remote_port"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? RemotePort { get; init; }
    [JsonPropertyName("remote_scope"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? RemoteScope { get; init; }
    // Domain the remote address was resolved from, when a DNS response seen
    // by this agent returned it (derived, never guessed).
    [JsonPropertyName("remote_domain"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? RemoteDomain { get; init; }
    [JsonPropertyName("tcp_state"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? TcpState { get; init; }
    [JsonPropertyName("previous_state"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? PreviousState { get; init; }
    // outbound | inbound | listen | unknown (derived; see NetworkTracker)
    [JsonPropertyName("direction"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Direction { get; init; }
    // closed events only: observed (an ETW close event) | inferred (missing
    // from consecutive snapshots -- no exact close time exists)
    [JsonPropertyName("closed_basis"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? ClosedBasis { get; init; }
    // Seen in the first snapshot after the collector started (it existed
    // before monitoring began; not a new connection).
    [JsonPropertyName("baseline"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public bool? Baseline { get; init; }
    [JsonPropertyName("first_seen_at"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? FirstSeenAt { get; init; }
    [JsonPropertyName("last_seen_at"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? LastSeenAt { get; init; }
    [JsonPropertyName("observation_count"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? ObservationCount { get; init; }
    [JsonPropertyName("sources"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public List<string>? Sources { get; init; }

    [JsonPropertyName("process_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? ProcessId { get; init; }
    [JsonPropertyName("process_name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? ProcessName { get; init; }
    [JsonPropertyName("process_path"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? ProcessPath { get; init; }
    [JsonPropertyName("process_start_time"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? ProcessStartTime { get; init; }
    // resolved | exited | access_denied | system | not_reported | unknown
    [JsonPropertyName("process_status")] public required string ProcessStatus { get; init; }

    [JsonPropertyName("dns_query_name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? DnsQueryName { get; init; }
    [JsonPropertyName("dns_query_type"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? DnsQueryType { get; init; }
    [JsonPropertyName("dns_status"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? DnsStatus { get; init; }
    [JsonPropertyName("dns_response_addresses"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public List<string>? DnsResponseAddresses { get; init; }

    // high: the tuple and state come from the OS connection table or a
    // kernel event; medium: attribution from an ETW header PID or DNS client
    [JsonPropertyName("telemetry_confidence")] public required string TelemetryConfidence { get; init; }

    [JsonPropertyName("policy_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? PolicyId { get; init; }
    [JsonPropertyName("policy_version"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? PolicyVersion { get; init; }
    // allow | alert -- Phase 1 never blocks network traffic.
    [JsonPropertyName("policy_decision")] public required string PolicyDecision { get; init; }
    [JsonPropertyName("detections")] public required List<NetworkDetection> Detections { get; init; }
    [JsonPropertyName("risk_score")] public required int RiskScore { get; init; }
    [JsonPropertyName("risk_band")] public required string RiskBand { get; init; }
    [JsonPropertyName("risk_factors")] public required List<NetworkRiskFactor> RiskFactors { get; init; }
    [JsonPropertyName("alert")] public required bool Alert { get; init; }

    // ---- schema_version 2 (network module completion, migration 0057) ----
    // Absent on version 1 events; the manager refuses them on version 1.
    // Null always means "not known / not measured" -- never zero.

    // Windows account of the owning process (DOMAIN\user) and how it was found:
    // resolved | access_denied | unknown | not_available.
    [JsonPropertyName("process_user"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? ProcessUser { get; init; }
    [JsonPropertyName("process_user_status"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? ProcessUserStatus { get; init; }

    // Domain attribution evidence (see DomainAttribution).
    [JsonPropertyName("remote_domain_basis"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? RemoteDomainBasis { get; init; }
    [JsonPropertyName("remote_domain_confidence"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? RemoteDomainConfidence { get; init; }
    [JsonPropertyName("remote_domain_candidates"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? RemoteDomainCandidates { get; init; }
    [JsonPropertyName("remote_domain_observed_at"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? RemoteDomainObservedAt { get; init; }

    // Application protocol: inferred from the port (never from payload).
    [JsonPropertyName("app_protocol"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? AppProtocol { get; init; }
    [JsonPropertyName("app_protocol_basis"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? AppProtocolBasis { get; init; }
    [JsonPropertyName("app_protocol_confidence"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? AppProtocolConfidence { get; init; }
    // not_collected (HTTPS / QUIC: Windows exposes no TLS SNI, version, ALPN or
    // certificate without packet capture or interception) | not_applicable.
    [JsonPropertyName("tls_status"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? TlsStatus { get; init; }

    // Closed TCP events: whether the connection was ever seen established.
    [JsonPropertyName("established_seen"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public bool? EstablishedSeen { get; init; }

    // Traffic volume (TCP extended statistics). flow_status: measured |
    // not_collected | access_denied | unavailable | unsupported (UDP).
    [JsonPropertyName("flow_status"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? FlowStatus { get; init; }
    [JsonPropertyName("flow_source"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? FlowSource { get; init; }
    [JsonPropertyName("flow_counted_since"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? FlowCountedSince { get; init; }
    // since_first_observation | partial
    [JsonPropertyName("flow_coverage"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? FlowCoverage { get; init; }
    // sample | last_sample (a closed connection's counters as last read)
    [JsonPropertyName("flow_basis"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? FlowBasis { get; init; }
    [JsonPropertyName("bytes_sent"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public long? BytesSent { get; init; }
    [JsonPropertyName("bytes_received"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public long? BytesReceived { get; init; }
    [JsonPropertyName("segments_sent"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public long? SegmentsSent { get; init; }
    [JsonPropertyName("segments_received"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public long? SegmentsReceived { get; init; }
    // Since the previous delivered event of this connection (summed per day by the manager).
    [JsonPropertyName("bytes_sent_delta"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public long? BytesSentDelta { get; init; }
    [JsonPropertyName("bytes_received_delta"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public long? BytesReceivedDelta { get; init; }
    [JsonPropertyName("flow_resets"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? FlowResets { get; init; }
}

public record NetworkDetection(
    [property: JsonPropertyName("rule_id")] string RuleId,
    [property: JsonPropertyName("severity")] string Severity,
    [property: JsonPropertyName("reason")] string Reason,
    [property: JsonPropertyName("evidence")] string Evidence);

public record NetworkRiskFactor(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("points")] int Points,
    [property: JsonPropertyName("description")] string Description);

public record NetworkEventBatchRequest([property: JsonPropertyName("events")] List<NetworkEventItem> Events);

public record NetworkEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);

// Per data source: what is working, what is not, and why.
public record NetworkSourceHealth(
    // healthy | running | disabled | access_denied | unsupported | failed | starting
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("detail"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Detail,
    [property: JsonPropertyName("last_success_at"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? LastSuccessAt,
    [property: JsonPropertyName("consecutive_failures")] int ConsecutiveFailures,
    [property: JsonPropertyName("events_lost"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? EventsLost);

public record NetworkHealthReport(
    [property: JsonPropertyName("reported_at")] string ReportedAt,
    [property: JsonPropertyName("monitoring_enabled")] bool MonitoringEnabled,
    [property: JsonPropertyName("policy_version"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PolicyVersion,
    [property: JsonPropertyName("connection_table")] NetworkSourceHealth ConnectionTable,
    [property: JsonPropertyName("etw_kernel_network")] NetworkSourceHealth EtwKernelNetwork,
    [property: JsonPropertyName("etw_dns_client")] NetworkSourceHealth EtwDnsClient,
    [property: JsonPropertyName("threat_intel")] NetworkSourceHealth ThreatIntel,
    [property: JsonPropertyName("tracked_connections")] int TrackedConnections,
    [property: JsonPropertyName("tcp_connections")] int TcpConnections,
    [property: JsonPropertyName("udp_endpoints")] int UdpEndpoints,
    [property: JsonPropertyName("queue_depth")] int QueueDepth,
    [property: JsonPropertyName("events_emitted")] long EventsEmitted,
    [property: JsonPropertyName("events_dropped")] long EventsDropped,
    [property: JsonPropertyName("collector_restarts")] int CollectorRestarts,
    [property: JsonPropertyName("last_upload_at"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? LastUploadAt,
    [property: JsonPropertyName("last_event_at"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? LastEventAt,
    [property: JsonPropertyName("os_version")] string OsVersion,
    // Added with flow statistics; omitted by older agents.
    [property: JsonPropertyName("flow_statistics"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] NetworkSourceHealth? FlowStatistics = null,
    [property: JsonPropertyName("flows_measured"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? FlowsMeasured = null);
