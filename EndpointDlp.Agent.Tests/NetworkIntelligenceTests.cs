using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Network module completion: flow statistics (traffic volume), volume rules,
// application-protocol classification, DNS attribution evidence, process
// user and the schema-2 event. Unit tests use fakes (labelled); the class
// NetworkFlowWindowsTests at the end calls the REAL Windows APIs against a
// loopback connection the test opens itself.
public class NetworkIntelligenceTests
{
    private static readonly DateTime T0 = new(2026, 12, 11, 12, 0, 0, DateTimeKind.Utc);
    private static IPAddress Ip(string s) => IPAddress.Parse(s);

    // FAKE: counters per local port; Enable can be told to fail.
    private sealed class FakeCounters : ITcpFlowCounterSource
    {
        public readonly Dictionary<int, FlowCounters> Values = new();
        public string EnableStatus = "ok";
        public int Enables;
        public int Disables;
        public FlowRead Enable(FlowEndpoint e) { Enables++; return new FlowRead(EnableStatus); }
        public FlowRead Read(FlowEndpoint e) => Values.TryGetValue(e.LocalPort, out var v) ? new FlowRead("ok", v) : FlowRead.NotFound;
        public void Disable(FlowEndpoint e) => Disables++;
    }

    private sealed class FakeProcesses : IProcessInfoResolver
    {
        public ProcessInfo Resolve(int pid) => new(pid, "resolved", pid == 200 ? "powershell.exe" : "app.exe", null, T0.AddHours(-1),
            pid == 300 ? @"NT AUTHORITY\SYSTEM" : @"ACME\alice", "resolved");
    }

    private static TrackedConnection Conn(int localPort = 50000, string remote = "93.184.216.34", int remotePort = 443, string state = "established",
        bool baseline = false, string direction = "outbound", string process = "app.exe", int pid = 100, string family = "ipv4", DateTime? first = null) => new()
    {
        Key = $"tcp|10.0.0.5|{localPort}|{remote}|{remotePort}",
        ConnectionKey = "nc-" + new string('a', 23) + (localPort % 10),
        Protocol = "tcp",
        AddressFamily = family,
        Local = Ip(family == "ipv4" ? "10.0.0.5" : "2001:db8::5"),
        LocalPort = localPort,
        Remote = Ip(remote),
        RemotePort = remotePort,
        State = state,
        Process = new ProcessInfo(pid, "resolved", process, null, T0.AddHours(-1), @"ACME\alice", "resolved"),
        Direction = direction,
        FirstSeen = first ?? T0,
        LastSeen = first ?? T0,
        Baseline = baseline,
    };

    private static NetworkSettings S(NetworkConfig? c = null) => NetworkSettings.From(c);

    // ------------------------------------------------------------ flow counters

    [Fact]
    public void NewConnection_IsCountedFromItsFirstPoll_AndDeltasMoveOnlyWhenDelivered()
    {
        var src = new FakeCounters();
        var sampler = new NetworkFlowSampler(src);
        var c = Conn();
        src.Values[50000] = new FlowCounters(1000, 5000, 10, 12);
        sampler.Sample(new[] { c }, T0.AddSeconds(5), S(), 15);

        var r1 = NetworkFlowSampler.ReportFor(c, closing: false);
        Assert.Equal(FlowStatuses.Measured, r1.Status);
        Assert.Equal("tcp_estats", r1.Source);
        Assert.Equal("since_first_observation", r1.Coverage);
        Assert.Equal(T0.AddSeconds(5), r1.CountedSince);
        Assert.Equal((1000L, 5000L), (r1.DeltaSent!.Value, r1.DeltaReceived!.Value)); // counted from 0 at enable

        // Not delivered (e.g. dropped by the rate limit): the next report still carries it.
        src.Values[50000] = new FlowCounters(3000, 6000, 20, 22);
        sampler.Sample(new[] { c }, T0.AddSeconds(20), S(), 15);
        var r2 = NetworkFlowSampler.ReportFor(c, closing: false);
        Assert.Equal((3000L, 6000L), (r2.DeltaSent!.Value, r2.DeltaReceived!.Value));

        NetworkFlowSampler.MarkDelivered(c, r2, T0.AddSeconds(20));
        src.Values[50000] = new FlowCounters(3500, 6000, 25, 24);
        sampler.Sample(new[] { c }, T0.AddSeconds(35), S(), 15);
        var r3 = NetworkFlowSampler.ReportFor(c, closing: false);
        Assert.Equal((500L, 0L), (r3.DeltaSent!.Value, r3.DeltaReceived!.Value));
        Assert.Equal(3500, r3.Cumulative!.BytesOut);
        Assert.Equal(1, src.Enables); // enabled once, read every poll
    }

    [Fact]
    public void PreExistingConnection_FirstSampleIsAReference_NeverRecounted()
    {
        // After an agent restart the counters may already hold bytes a previous
        // run reported: the first sample is a reference (delta 0), coverage partial.
        var src = new FakeCounters();
        var sampler = new NetworkFlowSampler(src);
        var c = Conn(baseline: true);
        src.Values[50000] = new FlowCounters(9_000_000, 100, 1, 1);
        sampler.Sample(new[] { c }, T0, S(), 15);
        var r = NetworkFlowSampler.ReportFor(c, false);
        Assert.Equal("partial", r.Coverage);
        Assert.Equal((0L, 0L), (r.DeltaSent!.Value, r.DeltaReceived!.Value));
        Assert.Equal(9_000_000, r.Cumulative!.BytesOut);
        Assert.False(NetworkFlowSampler.Due(c, T0.AddHours(1), S())); // nothing moved since the reference
    }

    [Fact]
    public void CounterReset_IsCounted_AndUndeliveredBytesAreCarried()
    {
        var src = new FakeCounters();
        var sampler = new NetworkFlowSampler(src);
        var c = Conn();
        src.Values[50000] = new FlowCounters(1000, 100, 1, 1);
        sampler.Sample(new[] { c }, T0, S(), 15);
        NetworkFlowSampler.MarkDelivered(c, NetworkFlowSampler.ReportFor(c, false), T0);
        src.Values[50000] = new FlowCounters(1500, 100, 2, 2); // +500 not yet delivered
        sampler.Sample(new[] { c }, T0.AddSeconds(15), S(), 15);
        src.Values[50000] = new FlowCounters(200, 50, 1, 1);   // went DOWN: reset
        sampler.Sample(new[] { c }, T0.AddSeconds(30), S(), 15);
        var r = NetworkFlowSampler.ReportFor(c, false);
        Assert.Equal(1, r.Resets);
        Assert.Equal(500 + 200, r.DeltaSent);
        Assert.Equal(0 + 50, r.DeltaReceived);
    }

    [Fact]
    public void ClosedConnection_ReportsItsLastSample_OrUnavailable()
    {
        var src = new FakeCounters();
        var sampler = new NetworkFlowSampler(src);
        var measured = Conn(50001);
        var shortLived = Conn(50002, state: "syn_sent");
        src.Values[50001] = new FlowCounters(700, 800, 3, 3);
        sampler.Sample(new[] { measured, shortLived }, T0, S(), 15);
        src.Values.Remove(50001); // gone: the next read fails
        sampler.Sample(new[] { measured }, T0.AddSeconds(15), S(), 15);

        var last = NetworkFlowSampler.ReportFor(measured, closing: true);
        Assert.Equal(("measured", "last_sample", 700L), (last.Status, last.Basis, last.Cumulative!.BytesOut));
        var never = NetworkFlowSampler.ReportFor(shortLived, closing: true);
        Assert.NotEqual(FlowStatuses.Measured, never.Status);
        Assert.Null(never.Cumulative); // never a made-up zero
    }

    [Fact]
    public void AccessDenied_IsReported_AndNotRetriedEveryPoll()
    {
        var src = new FakeCounters { EnableStatus = "access_denied" };
        var sampler = new NetworkFlowSampler(src);
        var c = Conn();
        sampler.Sample(new[] { c }, T0, S(), 15);
        sampler.Sample(new[] { c }, T0.AddSeconds(15), S(), 15);
        Assert.Equal(1, src.Enables);
        Assert.Equal("access_denied", sampler.HealthStatus(S()));
        Assert.Equal(FlowStatuses.AccessDenied, NetworkFlowSampler.ReportFor(c, false).Status);
        sampler.Sample(new[] { c }, T0.AddMinutes(11), S(), 15); // retried after the back-off
        Assert.Equal(2, src.Enables);
    }

    [Fact]
    public void Collection_IsBounded_UdpUnsupported_AndOffMeansNotCollected()
    {
        var src = new FakeCounters();
        var sampler = new NetworkFlowSampler(src);
        var many = Enumerable.Range(0, 20).Select(i => Conn(51000 + i)).ToList();
        foreach (var c in many) src.Values[c.LocalPort] = new FlowCounters(1, 1, 1, 1);
        sampler.Sample(many, T0, S(new NetworkConfig(FlowMaxConnections: 16)), 15);
        Assert.Equal(16, sampler.EnabledCount);
        Assert.Contains(many, c => c.Flow.Status == FlowStatuses.NotCollected && c.Flow.Detail!.Contains("flow_max_connections"));

        var udp = new TrackedConnection
        {
            Key = "udp|10.0.0.5|5353|1", ConnectionKey = "nc-" + new string('b', 24), Protocol = "udp", AddressFamily = "ipv4",
            Local = Ip("10.0.0.5"), LocalPort = 5353, Process = new ProcessInfo(1, "resolved", "a.exe", null, T0), Direction = "unknown", FirstSeen = T0,
        };
        Assert.Equal(FlowStatuses.Unsupported, NetworkFlowSampler.ReportFor(udp, false).Status);

        var off = new NetworkFlowSampler(src);
        var c2 = Conn(52000);
        off.Sample(new[] { c2 }, T0, S(new NetworkConfig(FlowStatistics: false)), 15);
        Assert.Equal(FlowStatuses.NotCollected, NetworkFlowSampler.ReportFor(c2, false).Status);
        Assert.Equal("disabled", off.HealthStatus(S(new NetworkConfig(FlowStatistics: false))));
    }

    [Fact]
    public void EStatsRows_UseTheConnectionsTable_IPv4_IPv6_AndMapped()
    {
        var v4 = WindowsTcpEStats.Row(new FlowEndpoint(Ip("10.0.0.5"), 50000, Ip("93.184.216.34"), 443), out var isV6);
        Assert.False(isV6);
        Assert.Equal(20, v4.Length);
        Assert.Equal(new byte[] { 10, 0, 0, 5 }, v4[4..8]);
        Assert.Equal(new byte[] { 0xC3, 0x50, 0, 0 }, v4[8..12]);   // 50000 in network order
        Assert.Equal(new byte[] { 0x01, 0xBB, 0, 0 }, v4[16..20]);  // 443

        var v6 = WindowsTcpEStats.Row(new FlowEndpoint(Ip("2001:db8::5"), 50000, Ip("2001:db8::1"), 443), out isV6);
        Assert.True(isV6);
        Assert.Equal(52, v6.Length);
        // A dual-stack socket: the tracker normalized the peer to IPv4, the
        // connection is in the IPv6 table as ::ffff:a.b.c.d.
        var mapped = WindowsTcpEStats.Row(new FlowEndpoint(Ip("10.0.0.5"), 50000, Ip("93.184.216.34"), 443, V6: true), out isV6);
        Assert.True(isV6);
        Assert.Equal(Ip("::ffff:93.184.216.34").GetAddressBytes(), mapped[28..44]);
    }

    // ------------------------------------------------------------ volume rules

    private static TrackerChange FlowChange(TrackedConnection c, long sent, long received, long deltaSent, long deltaReceived) =>
        new(NetworkEventTypes.ConnectionFlow, NetworkSourceTypes.TcpEstats, c,
            Flow: new NetworkFlowReport(FlowStatuses.Measured, "tcp_estats", T0, "since_first_observation", new FlowCounters(sent, received, 1, 1), deltaSent, deltaReceived));

    [Fact]
    public void LargeUpload_FiresOnceWhenTheConnectionCrossesTheThreshold()
    {
        var a = new NetworkAnalyzer(null);
        var s = S(new NetworkConfig(LargeUploadMb: 100));
        var c = Conn();
        var below = a.Analyze(FlowChange(c, 90 * NetworkSettings.Mb, 0, 90 * NetworkSettings.Mb, 0), s, T0);
        Assert.Empty(below.Detections);
        var crossed = a.Analyze(FlowChange(c, 120 * NetworkSettings.Mb, 0, 30 * NetworkSettings.Mb, 0), s, T0.AddMinutes(5));
        var d = Assert.Single(crossed.Detections);
        Assert.Equal(NetworkRules.LargeUpload, d.RuleId);
        Assert.Contains("120 MiB sent", d.Evidence);
        Assert.Contains("counted since", d.Evidence);
        var again = a.Analyze(FlowChange(c, 200 * NetworkSettings.Mb, 0, 80 * NetworkSettings.Mb, 0), s, T0.AddMinutes(30));
        Assert.DoesNotContain(again.Detections, x => x.RuleId == NetworkRules.LargeUpload);
    }

    [Fact]
    public void SensitiveProcessUpload_IsHigh_AndAlerts()
    {
        var a = new NetworkAnalyzer(null);
        var s = S(new NetworkConfig(SensitiveProcesses: new() { "powershell.exe" }, SensitiveUploadMb: 10));
        var r = a.Analyze(FlowChange(Conn(process: "powershell.exe", pid: 200), 11 * NetworkSettings.Mb, 0, 11 * NetworkSettings.Mb, 0), s, T0);
        var d = Assert.Single(r.Detections);
        Assert.Equal((NetworkRules.SensitiveUpload, "high"), (d.RuleId, d.Severity));
        Assert.True(r.Alert);
        Assert.Equal(r.Score, r.Factors.Sum(f => f.Points));
    }

    [Fact]
    public void HourlyProcessVolume_AndRepeatedLargeUploads()
    {
        var a = new NetworkAnalyzer(null);
        var s = S(new NetworkConfig(ProcessUploadMbPerHour: 100, LargeUploadMb: 20, RepeatedHighVolumeCount: 3));
        NetworkAnalyzer.Result? last = null;
        for (var i = 0; i < 3; i++)
        {
            // three connections from one process to one destination, 30 MB each
            last = a.Analyze(FlowChange(Conn(50100 + i), 30 * NetworkSettings.Mb, 0, 30 * NetworkSettings.Mb, 0), s, T0.AddMinutes(i * 10));
        }
        Assert.Contains(last!.Detections, d => d.RuleId == NetworkRules.RepeatedHighVolume);
        var fourth = a.Analyze(FlowChange(Conn(50200, remote: "198.51.100.9"), 15 * NetworkSettings.Mb, 0, 15 * NetworkSettings.Mb, 0), s, T0.AddMinutes(40));
        Assert.Contains(fourth.Detections, d => d.RuleId == NetworkRules.ProcessVolume && d.Evidence.Contains("105 MiB"));
        // An hour later the window has emptied.
        var later = a.Analyze(FlowChange(Conn(50300, remote: "198.51.100.10"), 1 * NetworkSettings.Mb, 0, 1 * NetworkSettings.Mb, 0), s, T0.AddHours(3));
        Assert.DoesNotContain(later.Detections, d => d.RuleId == NetworkRules.ProcessVolume);
    }

    [Fact]
    public void LargeDownload_IsInformational_AndPrivateOrAllowedDestinationsDoNotCount()
    {
        var a = new NetworkAnalyzer(null);
        var s = S(new NetworkConfig(LargeDownloadMb: 100, LargeUploadMb: 1, AllowedIps: new() { "198.51.100.0/24" }));
        var dl = a.Analyze(FlowChange(Conn(), 0, 200 * NetworkSettings.Mb, 0, 200 * NetworkSettings.Mb), s, T0);
        var d = Assert.Single(dl.Detections);
        Assert.Equal((NetworkRules.LargeDownload, "low", 5), (d.RuleId, d.Severity, dl.Score));
        Assert.False(dl.Alert); // a large download is not a threat by itself

        Assert.Empty(a.Analyze(FlowChange(Conn(remote: "10.1.2.3"), 50 * NetworkSettings.Mb, 0, 50 * NetworkSettings.Mb, 0), s, T0).Detections);
        Assert.Empty(a.Analyze(FlowChange(Conn(remote: "198.51.100.7"), 50 * NetworkSettings.Mb, 0, 50 * NetworkSettings.Mb, 0), s, T0).Detections);
        // An estimate or a missing measurement never fires a volume rule.
        var unmeasured = new TrackerChange(NetworkEventTypes.ConnectionFlow, NetworkSourceTypes.TcpEstats, Conn(), Flow: NetworkFlowReport.Of(FlowStatuses.AccessDenied));
        Assert.Empty(a.Analyze(unmeasured, s, T0).Detections);
    }

    // --------------------------------------------------- protocol and domains

    [Theory]
    [InlineData("tcp", "outbound", 443, "https", "low", "not_collected")]
    [InlineData("tcp", "outbound", 80, "http", "low", "not_applicable")]
    [InlineData("tcp", "outbound", 22, "ssh", "low", "not_applicable")]
    [InlineData("tcp", "outbound", 8081, "unknown", "none", "not_applicable")]
    [InlineData("tcp", "inbound", 3389, "rdp", "low", "not_applicable")]
    public void AppProtocol_IsPortInferred_NeverObserved(string protocol, string direction, int servicePort, string expected, string confidence, string tls)
    {
        var c = direction == "inbound" ? Conn(localPort: servicePort, remotePort: 50123, direction: "inbound") : Conn(remotePort: servicePort);
        var r = NetworkProtocolClassifier.Classify(c);
        Assert.Equal((expected, confidence, tls), (r.Protocol, r.Confidence, r.TlsStatus));
        Assert.Equal(expected == "unknown" ? "none" : "port_inferred", r.Basis);
        Assert.Equal("tcp", protocol);
    }

    [Fact]
    public void AppProtocol_HttpsWithADnsName_IsMediumConfidence_QuicHasNoTls()
    {
        var c = Conn();
        c.Domain = new DomainAttribution("example.com", "dns_same_process", "high", 1, T0);
        Assert.Equal(("https", "medium"), (NetworkProtocolClassifier.Classify(c).Protocol, NetworkProtocolClassifier.Classify(c).Confidence));
        var quic = new TrackedConnection
        {
            Key = "udp|10.0.0.5|443|1", ConnectionKey = "nc-" + new string('c', 24), Protocol = "udp", AddressFamily = "ipv4", Local = Ip("10.0.0.5"),
            LocalPort = 443, Process = new ProcessInfo(1, "resolved", "a.exe", null, T0), Direction = "unknown", FirstSeen = T0,
        };
        var q = NetworkProtocolClassifier.Classify(quic);
        Assert.Equal(("quic", "not_collected"), (q.Protocol, q.TlsStatus));
    }

    private static EtwNetworkRecord Dns(string name, int pid, DateTime at, params string[] ips) =>
        new("dns_completed", at, pid, null, null, null, null, null, name, 1, 0, ips.Select(IPAddress.Parse).ToArray());

    [Fact]
    public void DomainAttribution_CarriesEvidence_SharedAddressesAreLowConfidence_AndExpire()
    {
        var t = new NetworkTracker(new FakeProcesses());
        var s = S();
        t.ApplyEtw(Dns("files.example.com", 100, T0, "93.184.216.34"), T0, s);
        var same = t.AttributionFor(Ip("93.184.216.34"), 100, T0.AddSeconds(30))!;
        Assert.Equal(("files.example.com", "dns_same_process", "high", 1), (same.Domain, same.Basis, same.Confidence, same.Candidates));
        Assert.Equal(("dns_other_process", "medium"), (t.AttributionFor(Ip("93.184.216.34"), 999, T0)!.Basis, t.AttributionFor(Ip("93.184.216.34"), 999, T0)!.Confidence));
        Assert.Equal("medium", t.AttributionFor(Ip("93.184.216.34"), 100, T0.AddMinutes(5))!.Confidence); // old answer

        // A CDN address that several names resolved to: never proof of one site.
        t.ApplyEtw(Dns("cdn-customer-b.example", 100, T0.AddSeconds(40), "93.184.216.34"), T0.AddSeconds(40), s);
        var shared = t.AttributionFor(Ip("93.184.216.34"), 100, T0.AddSeconds(45))!;
        Assert.Equal(("cdn-customer-b.example", "low", 2), (shared.Domain, shared.Confidence, shared.Candidates));

        // Stale mappings expire with the next snapshot after 10 minutes.
        t.ApplySnapshot(new NetworkSnapshot(Array.Empty<NetworkEndpoint>(), Array.Empty<string>()), T0.AddMinutes(11), s);
        Assert.Null(t.AttributionFor(Ip("93.184.216.34"), 100, T0.AddMinutes(11)));
    }

    // ------------------------------------------------------------ the event

    [Fact]
    public void SchemaTwoEvent_HasUserProtocolDomainEvidenceAndFlow_NullsNeverZero()
    {
        var c = Conn();
        c.Domain = new DomainAttribution("example.com", "dns_same_process", "high", 1, T0);
        c.RemoteDomain = "example.com";
        var measured = FlowChange(c, 4096, 8192, 4096, 8192);
        var e = NetworkEventBuilder.Build(measured, new NetworkAnalyzer(null).Analyze(measured, S(), T0), NetworkPolicySnapshot.None, T0);
        Assert.Equal(2, e.SchemaVersion);
        Assert.Equal((@"ACME\alice", "resolved"), (e.ProcessUser, e.ProcessUserStatus));
        Assert.Equal(("https", "port_inferred", "medium", "not_collected"), (e.AppProtocol, e.AppProtocolBasis, e.AppProtocolConfidence, e.TlsStatus));
        Assert.Equal(("dns_same_process", "high", 1), (e.RemoteDomainBasis, e.RemoteDomainConfidence, e.RemoteDomainCandidates!.Value));
        Assert.Equal(("measured", "tcp_estats", 4096L, 8192L), (e.FlowStatus, e.FlowSource, e.BytesSentDelta!.Value, e.BytesReceivedDelta!.Value));

        var denied = new TrackerChange(NetworkEventTypes.ConnectionObserved, NetworkSourceTypes.ConnectionTable, Conn(), Flow: NetworkFlowReport.Of(FlowStatuses.AccessDenied));
        var d = NetworkEventBuilder.Build(denied, new NetworkAnalyzer(null).Analyze(denied, S(), T0), NetworkPolicySnapshot.None, T0);
        Assert.Equal("access_denied", d.FlowStatus);
        Assert.Null(d.BytesSent);
        Assert.Null(d.BytesSentDelta);
        Assert.Null(d.RemoteDomainBasis); // no domain, no evidence
        var json = JsonSerializer.Serialize(d);
        Assert.DoesNotContain("\"bytes_sent\"", json);
        Assert.DoesNotContain("url", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ClosedEvent_SaysWhetherTheConnectionEverEstablished()
    {
        var c = Conn(state: "syn_sent");
        var closed = new TrackerChange(NetworkEventTypes.ConnectionClosed, NetworkSourceTypes.ConnectionTable, c, PreviousState: "syn_sent", ClosedBasis: "inferred");
        var e = NetworkEventBuilder.Build(closed, new NetworkAnalyzer(null).Analyze(closed, S(), T0), NetworkPolicySnapshot.None, T0);
        Assert.False(e.EstablishedSeen);
        Assert.NotEqual("measured", e.FlowStatus);
    }

    // ------------------------------------------------------------ the monitor

    private sealed class MemoryStore : ISecureFileStore
    {
        public readonly List<byte[]> Lines = new();
        public void WriteEncrypted(string path, byte[] data) => throw new NotSupportedException();
        public byte[]? ReadDecrypted(string path) => throw new NotSupportedException();
        public bool IsEncrypted(string path) => true;
        public bool MigratePlaintextFile(string path) => false;
        public void AppendEncryptedLine(string path, byte[] lineData) => Lines.Add(lineData);
        public List<byte[]> ReadDecryptedLines(string path, int maxLines = int.MaxValue) => Lines.Take(maxLines).ToList();
        public void RemoveLines(string path, int count) => Lines.RemoveRange(0, Math.Min(count, Lines.Count));
        public int CountLines(string path) => Lines.Count;
        public bool IsLineFileEncrypted(string path) => true;
        public int MigratePlaintextLinesFile(string path) => 0;
    }

    private sealed class FakeTable : INetworkConnectionSource
    {
        public NetworkEndpoint[] Rows = Array.Empty<NetworkEndpoint>();
        public NetworkSnapshot Read(bool tcp, bool udp) => new(Rows, Array.Empty<string>());
    }

    private sealed class NoEtw : INetworkEtwSource
    {
        public string Status => "disabled";
        public string? Detail => null;
        public long EventsLost => 0;
        public string Start(bool c, bool d, Action<EtwNetworkRecord> on) => "disabled";
        public void Stop() { }
        public void Dispose() { }
    }

    private sealed class StaticOptions : Microsoft.Extensions.Options.IOptionsMonitor<EndpointDlp.Agent.Options.AgentOptions>
    {
        public EndpointDlp.Agent.Options.AgentOptions CurrentValue { get; } = new() { ManagerBaseUrl = "http://127.0.0.1:1" };
        public EndpointDlp.Agent.Options.AgentOptions Get(string? name) => CurrentValue;
        public IDisposable? OnChange(Action<EndpointDlp.Agent.Options.AgentOptions, string?> listener) => null;
    }

    // FAKE sources, real monitor loop pieces: every byte the counters show is
    // reported exactly once across the events (deltas sum to the total), the
    // closed event carries the last sample, and a connection whose counters
    // didn't move produces no flow event.
    [Fact]
    public async Task Monitor_ReportsVolumeOnce_AcrossFlowAndCloseEvents()
    {
        var dir = Path.Combine(Path.GetTempPath(), "AegisNetFlow_" + Guid.NewGuid());
        Directory.CreateDirectory(dir);
        try
        {
            var store = new MemoryStore();
            var policyStore = new PolicyStore(dir, new DpapiSecureFileStore(new DpapiEncryptionService()));
            policyStore.Save(new PolicyResponse(new()
            {
                new("4b0e6a52-0d7c-4d3e-9a51-6c2f5e8b9a10", NetworkPolicyTypes.MonitorNetwork, true, "v1", NetworkConfig: new NetworkConfig(FlowReportIntervalSeconds: 60, Protocols: new() { "tcp" })),
            }, "h", 60));
            var table = new FakeTable();
            var counters = new FakeCounters();
            var queue = new NetworkEventQueue(dir, store);
            var monitor = new NetworkMonitor(Microsoft.Extensions.Logging.Abstractions.NullLogger<NetworkMonitor>.Instance, policyStore, new ConfigStore(dir),
                new ManagerApiClient(new HttpClient(), new StaticOptions()), queue, table, new NoEtw(), new FakeProcesses(), null, counters);
            monitor.ApplyPolicy();

            var row = new NetworkEndpoint("tcp", "ipv4", Ip("10.0.0.5"), 50000, Ip("93.184.216.34"), 443, "established", 100);
            var idle = new NetworkEndpoint("tcp", "ipv4", Ip("10.0.0.5"), 50001, Ip("93.184.216.35"), 443, "established", 100);
            await monitor.PollAsync(T0, CancellationToken.None);                 // baseline snapshot (pre-existing)
            table.Rows = new[] { row, idle };
            counters.Values[50000] = new FlowCounters(1000, 2000, 5, 5);
            counters.Values[50001] = new FlowCounters(10, 10, 1, 1);
            await monitor.PollAsync(T0.AddSeconds(15), CancellationToken.None); // new: observed with first sample
            counters.Values[50000] = new FlowCounters(51_000, 2_500, 50, 40);
            await monitor.PollAsync(T0.AddSeconds(30), CancellationToken.None); // not due yet
            await monitor.PollAsync(T0.AddSeconds(90), CancellationToken.None); // due: connection_flow
            counters.Values[50000] = new FlowCounters(61_000, 3_000, 60, 50);
            await monitor.PollAsync(T0.AddSeconds(105), CancellationToken.None);
            table.Rows = Array.Empty<NetworkEndpoint>();
            counters.Values.Clear();
            await monitor.PollAsync(T0.AddSeconds(120), CancellationToken.None);
            await monitor.PollAsync(T0.AddSeconds(135), CancellationToken.None); // closed (inferred after 2 misses)

            var events = queue.PeekBatch(100).Where(e => e.LocalPort == 50000).ToList();
            Assert.Equal(new[] { "connection_observed", "connection_flow", "connection_closed" }, events.Select(e => e.EventType));
            Assert.All(events, e => Assert.Equal(2, e.SchemaVersion));
            Assert.Equal(61_000, events.Sum(e => e.BytesSentDelta ?? 0));   // each byte once
            Assert.Equal(3_000, events.Sum(e => e.BytesReceivedDelta ?? 0));
            Assert.Equal(("last_sample", 61_000L), (events[^1].FlowBasis, events[^1].BytesSent!.Value));
            Assert.Equal("tcp_estats", events[1].SourceType);
            Assert.DoesNotContain(queue.PeekBatch(100), e => e.LocalPort == 50001 && e.EventType == "connection_flow"); // never moved
            Assert.Equal("healthy", monitor.Health(T0.AddSeconds(135)).FlowStatistics!.Status);

            // Fixture for the manager's end-to-end test (written only on request).
            if (Environment.GetEnvironmentVariable("AEGIS_WRITE_NETWORK_FIXTURE") is { Length: > 0 } fixture)
            {
                File.WriteAllText(fixture, JsonSerializer.Serialize(queue.PeekBatch(100), new JsonSerializerOptions { WriteIndented = true }));
            }
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}

// Windows integration: the REAL EStats and token APIs against a loopback
// connection this test opens (no external traffic). Elevated, the counters
// must cover what was sent; not elevated, Windows must say access denied --
// both are asserted, nothing is assumed.
public class NetworkFlowWindowsTests
{
    [Fact]
    public void RealEStats_MeasuresALoopbackConnection_OrReportsAccessDenied()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var client = new TcpClient();
        client.Connect(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
        using var server = listener.AcceptTcpClient();
        var local = (IPEndPoint)client.Client.LocalEndPoint!;
        var remote = (IPEndPoint)client.Client.RemoteEndPoint!;
        var e = new FlowEndpoint(local.Address, local.Port, remote.Address, remote.Port);
        var estats = new WindowsTcpEStats();

        var enabled = estats.Enable(e);
        Assert.Contains(enabled.Status, new[] { "ok", "access_denied" });
        if (enabled.Status == "access_denied") return; // the honest non-elevated outcome

        client.GetStream().Write(new byte[64 * 1024]);
        var buf = new byte[64 * 1024];
        var got = 0;
        while (got < buf.Length) got += server.GetStream().Read(buf, got, buf.Length - got);
        var read = estats.Read(e);
        Assert.Equal("ok", read.Status);
        Assert.True(read.Counters!.BytesOut >= 64 * 1024, $"counted {read.Counters.BytesOut}");
        estats.Disable(e);
    }

    [Fact]
    public void RealTokenLookup_NamesThisProcesssAccount()
    {
        if (!OperatingSystem.IsWindows()) return;
        var me = new WindowsProcessInfoResolver().Resolve(Environment.ProcessId);
        Assert.Equal("resolved", me.UserStatus);
        Assert.Equal(System.Security.Principal.WindowsIdentity.GetCurrent().Name, me.User, ignoreCase: true);
    }
}
