using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Network monitoring, Phase 1.
//   * Unit tests (FAKE snapshots / ETW records / process resolver):
//     addresses, tracking, rules, risk, policy, events, queue, health.
//   * Windows integration tests (class NetworkMonitoringWindowsTests below):
//     the REAL connection tables and process resolver against sockets this
//     test opens itself, and a real ETW session start.
public class NetworkMonitoringTests
{
    private static readonly DateTime T0 = new(2026, 10, 12, 12, 0, 0, DateTimeKind.Utc);

    private sealed class FakeProcesses : IProcessInfoResolver
    {
        public Dictionary<int, ProcessInfo> Map { get; } = new();
        public ProcessInfo Resolve(int pid) => Map.TryGetValue(pid, out var p) ? p : new ProcessInfo(pid, "exited", null, null, null);
        public FakeProcesses Add(int pid, string name, DateTime? start = null)
        {
            Map[pid] = new ProcessInfo(pid, "resolved", name, $@"C:\Apps\{name}", start ?? T0.AddHours(-1));
            return this;
        }
    }

    private sealed class FakeThreats(string status, params string[] listed) : INetworkThreatLookup
    {
        public string Status => status;
        public string? Match(string hostOrIp) => listed.Contains(hostOrIp) ? "urlhaus" : null;
    }

    private static IPAddress Ip(string s) => IPAddress.Parse(s);
    private static NetworkEndpoint Tcp(string l, int lp, string r, int rp, string state, int pid) => new("tcp", Ip(l).AddressFamily == AddressFamily.InterNetwork ? "ipv4" : "ipv6", Ip(l), lp, Ip(r), rp, state, pid);
    private static NetworkEndpoint Udp(string l, int lp, int pid) => new("udp", "ipv4", Ip(l), lp, null, null, null, pid);
    private static NetworkSnapshot Snap(params NetworkEndpoint[] e) => new(e, Array.Empty<string>());
    private static NetworkSettings Settings(NetworkConfig? c = null) => NetworkSettings.From(c);

    // ------------------------------------------------------------ addresses

    [Theory]
    [InlineData("127.0.0.1", "loopback")]
    [InlineData("::1", "loopback")]
    [InlineData("169.254.10.1", "link_local")]
    [InlineData("fe80::1", "link_local")]
    [InlineData("10.1.2.3", "private")]
    [InlineData("172.16.0.1", "private")]
    [InlineData("172.32.0.1", "public")]
    [InlineData("192.168.1.1", "private")]
    [InlineData("100.64.0.1", "private")]
    [InlineData("fd12::1", "private")]
    [InlineData("0.0.0.0", "unspecified")]
    [InlineData("::", "unspecified")]
    [InlineData("224.0.0.251", "multicast")]
    [InlineData("ff02::fb", "multicast")]
    [InlineData("8.8.8.8", "public")]
    [InlineData("2606:4700::1111", "public")]
    [InlineData("::ffff:10.0.0.1", "private")]
    public void Address_Scopes(string ip, string scope) => Assert.Equal(scope, NetworkAddresses.Scope(Ip(ip)));

    [Fact]
    public void Address_Normalization_Cidr_AndDomains()
    {
        Assert.Equal("10.0.0.1", NetworkAddresses.Format(Ip("::ffff:10.0.0.1")));
        Assert.Equal("fe80::1", NetworkAddresses.Format(Ip("fe80::1%12")));
        Assert.True(NetworkAddresses.ParseCidr("203.0.113.0/24")!.Contains(Ip("203.0.113.77")));
        Assert.False(NetworkAddresses.ParseCidr("203.0.113.0/24")!.Contains(Ip("203.0.114.1")));
        Assert.True(NetworkAddresses.ParseCidr("2001:db8::/32")!.Contains(Ip("2001:db8:ffff::1")));
        Assert.False(NetworkAddresses.ParseCidr("2001:db8::/32")!.Contains(Ip("10.0.0.1")));
        Assert.Equal(32, NetworkAddresses.ParseCidr("198.51.100.7")!.PrefixLength);
        foreach (var bad in new[] { "300.1.1.1", "10.0.0.0/33", "10.0.0.0/x", "", "example.com", "1.2.3.4/8/9" })
        {
            Assert.Null(NetworkAddresses.ParseCidr(bad));
        }
        Assert.Equal("example.com", NetworkAddresses.NormalizeDomain("Example.COM."));
        Assert.Equal("xn--bcher-kva.example", NetworkAddresses.NormalizeDomain("bücher.example"));
        foreach (var bad in new[] { "", "a..b", "-bad.example", "has space.com", new string('a', 64) + ".com", "x/y.com" })
        {
            Assert.Null(NetworkAddresses.NormalizeDomain(bad));
        }
        Assert.True(NetworkAddresses.DomainMatches("cdn.evil.example", "evil.example"));
        Assert.False(NetworkAddresses.DomainMatches("notevil.example", "evil.example"));
    }

    [Fact]
    public void DnsResults_OnlyAddressesAreKept()
    {
        var ips = WindowsNetworkEtwSource.ParseQueryResults("type:  5 cdn.example.net;93.184.216.34;::ffff:93.184.216.35;2606:2800:220:1::248;junk;");
        Assert.Equal(new[] { "93.184.216.34", "93.184.216.35", "2606:2800:220:1::248" }, ips.Select(NetworkAddresses.Format));
        Assert.Empty(WindowsNetworkEtwSource.ParseQueryResults(null));
        Assert.Equal("AAAA", NetworkEventBuilder.DnsTypeName(28));
        Assert.Equal("TYPE99", NetworkEventBuilder.DnsTypeName(99));
    }

    // -------------------------------------------------------------- tracker

    [Fact]
    public void Tracker_BaselineThenOnlyChanges_NoEventForUnchangedConnections()
    {
        var p = new FakeProcesses().Add(100, "chrome.exe");
        var t = new NetworkTracker(p);
        var s = Settings();
        var est = Tcp("192.168.1.5", 50000, "93.184.216.34", 443, "established", 100);
        var first = t.ApplySnapshot(Snap(est), T0, s);
        var obs = Assert.Single(first);
        Assert.Equal((NetworkEventTypes.ConnectionObserved, true), (obs.EventType, obs.Baseline));
        Assert.Empty(t.ApplySnapshot(Snap(est), T0.AddSeconds(15), s));
        Assert.Empty(t.ApplySnapshot(Snap(est), T0.AddSeconds(30), s));
        Assert.Equal(1, t.Count);

        var fresh = t.ApplySnapshot(Snap(est, Tcp("192.168.1.5", 50001, "1.1.1.1", 443, "syn_sent", 100)), T0.AddSeconds(45), s);
        var o = Assert.Single(fresh);
        Assert.False(o.Baseline);
        Assert.Equal("outbound", o.Connection!.Direction);
    }

    [Fact]
    public void Tracker_StateChanges_AndCautiousInferredClose()
    {
        var t = new NetworkTracker(new FakeProcesses().Add(100, "app.exe"));
        var s = Settings();
        t.ApplySnapshot(Snap(), T0, s); // baseline (empty)
        t.ApplySnapshot(Snap(Tcp("10.0.0.5", 50000, "8.8.8.8", 53, "syn_sent", 100)), T0.AddSeconds(15), s);
        var est = t.ApplySnapshot(Snap(Tcp("10.0.0.5", 50000, "8.8.8.8", 53, "established", 100)), T0.AddSeconds(30), s);
        Assert.Equal(("syn_sent", "established"), (est.Single().PreviousState, est.Single().Connection!.State));
        Assert.Empty(t.ApplySnapshot(Snap(Tcp("10.0.0.5", 50000, "8.8.8.8", 53, "fin_wait1", 100)), T0.AddSeconds(45), s)); // not reported

        Assert.Empty(t.ApplySnapshot(Snap(), T0.AddSeconds(60), s)); // one miss: not yet closed
        var closed = Assert.Single(t.ApplySnapshot(Snap(), T0.AddSeconds(75), s));
        Assert.Equal((NetworkEventTypes.ConnectionClosed, "inferred"), (closed.EventType, closed.ClosedBasis));
        Assert.Equal(T0.AddSeconds(45), closed.Connection!.LastSeen); // last observation, not the poll time
    }

    [Fact]
    public void Tracker_TimeWaitPidZeroKeepsAttribution_AnotherPidIsANewConnection()
    {
        var p = new FakeProcesses().Add(100, "a.exe").Add(200, "b.exe");
        var t = new NetworkTracker(p);
        var s = Settings();
        t.ApplySnapshot(Snap(), T0, s);
        t.ApplySnapshot(Snap(Tcp("10.0.0.5", 50000, "1.2.3.4", 443, "established", 100)), T0.AddSeconds(15), s);
        var tw = t.ApplySnapshot(Snap(Tcp("10.0.0.5", 50000, "1.2.3.4", 443, "time_wait", 0)), T0.AddSeconds(30), s);
        Assert.Equal(("time_wait", 100), (tw.Single().Connection!.State, tw.Single().Connection!.Process.Pid));
        var reused = t.ApplySnapshot(Snap(Tcp("10.0.0.5", 50000, "1.2.3.4", 443, "established", 200)), T0.AddSeconds(45), s);
        Assert.Equal(new[] { NetworkEventTypes.ConnectionClosed, NetworkEventTypes.ConnectionObserved }, reused.Select(c => c.EventType));
        Assert.Equal("b.exe", reused[1].Connection!.Process.Name);
    }

    [Fact]
    public void ConnectionKey_ChangesWithProcessIdentity_NotWithAgentRestart()
    {
        var key = NetworkTracker.TupleKey("tcp", Ip("10.0.0.5"), 1, Ip("1.2.3.4"), 443, 7);
        var a = NetworkTracker.ConnectionKeyFor(key, new ProcessInfo(7, "resolved", "x.exe", null, T0));
        Assert.Equal(a, NetworkTracker.ConnectionKeyFor(key, new ProcessInfo(7, "resolved", "x.exe", null, T0)));
        Assert.NotEqual(a, NetworkTracker.ConnectionKeyFor(key, new ProcessInfo(7, "resolved", "x.exe", null, T0.AddMinutes(1)))); // PID reused
        Assert.Matches("^nc-[0-9a-f]{24}$", a);
    }

    [Fact]
    public void Tracker_Udp_HasNoRemote_LoopbackAndExclusionsRespected()
    {
        var p = new FakeProcesses().Add(300, "svc.exe").Add(400, "secret.exe");
        var t = new NetworkTracker(p);
        var changes = t.ApplySnapshot(Snap(
            Udp("0.0.0.0", 5353, 300),
            Tcp("127.0.0.1", 9000, "127.0.0.1", 50000, "established", 300),   // loopback: off by default
            Tcp("10.0.0.5", 50100, "8.8.4.4", 443, "established", 400)), T0, Settings(new NetworkConfig(ExcludedProcesses: new() { "SECRET.EXE" })));
        var udp = Assert.Single(changes);
        Assert.Equal(NetworkEventTypes.UdpEndpointObserved, udp.EventType);
        Assert.Null(udp.Connection!.Remote);
        var ev = NetworkEventBuilder.Build(udp, new NetworkAnalyzer(null).Analyze(udp, Settings(), T0), NetworkPolicySnapshot.None, T0);
        Assert.Null(ev.RemoteIp);
        Assert.Null(ev.RemotePort);
        Assert.Null(ev.TcpState);
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(ev));
        Assert.False(doc.RootElement.TryGetProperty("remote_ip", out _)); // never a fabricated peer

        var withLoop = new NetworkTracker(p).ApplySnapshot(Snap(Tcp("127.0.0.1", 9000, "127.0.0.1", 50000, "established", 300)), T0,
            Settings(new NetworkConfig(IncludeLoopback: true)));
        Assert.Single(withLoop);
    }

    [Fact]
    public void Tracker_Direction_FromListeners()
    {
        var t = new NetworkTracker(new FakeProcesses().Add(500, "server.exe"));
        var c = t.ApplySnapshot(Snap(
            Tcp("0.0.0.0", 8443, "0.0.0.0", 0, "listen", 500),
            Tcp("10.0.0.5", 8443, "203.0.113.9", 61000, "established", 500)), T0, Settings());
        Assert.Equal(new[] { "listen", "inbound" }, c.Select(x => x.Connection!.Direction));
    }

    [Fact]
    public void Tracker_Etw_Lifecycle_Dedup_AndPortOrderCalibration()
    {
        var t = new NetworkTracker(new FakeProcesses().Add(100, "app.exe"));
        var s = Settings();
        static EtwNetworkRecord Rec(string kind, int lp, int rp, DateTime at) =>
            new(kind, at, 100, "ipv4", IPAddress.Parse("10.0.0.5"), lp, IPAddress.Parse("1.2.3.4"), rp, null, null, null, null);

        var attempt = Assert.Single(t.ApplyEtw(Rec("tcp_attempt", 50000, 443, T0), T0, s));
        Assert.Equal(("outbound", "syn_sent"), (attempt.Connection!.Direction, attempt.Connection.State));
        Assert.Equal(NetworkEventTypes.ConnectionStateChanged, t.ApplyEtw(Rec("tcp_established", 50000, 443, T0.AddMilliseconds(30)), T0, s).Single().EventType);
        // The next snapshot sees the same connection: no new event (dedup across sources).
        Assert.Empty(t.ApplySnapshot(Snap(Tcp("10.0.0.5", 50000, "1.2.3.4", 443, "established", 100)), T0.AddSeconds(1), s));
        var closed = Assert.Single(t.ApplyEtw(Rec("tcp_closed", 50000, 443, T0.AddSeconds(2)), T0, s));
        Assert.Equal("observed", closed.ClosedBasis);
        Assert.Contains(NetworkSourceTypes.ConnectionTable, closed.Connection!.Sources);
        Assert.Contains(NetworkSourceTypes.EtwKernelNetwork, closed.Connection.Sources);
        // TIME_WAIT afterwards is the tail of the same connection, not a new one.
        Assert.Empty(t.ApplySnapshot(Snap(Tcp("10.0.0.5", 50000, "1.2.3.4", 443, "time_wait", 0)), T0.AddSeconds(3), s));

        // Ports arriving byte-swapped get calibrated against the table.
        var t2 = new NetworkTracker(new FakeProcesses().Add(100, "app.exe"));
        t2.ApplySnapshot(Snap(Tcp("10.0.0.5", 50000, "1.2.3.4", 443, "established", 100)), T0, s);
        static int Swap(int p) => ((p & 0xff) << 8) | (p >> 8);
        Assert.Empty(t2.ApplyEtw(Rec("tcp_established", Swap(50000), Swap(443), T0), T0, s));
        Assert.Equal("network (swapped)", t2.EtwPortOrder);
    }

    [Fact]
    public void Tracker_Dns_AttributesDomains_AndSuppressesRepeats()
    {
        var t = new NetworkTracker(new FakeProcesses().Add(100, "app.exe"));
        var s = Settings();
        var dns = new EtwNetworkRecord("dns_completed", T0, 100, null, null, null, null, null, "Files.Example.COM.", 1, 0, new[] { IPAddress.Parse("198.51.100.20") });
        var d = Assert.Single(t.ApplyEtw(dns, T0, s));
        Assert.Equal(("dns_query", "files.example.com"), (d.EventType, d.Dns!.QueryName));
        Assert.Empty(t.ApplyEtw(dns, T0.AddSeconds(10), s)); // same lookup within 60 s
        var conn = t.ApplySnapshot(Snap(Tcp("10.0.0.5", 50000, "198.51.100.20", 443, "established", 100)), T0.AddSeconds(11), s).Single();
        Assert.Equal("files.example.com", conn.Connection!.RemoteDomain);
        Assert.Empty(t.ApplyEtw(dns with { QueryName = "bad name" }, T0.AddSeconds(12), s));
    }

    [Fact]
    public void Tracker_IsBounded()
    {
        var t = new NetworkTracker(new FakeProcesses().Add(1, "x.exe"));
        var many = Enumerable.Range(0, NetworkTracker.MaxTracked + 50)
            .Select(i => new NetworkEndpoint("tcp", "ipv4", IPAddress.Parse("10.0.0.5"), 1024 + (i % 60000), IPAddress.Parse($"203.0.{i / 60000 + 1}.{i % 250 + 1}"), 443, "established", 1))
            .ToArray();
        t.ApplySnapshot(Snap(many), T0, Settings());
        Assert.Equal(NetworkTracker.MaxTracked, t.Count);
        Assert.Equal(50, t.Overflowed);
    }

    // ------------------------------------------------------- rules and risk

    private static TrackerChange Opened(string remote, int port, string process = "app.exe", string direction = "outbound", string? domain = null, int pid = 100)
    {
        var c = new TrackedConnection
        {
            Key = $"tcp|10.0.0.5|50000|{remote}|{port}", ConnectionKey = "nc-" + new string('0', 24), Protocol = "tcp", AddressFamily = "ipv4",
            Local = IPAddress.Parse("10.0.0.5"), LocalPort = 50000, Remote = IPAddress.Parse(remote), RemotePort = port, State = "established",
            Process = new ProcessInfo(pid, "resolved", process, null, T0), Direction = direction, FirstSeen = T0, RemoteDomain = domain,
        };
        return new TrackerChange(NetworkEventTypes.ConnectionObserved, NetworkSourceTypes.ConnectionTable, c);
    }

    [Fact]
    public void Rules_NoSignal_IsZero_WithNoInventedFactors()
    {
        var r = new NetworkAnalyzer(null).Analyze(Opened("93.184.216.34", 443), Settings(), T0);
        Assert.Equal((0, "low", false), (r.Score, r.Band, r.Alert));
        Assert.Empty(r.Detections);
        Assert.Empty(r.Factors);
        // An ordinary HTTPS connection to a public IP on a nonstandard port is not suspicious.
        Assert.Empty(new NetworkAnalyzer(null).Analyze(Opened("93.184.216.34", 8443), Settings(), T0).Detections);
    }

    [Fact]
    public void Rules_BlockedIp_AllowPrecedence_IsMostSpecificWins()
    {
        var s = Settings(new NetworkConfig(BlockedIps: new() { "203.0.113.0/24" }, AllowedIps: new() { "203.0.113.10" }));
        Assert.Empty(new NetworkAnalyzer(null).Analyze(Opened("203.0.113.10", 443), s, T0).Detections); // /32 allow beats /24 block
        var r = new NetworkAnalyzer(null).Analyze(Opened("203.0.113.11", 443), s, T0);
        Assert.Equal(NetworkRules.BlockedIp, r.Detections.Single().RuleId);
        Assert.Equal((50, "high", true), (r.Score, r.Band, r.Alert));
        var s2 = Settings(new NetworkConfig(BlockedIps: new() { "203.0.113.10/32" }, AllowedIps: new() { "203.0.113.0/24" }));
        Assert.Single(new NetworkAnalyzer(null).Analyze(Opened("203.0.113.10", 443), s2, T0).Detections); // /32 block beats /24 allow
    }

    [Fact]
    public void Rules_BlockedDomains_DnsAndAttributed_ThreatIntelOnlyWhenAvailable()
    {
        var s = Settings(new NetworkConfig(BlockedDomains: new() { "evil.example" }, AllowedDomains: new() { "ok.evil.example" }));
        var dns = new TrackerChange(NetworkEventTypes.DnsQuery, NetworkSourceTypes.EtwDnsClient, null,
            Dns: new EtwNetworkRecord("dns_completed", T0, 1, null, null, null, null, null, "cdn.evil.example", 1, 0, null), DnsProcess: new ProcessInfo(1, "resolved", "a.exe", null, T0));
        Assert.Equal(NetworkRules.BlockedDomain, new NetworkAnalyzer(null).Analyze(dns, s, T0).Detections.Single().RuleId);
        Assert.Single(new NetworkAnalyzer(null).Analyze(Opened("198.51.100.20", 443, domain: "x.evil.example"), s, T0).Detections);
        Assert.Empty(new NetworkAnalyzer(null).Analyze(Opened("198.51.100.20", 443, domain: "ok.evil.example"), s, T0).Detections);

        var intel = new NetworkAnalyzer(new FakeThreats("available", "198.51.100.66")).Analyze(Opened("198.51.100.66", 443), Settings(), T0);
        Assert.Equal(NetworkRules.ThreatIntel, intel.Detections.Single().RuleId);
        Assert.Contains("urlhaus", intel.Detections.Single().Evidence);
        Assert.Empty(new NetworkAnalyzer(new FakeThreats("not_loaded", "198.51.100.66")).Analyze(Opened("198.51.100.66", 443), Settings(), T0).Detections);
        Assert.Empty(new NetworkAnalyzer(new FakeThreats("available", "198.51.100.66")).Analyze(Opened("198.51.100.66", 443),
            Settings(new NetworkConfig(ThreatIntel: false)), T0).Detections);
    }

    [Fact]
    public void Rules_Ports_SensitiveProcesses_Rate_Failures_Correlation_Cooldown()
    {
        var s = Settings(new NetworkConfig(SensitiveProcesses: new() { "powershell.exe" }, MaxNewConnectionsPerMinute: 10, FailedAttemptsThreshold: 3));
        var a = new NetworkAnalyzer(null);
        Assert.Equal(NetworkRules.SuspiciousPort, a.Analyze(Opened("198.51.100.5", 4444), s, T0).Detections.Single().RuleId);
        Assert.Empty(new NetworkAnalyzer(null).Analyze(Opened("10.0.0.9", 4444), s, T0).Detections);           // private: not this rule
        Assert.Empty(new NetworkAnalyzer(null).Analyze(Opened("198.51.100.5", 4444, direction: "inbound"), s, T0).Detections);

        var both = new NetworkAnalyzer(null).Analyze(Opened("198.51.100.5", 4444, process: "PowerShell.exe"), s, T0);
        Assert.Equal(new[] { NetworkRules.SuspiciousPort, NetworkRules.SensitiveProcess }, both.Detections.Select(d => d.RuleId));
        Assert.Equal(55, both.Score); // 20 + 25 + 10 correlation
        Assert.Equal(both.Score, both.Factors.Sum(f => f.Points));
        Assert.True(both.Alert);
        var again = new NetworkAnalyzer(null);
        again.Analyze(Opened("198.51.100.5", 4444, process: "PowerShell.exe"), s, T0);
        var repeat = again.Analyze(Opened("198.51.100.5", 4444, process: "PowerShell.exe"), s, T0.AddMinutes(1));
        Assert.Equal(2, repeat.Detections.Count);
        Assert.False(repeat.Alert); // inside the cooldown
        Assert.True(again.Analyze(Opened("198.51.100.5", 4444, process: "PowerShell.exe"), s, T0.AddMinutes(11)).Alert);

        var rate = new NetworkAnalyzer(null);
        NetworkAnalyzer.Result last = null!;
        for (var i = 0; i < 10; i++) last = rate.Analyze(Opened($"198.51.100.{i + 10}", 443), s, T0.AddSeconds(i));
        Assert.Equal(NetworkRules.HighRate, last.Detections.Single().RuleId);

        var fail = new NetworkAnalyzer(null);
        NetworkAnalyzer.Result f = null!;
        for (var i = 0; i < 3; i++)
        {
            var ch = Opened("198.51.100.200", 8080);
            ch.Connection!.State = "syn_sent";
            f = fail.Analyze(ch with { EventType = NetworkEventTypes.ConnectionClosed, ClosedBasis = "inferred" }, s, T0.AddSeconds(i * 10));
        }
        Assert.Equal(NetworkRules.RepeatedFailure, f.Detections.Single().RuleId);
    }

    [Fact]
    public void Risk_IsDeterministic_Capped_AndAddsUp()
    {
        var s = Settings(new NetworkConfig(BlockedIps: new() { "198.51.100.66" }, BlockedDomains: new() { "evil.example" }, SensitiveProcesses: new() { "app.exe" }));
        NetworkAnalyzer.Result Run() => new NetworkAnalyzer(new FakeThreats("available", "evil.example"))
            .Analyze(Opened("198.51.100.66", 4444, domain: "evil.example"), s, T0);
        var a = Run();
        var b = Run();
        Assert.Equal(JsonSerializer.Serialize(a with { Alert = true }), JsonSerializer.Serialize(b with { Alert = true }));
        Assert.Equal(100, a.Score); // 50 + 50 + 45 + 20 + 25 + 10 = 200, capped
        Assert.Equal(a.Score, a.Factors.Sum(f => f.Points));
        Assert.Contains(a.Factors, f => f.Code == "score:clamp");
        Assert.Equal(("low", "medium", "high", "critical"), (NetworkAnalyzer.Band(24), NetworkAnalyzer.Band(25), NetworkAnalyzer.Band(50), NetworkAnalyzer.Band(75)));
    }

    [Fact]
    public void Settings_DefaultsAndFallbacks()
    {
        var d = NetworkSettings.Default;
        Assert.Equal((15, true, true, false, true, true, true, false, 50, 30), (d.PollIntervalSeconds, d.Tcp, d.Udp, d.IncludeLoopback, d.IncludeListeners,
            d.EtwConnections, d.DnsMonitoring, d.ProcessPaths, d.AlertMinRisk, d.RetentionDays));
        Assert.Contains(4444, d.SuspiciousPorts);
        var bad = NetworkSettings.From(new NetworkConfig(PollIntervalSeconds: 1, BlockedIps: new() { "nope", "10.0.0.0/8" }, BlockedDomains: new() { "bad name", "Evil.Example." },
            Protocols: new() { "udp" }, AlertMinRisk: 500));
        Assert.Equal((15, false, true, 50), (bad.PollIntervalSeconds, bad.Tcp, bad.Udp, bad.AlertMinRisk));
        Assert.Equal("10.0.0.0/8", bad.BlockedIps.Single().ToString());
        Assert.Equal("evil.example", bad.BlockedDomains.Single());
        Assert.False(NetworkPolicySnapshot.FromPolicies(new List<PolicyItem> { new("p", NetworkPolicyTypes.MonitorNetwork, false, "v") }).Active);
    }

    [Fact]
    public void Events_ProcessPathOnlyWhenAllowed_ControlCharsStripped()
    {
        var ch = Opened("93.184.216.34", 443, process: "bad\u0007name.exe");
        var r = new NetworkAnalyzer(null).Analyze(ch, Settings(), T0);
        var off = NetworkEventBuilder.Build(ch, r, NetworkPolicySnapshot.None, T0);
        Assert.Null(off.ProcessPath);
        Assert.Equal("badname.exe", off.ProcessName);
        var policy = new NetworkPolicySnapshot(true, "p", "v", Settings(new NetworkConfig(ProcessPaths: true)));
        ch.Connection!.Process = new ProcessInfo(100, "resolved", "app.exe", @"C:\Apps\app.exe", T0);
        Assert.Equal(@"C:\Apps\app.exe", NetworkEventBuilder.Build(ch, r, policy, T0).ProcessPath);
        Assert.Equal("allow", off.PolicyDecision);
    }

    // ---------------------------------------------------- queue and monitor

    private sealed class MemoryStore : ISecureFileStore
    {
        private readonly List<byte[]> _lines = new();
        public void WriteEncrypted(string path, byte[] data) => throw new NotSupportedException();
        public byte[]? ReadDecrypted(string path) => throw new NotSupportedException();
        public bool IsEncrypted(string path) => true;
        public bool MigratePlaintextFile(string path) => false;
        public void AppendEncryptedLine(string path, byte[] lineData) => _lines.Add(lineData);
        public List<byte[]> ReadDecryptedLines(string path, int maxLines = int.MaxValue) => _lines.Take(maxLines).ToList();
        public void RemoveLines(string path, int count) => _lines.RemoveRange(0, Math.Min(count, _lines.Count));
        public int CountLines(string path) => _lines.Count;
        public bool IsLineFileEncrypted(string path) => true;
        public int MigratePlaintextLinesFile(string path) => 0;
    }

    [Fact]
    public void Queue_IsBounded_AndRoundTrips()
    {
        var q = new NetworkEventQueue(Path.GetTempPath(), new MemoryStore());
        var ch = Opened("93.184.216.34", 443);
        var e = NetworkEventBuilder.Build(ch, new NetworkAnalyzer(null).Analyze(ch, Settings(), T0), NetworkPolicySnapshot.None, T0);
        Assert.True(q.Enqueue(e));
        Assert.Equal(e.EventId, q.PeekBatch(10).Single().EventId);
        for (var i = 1; i < NetworkEventQueue.MaxQueuedEvents; i++) q.Enqueue(e);
        Assert.False(q.Enqueue(e));
    }

    private sealed class FakeTable : INetworkConnectionSource
    {
        public Func<NetworkSnapshot> Next = () => new NetworkSnapshot(Array.Empty<NetworkEndpoint>(), Array.Empty<string>());
        public NetworkSnapshot Read(bool tcp, bool udp) => Next();
    }

    private sealed class FakeEtw(string startStatus) : INetworkEtwSource
    {
        public int Starts;
        public string Status { get; private set; } = "disabled";
        public string? Detail => Status == "access_denied" ? "needs admin" : null;
        public long EventsLost => 0;
        public string Start(bool c, bool d, Action<EtwNetworkRecord> on) { Starts++; return Status = c || d ? startStatus : "disabled"; }
        public void Stop() => Status = "disabled";
        public void Dispose() { }
    }

    [Fact]
    public async Task Monitor_PolicyStartStop_FailedSnapshots_AndHonestHealth()
    {
        var dir = Path.Combine(Path.GetTempPath(), "AegisNet_" + Guid.NewGuid());
        Directory.CreateDirectory(dir);
        try
        {
            var store = new MemoryStore();
            var policyStore = new PolicyStore(dir, new DpapiSecureFileStore(new DpapiEncryptionService()));
            var table = new FakeTable();
            var etw = new FakeEtw("access_denied");
            var queue = new NetworkEventQueue(dir, store);
            var monitor = new NetworkMonitor(Microsoft.Extensions.Logging.Abstractions.NullLogger<NetworkMonitor>.Instance, policyStore, new ConfigStore(dir),
                new ManagerApiClient(new HttpClient(), new StaticOptions()), queue, table, etw, new FakeProcesses().Add(100, "app.exe"));

            monitor.ApplyPolicy();
            Assert.False(monitor.Health(T0).MonitoringEnabled);
            Assert.Equal("disabled", monitor.Health(T0).ConnectionTable.Status);

            policyStore.Save(new PolicyResponse(new() { new("p1", NetworkPolicyTypes.MonitorNetwork, true, "v1", NetworkConfig: new NetworkConfig(PollIntervalSeconds: 5)) }, "h", 60));
            monitor.ApplyPolicy();
            monitor.ApplyPolicy(); // same version: ETW not restarted
            Assert.Equal(1, etw.Starts);
            var h = monitor.Health(T0);
            Assert.True(h.MonitoringEnabled);
            Assert.Equal(("access_denied", "needs admin"), (h.EtwKernelNetwork.Status, h.EtwKernelNetwork.Detail)); // never "running"
            Assert.Equal("starting", h.ConnectionTable.Status);

            using var cts = new CancellationTokenSource();
            table.Next = () => new NetworkSnapshot(new[] { Tcp("10.0.0.5", 50000, "93.184.216.34", 443, "established", 100) }, Array.Empty<string>());
            await monitor.StartAsync(cts.Token);
            await WaitFor(() => monitor.Health(DateTime.UtcNow).ConnectionTable.Status == "healthy");
            Assert.Equal(1, queue.Count());
            // A failed read is never "everything closed".
            table.Next = () => new NetworkSnapshot(Array.Empty<NetworkEndpoint>(), new[] { "tcp4: error 87" });
            await WaitFor(() => monitor.Health(DateTime.UtcNow).ConnectionTable.Status == "failed", 15000);
            Assert.Equal(1, queue.Count());
            Assert.Contains("error 87", monitor.Health(DateTime.UtcNow).ConnectionTable.Detail);
            cts.Cancel();
            await monitor.StopAsync(CancellationToken.None);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    private static async Task WaitFor(Func<bool> condition, int ms = 10000)
    {
        var end = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < end && !condition()) await Task.Delay(100);
        Assert.True(condition());
    }

    private sealed class StaticOptions : Microsoft.Extensions.Options.IOptionsMonitor<EndpointDlp.Agent.Options.AgentOptions>
    {
        public EndpointDlp.Agent.Options.AgentOptions CurrentValue { get; } = new() { ManagerBaseUrl = "http://127.0.0.1:1" };
        public EndpointDlp.Agent.Options.AgentOptions Get(string? name) => CurrentValue;
        public IDisposable? OnChange(Action<EndpointDlp.Agent.Options.AgentOptions, string?> listener) => null;
    }
}

// Windows integration: the REAL connection tables, process resolver and ETW
// against sockets this test opens itself (no external network traffic).
public class NetworkMonitoringWindowsTests
{
    [Fact]
    public void ConnectionTable_SeesThisProcessesOwnTcpAndUdpSockets()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient();
        client.Connect(IPAddress.Loopback, port);
        using var server = listener.AcceptTcpClient();
        var clientPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var udpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        using var listener6 = new TcpListener(IPAddress.IPv6Loopback, 0);
        listener6.Start();
        var port6 = ((IPEndPoint)listener6.LocalEndpoint).Port;

        var snap = new WindowsConnectionTable().Read(tcp: true, udp: true);
        Assert.Empty(snap.Errors);
        var me = Environment.ProcessId;
        Assert.Contains(snap.Endpoints, e => e.Protocol == "tcp" && e.TcpState == "listen" && e.LocalPort == port && e.ProcessId == me);
        Assert.Contains(snap.Endpoints, e => e.Protocol == "tcp" && e.TcpState == "established" && e.LocalPort == clientPort && e.RemotePort == port && e.ProcessId == me);
        Assert.Contains(snap.Endpoints, e => e.Protocol == "tcp" && e.TcpState == "established" && e.LocalPort == port && e.RemotePort == clientPort && e.ProcessId == me);
        Assert.Contains(snap.Endpoints, e => e.Protocol == "tcp" && e.AddressFamily == "ipv6" && e.TcpState == "listen" && e.LocalPort == port6 && e.ProcessId == me);
        var u = Assert.Single(snap.Endpoints, e => e.Protocol == "udp" && e.LocalPort == udpPort);
        Assert.Equal(me, u.ProcessId);
        Assert.Null(u.RemoteAddress); // the UDP table has no peer
        Assert.All(snap.Endpoints, e => Assert.InRange(e.LocalPort, 0, 65535));

        var tracked = new NetworkTracker(new WindowsProcessInfoResolver())
            .ApplySnapshot(snap, DateTime.UtcNow, NetworkSettings.From(new NetworkConfig(IncludeLoopback: true)));
        var mine = tracked.Where(c => c.Connection!.Process.Pid == me && c.Connection.LocalPort == clientPort).ToList();
        Assert.Equal("outbound", Assert.Single(mine).Connection!.Direction);
        Assert.Contains(tracked, c => c.Connection!.Process.Pid == me && c.Connection.LocalPort == port && c.Connection.State == "established"
            && c.Connection.Direction == "inbound");
    }

    [Fact]
    public void ProcessResolver_IdentifiesThisProcess_AndReportsExitedOnes()
    {
        var r = new WindowsProcessInfoResolver();
        var me = r.Resolve(Environment.ProcessId);
        Assert.Equal("resolved", me.Status);
        Assert.Equal(Path.GetFileName(Environment.ProcessPath), me.Name);
        Assert.Equal(Process.GetCurrentProcess().StartTime.ToUniversalTime(), me.StartTimeUtc!.Value, TimeSpan.FromSeconds(1));
        Assert.Equal("system", r.Resolve(4).Status);
        Assert.Equal(("unknown", null), (r.Resolve(0).Status, r.Resolve(0).Name)); // PID 0 = no owner (TIME_WAIT), not "Idle"
        using var p = Process.Start(new ProcessStartInfo("cmd.exe", "/c exit") { CreateNoWindow = true, UseShellExecute = false })!;
        p.WaitForExit();
        var gone = r.Resolve(p.Id);
        Assert.Contains(gone.Status, new[] { "exited", "access_denied" });
        Assert.Null(gone.Name);
    }

    [Fact]
    public void Etw_StartsOrSaysWhyNot_AndCleansUp()
    {
        using var etw = new WindowsNetworkEtwSource();
        var status = etw.Start(connections: true, dns: true, _ => { });
        var elevated = Microsoft.Diagnostics.Tracing.Session.TraceEventSession.IsElevated() == true;
        if (elevated)
        {
            Assert.Equal("running", status);
        }
        else
        {
            Assert.Equal("access_denied", status); // never reported as running
            Assert.Contains("Administrator", etw.Detail);
        }
        etw.Stop();
        Assert.Equal("disabled", etw.Status);
        Assert.DoesNotContain(WindowsNetworkEtwSource.SessionName, Microsoft.Diagnostics.Tracing.Session.TraceEventSession.GetActiveSessionNames());
    }
}
