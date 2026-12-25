using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Platform;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.Enforcement;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace EndpointDlp.Agent.Linux.Tests;

public sealed class LinuxFactAttribute : FactAttribute
{
    public LinuxFactAttribute()
    {
        if (!OperatingSystem.IsLinux()) Skip = "needs a Linux kernel";
    }
}

public abstract class TempDir : IDisposable
{
    protected readonly string Dir = Directory.CreateTempSubdirectory("aegis-linux-").FullName;
    public virtual void Dispose() { try { Directory.Delete(Dir, true); } catch (IOException) { } }

    protected static async Task<bool> Until(Func<bool> done, int ms = 5000)
    {
        for (var sw = Stopwatch.StartNew(); sw.ElapsedMilliseconds < ms; await Task.Delay(25)) if (done()) return true;
        return done();
    }

    protected string File_(string relative, string content)
    {
        var p = Path.Combine(Dir, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, content);
        return p;
    }
}

public class EncryptionTests : TempDir
{
    private static byte[] Key() => RandomNumberGenerator.GetBytes(32);

    [Fact]
    public void Round_trips_and_never_repeats_a_nonce()
    {
        var e = new LinuxAesGcmEncryptionService(new[] { Key() });
        var data = Encoding.UTF8.GetBytes("api token");
        var a = e.Protect(data);
        Assert.Equal(data, e.Unprotect(a));
        Assert.NotEqual(a, e.Protect(data));
        Assert.Equal("x", e.UnprotectString(e.ProtectString("x")));
    }

    [Fact]
    public void Any_changed_byte_is_refused()
    {
        var e = new LinuxAesGcmEncryptionService(new[] { Key() });
        var blob = e.Protect(Encoding.UTF8.GetBytes("secret"));
        for (var i = 0; i < blob.Length; i++)
        {
            var copy = (byte[])blob.Clone();
            copy[i] ^= 1;
            Assert.Throws<SecureStorageException>(() => e.Unprotect(copy));
        }
        Assert.Throws<SecureStorageException>(() => e.Unprotect(blob[..10]));
    }

    [Fact]
    public void Rotation_reads_old_data_and_writes_with_the_new_key()
    {
        byte[] old = Key(), fresh = Key();
        var blob = new LinuxAesGcmEncryptionService(new[] { old }).Protect(new byte[] { 1, 2, 3 });
        var rotated = new LinuxAesGcmEncryptionService(new[] { fresh, old });
        Assert.Equal(new byte[] { 1, 2, 3 }, rotated.Unprotect(blob));
        Assert.Throws<SecureStorageException>(() => new LinuxAesGcmEncryptionService(new[] { old }).Unprotect(rotated.Protect(new byte[] { 9 })));
        Assert.Throws<SecureStorageException>(() => new LinuxAesGcmEncryptionService(new[] { fresh }).Unprotect(blob));
    }

    [LinuxFact]
    public void A_key_others_can_read_is_refused()
    {
        var path = File_("agent.key", Convert.ToBase64String(Key()));
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.GroupRead);
        var o = new LinuxAgentOptions { KeyFile = path };
        Assert.Throws<SecureStorageException>(() => LinuxAesGcmEncryptionService.Load(o));
        File.SetUnixFileMode(path, UnixFileMode.UserRead);
        Assert.NotNull(LinuxAesGcmEncryptionService.Load(o));
        Assert.Throws<SecureStorageException>(() => LinuxAesGcmEncryptionService.Load(new LinuxAgentOptions { KeyFile = path + ".missing" }));
    }

    [Fact]
    public void Identity_and_queue_files_hold_no_plaintext()
    {
        var e = new LinuxAesGcmEncryptionService(new[] { Key() });
        var store = new DpapiSecureFileStore(e, NullLogger<DpapiSecureFileStore>.Instance);
        new ConfigStore(Dir, e, NullLogger<ConfigStore>.Instance).Save(new AgentIdentity(Guid.NewGuid().ToString(), "token-in-clear", "endpoint-1"));
        store.AppendEncryptedLine(Path.Combine(Dir, "queue.jsonl"), Encoding.UTF8.GetBytes("payroll-in-clear"));
        foreach (var f in Directory.GetFiles(Dir)) Assert.DoesNotContain("in-clear", File.ReadAllText(f));
        Assert.Equal("token-in-clear", new ConfigStore(Dir, e, NullLogger<ConfigStore>.Instance).Load()!.ApiToken);
        Assert.Equal("payroll-in-clear", Encoding.UTF8.GetString(store.ReadDecryptedLines(Path.Combine(Dir, "queue.jsonl")).Single()));
    }
}

public class SessionTests
{
    private sealed class Reader : LogindReader
    {
        public IReadOnlyList<LogindSession>? Next = Array.Empty<LogindSession>();
        public override IReadOnlyList<LogindSession>? Read(out string? error) { error = Next is null ? "down" : null; return Next; }
    }

    private static LogindSession S(string id, string name = "alice", bool remote = false, bool active = true, bool locked = false, string cls = "user", string state = "active") =>
        new(id, 1000, name, remote, remote ? "tty" : "wayland", cls, state, active, locked, remote ? "" : "seat0");

    private readonly Reader _reader = new();
    private readonly LinuxUserSessions _sessions;
    private readonly LinuxSessionWatcher _watcher;
    private readonly List<(SessionChangeKind Kind, int Id)> _changes = new();

    public SessionTests()
    {
        _sessions = new LinuxUserSessions(_reader);
        var n = new SessionChangeNotifications();
        n.Changed += (k, id, _) => _changes.Add((k, id));
        _watcher = new LinuxSessionWatcher(_sessions, n, Microsoft.Extensions.Options.Options.Create(new LinuxAgentOptions()), NullLogger<LinuxSessionWatcher>.Instance);
    }

    private void Poll(params LogindSession[]? s) { _reader.Next = s; _watcher.Poll(); }

    [Fact]
    public void Parses_show_session_blocks()
    {
        var s = LogindReader.Parse("Id=3\nUser=1000\nName=alice\nRemote=yes\nType=tty\nClass=user\nState=active\nActive=yes\nLockedHint=no\nSeat=\n\nId=c1\nUser=120\nName=gdm\nClass=greeter\nState=active\nActive=yes\nLockedHint=no\n");
        Assert.Equal(2, s.Count);
        Assert.True(s[0].Remote);
        Assert.Equal("greeter", s[1].Class);
    }

    [Fact]
    public void Existing_sessions_are_the_baseline_and_changes_are_reported_once()
    {
        Poll(S("1"));
        Assert.Empty(_changes);
        Poll(S("1"), S("7", "bob", remote: true));
        Poll(S("1"), S("7", "bob", remote: true));
        Poll(S("1"));
        Assert.Equal(new[] { (SessionChangeKind.Logon, 7), (SessionChangeKind.Logoff, 7) }, _changes);
    }

    [Fact]
    public void Lock_state_is_unknown_until_the_desktop_reports_a_lock()
    {
        Poll(S("1"));
        Assert.Null(_sessions.Enumerate().Single().Locked);
        Poll(S("1", locked: true));
        Assert.True(_sessions.Enumerate().Single().Locked);
        Poll(S("1"));
        Assert.False(_sessions.Enumerate().Single().Locked);
        Assert.Equal(new[] { (SessionChangeKind.Lock, 1), (SessionChangeKind.Unlock, 1) }, _changes);
    }

    [Fact]
    public void An_unreadable_logind_is_not_a_mass_logoff()
    {
        Poll(S("1"));
        Poll(null);
        Assert.Empty(_changes);
        Assert.Equal("down", _sessions.LastError);
        Assert.Single(_sessions.Enumerate());
    }

    [Fact]
    public void Greeters_and_ended_sessions_are_not_people()
    {
        Poll(S("c1", "gdm", cls: "greeter"), S("4", state: "closing"), S("c2", "eve"));
        var only = Assert.Single(_sessions.Enumerate());
        Assert.EndsWith("\\eve", only.Identity.UserName);
        Assert.InRange(only.Identity.SessionId, 40000, 65535); // "c2" is not a number
    }

    [Fact]
    public void Only_a_local_seat_is_the_console_user()
    {
        Poll(S("7", "bob", remote: true), S("1", "alice", active: false));
        Assert.Equal(-1, _sessions.ActiveConsoleSessionId());
        Poll(S("7", "bob", remote: true), S("1", "alice"));
        Assert.Equal(1, _sessions.ActiveConsoleSessionId());
    }

    [Fact]
    public void Passwd_lookup_and_qualified_names()
    {
        Assert.Equal("/home/a", LinuxAccounts.Find(new[] { "root:x:0:0:r:/root:/bin/sh", "a:x:1000:1000::/home/a:/bin/bash" }, 1000)!.Home);
        Assert.Equal(Environment.MachineName + "\\a", LinuxAccounts.Qualified("a"));
        Assert.Equal("a@corp.example", LinuxAccounts.Qualified("a@corp.example"));
    }
}

public class ProcTests : TempDir
{
    [Fact]
    public void Stat_handles_names_with_spaces_and_parentheses()
    {
        var s = ProcFs.ParseStat("42 (a (b) c) S 7 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 987654 1 1")!;
        Assert.Equal(("a (b) c", 7, 987654UL), (s.Comm, s.ParentPid, s.StartTicks));
        Assert.Null(ProcFs.ParseStat("garbage"));
    }

    [Fact]
    public void Decodes_ipv4_and_ipv6_table_lines()
    {
        var (e, inode) = LinuxConnectionTable.ParseLine("   0: 0100007F:1F90 0200007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 12345 1", "tcp", "ipv4")!.Value;
        Assert.Equal(("127.0.0.1", 8080, "127.0.0.2", 50000, "established", 12345UL), (e.LocalAddress.ToString(), e.LocalPort, e.RemoteAddress!.ToString(), e.RemotePort, e.TcpState, inode));
        var v6 = LinuxConnectionTable.ParseLine("   0: B80D01200000000000000000 : bad", "tcp", "ipv6");
        Assert.Null(v6);
        var ok = LinuxConnectionTable.ParseLine("   1: B80D0120000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 9 1", "tcp", "ipv6")!.Value.Item1;
        Assert.Equal(("2001:db8::1", 22, "listen"), (ok.LocalAddress.ToString(), ok.LocalPort, ok.TcpState));
        Assert.Null(LinuxConnectionTable.ParseLine("  1: 00000000:0035 00000000:0000 07 0:0 0:0 0 0 0 9 1", "udp", "ipv4")!.Value.Item1.RemoteAddress);
    }

    [Fact]
    public void Cpu_counts_iowait_as_idle()
    {
        Assert.Equal((60UL, 200UL), AgentHealthCollector.ParseCpu("cpu 30 0 30 100 40 0 0 0 5 0"));
    }

    [LinuxFact]
    public void Own_process_resolves_with_owner_and_start_time()
    {
        var i = new LinuxProcessInfoResolver().Resolve(Environment.ProcessId);
        Assert.Equal("resolved", i.Status);
        Assert.NotNull(i.Path);
        Assert.InRange((i.StartTimeUtc!.Value - Process.GetCurrentProcess().StartTime.ToUniversalTime()).Duration().TotalSeconds, 0, 2);
        Assert.Equal("exited", new LinuxProcessInfoResolver().Resolve(int.MaxValue - 5).Status);
    }

    [LinuxFact]
    public void A_real_connection_is_found_with_its_process()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        try
        {
            var port = ((IPEndPoint)l.LocalEndpoint).Port;
            using var c = new TcpClient();
            c.Connect(IPAddress.Loopback, port);
            var s = new LinuxConnectionTable().Read(true, true);
            Assert.Empty(s.Errors);
            Assert.Contains(s.Endpoints, e => e.LocalPort == port && e.TcpState == "listen" && e.ProcessId == Environment.ProcessId);
            Assert.Contains(s.Endpoints, e => e.RemotePort == port && e.TcpState == "established" && e.ProcessId == Environment.ProcessId);
        }
        finally { l.Stop(); }
    }

    [LinuxFact]
    public void Process_monitor_sees_a_start_and_an_exit_once()
    {
        var m = new LinuxProcessMonitor(Microsoft.Extensions.Options.Options.Create(new LinuxAgentOptions()), new LinuxProcessInfoResolver(), NullLogger<LinuxProcessMonitor>.Instance);
        m.Poll();
        using var p = Process.Start("/bin/sleep", "30")!;
        Assert.Contains(m.Poll().Started, x => x.Pid == p.Id && x.Name == "sleep" && x.ParentPid == Environment.ProcessId);
        Assert.DoesNotContain(m.Poll().Started, x => x.Pid == p.Id);
        p.Kill();
        p.WaitForExit();
        Assert.Contains(m.Poll().Exited, x => x.Pid == p.Id);
    }
}

public class InotifyTests : TempDir
{
    private readonly ConcurrentQueue<string> _seen = new();

    private InotifyWatcher Watch(int max = 100) => new(Dir, InotifyWatcher.DefaultExcluded, max,
        (e, t) => _seen.Enqueue($"{t} {e.Name}"), e => _seen.Enqueue($"rename {e.OldName} {e.Name}"), NullLogger.Instance);

    [LinuxFact]
    public async Task Create_modify_rename_and_delete()
    {
        using var w = Watch();
        var p = Path.Combine(Dir, "a.txt");
        File.WriteAllText(p, "x");
        File.Move(p, Path.Combine(Dir, "b.txt"));
        File.Delete(Path.Combine(Dir, "b.txt"));
        Assert.True(await Until(() => _seen.Contains("delete b.txt")));
        Assert.Equal(new[] { "create a.txt", "modify a.txt", "rename a.txt b.txt", "delete b.txt" }, _seen.ToArray());
    }

    [LinuxFact]
    public async Task New_directories_are_followed_and_their_files_reported()
    {
        using var w = Watch();
        Directory.CreateDirectory(Path.Combine(Dir, "d/e"));
        File.WriteAllText(Path.Combine(Dir, "d/e/f.txt"), "x");
        Assert.True(await Until(() => _seen.Contains("create d/e/f.txt")));
        await Task.Delay(200);
        File.WriteAllText(Path.Combine(Dir, "d/e/g.txt"), "x");
        Assert.True(await Until(() => _seen.Contains("modify d/e/g.txt")));
    }

    [LinuxFact]
    public async Task A_renamed_directory_reports_later_events_under_its_new_name()
    {
        Directory.CreateDirectory(Path.Combine(Dir, "old/sub"));
        using var w = Watch();
        Directory.Move(Path.Combine(Dir, "old"), Path.Combine(Dir, "new"));
        await Task.Delay(300);
        File.WriteAllText(Path.Combine(Dir, "new/sub/x.txt"), "x");
        Assert.True(await Until(() => _seen.Contains("create new/sub/x.txt")));
    }

    [LinuxFact]
    public async Task Moves_across_the_border_are_a_delete_and_a_create()
    {
        var outside = Directory.CreateTempSubdirectory("aegis-out-").FullName;
        File_("a.txt", "x");
        using var w = Watch();
        File.Move(Path.Combine(Dir, "a.txt"), Path.Combine(outside, "a.txt"));
        Assert.True(await Until(() => _seen.Contains("delete a.txt")));
        File.Move(Path.Combine(outside, "a.txt"), Path.Combine(Dir, "back.txt"));
        Assert.True(await Until(() => _seen.Contains("create back.txt")));
        Directory.Delete(outside, true);
    }

    [LinuxFact]
    public async Task Links_and_excluded_folders_are_ignored()
    {
        Directory.CreateDirectory(Path.Combine(Dir, "node_modules"));
        using var w = Watch();
        File.CreateSymbolicLink(Path.Combine(Dir, "link"), "/etc/shadow");
        Directory.CreateSymbolicLink(Path.Combine(Dir, "dirlink"), "/etc");
        File.WriteAllText(Path.Combine(Dir, "node_modules/x.js"), "x");
        File.WriteAllText(Path.Combine(Dir, "last.txt"), "x");
        Assert.True(await Until(() => _seen.Contains("modify last.txt")));
        Assert.All(_seen, s => Assert.EndsWith("last.txt", s));
    }

    [LinuxFact]
    public void The_watch_limit_is_respected()
    {
        for (var i = 0; i < 10; i++) Directory.CreateDirectory(Path.Combine(Dir, "d" + i));
        using var w = Watch(max: 4);
        Assert.True(w.Truncated);
        Assert.Equal(4, w.WatchCount);
        Assert.True(w.Healthy);
    }

    [LinuxFact]
    public async Task A_removed_root_ends_the_watch_so_it_can_be_set_up_again()
    {
        var root = Path.Combine(Dir, "root");
        Directory.CreateDirectory(root);
        using var w = new InotifyWatcher(root, InotifyWatcher.DefaultExcluded, 10, (_, _) => { }, _ => { }, NullLogger.Instance);
        Directory.Delete(root);
        Assert.True(await Until(() => !w.Healthy));
        Assert.Throws<IOException>(() => new InotifyWatcher(root, InotifyWatcher.DefaultExcluded, 10, (_, _) => { }, _ => { }, NullLogger.Instance));
    }

    [LinuxFact]
    public async Task Overflow_is_noticed_and_watching_continues()
    {
        Directory.CreateDirectory(Path.Combine(Dir, "sub"));
        using var gate = new ManualResetEventSlim();
        using var w = new InotifyWatcher(Dir, InotifyWatcher.DefaultExcluded, 100,
            (e, t) => { gate.Wait(20000); _seen.Enqueue($"{t} {e.Name}"); }, _ => { }, NullLogger.Instance);
        // More events than fs.inotify.max_queued_events (16384 by default)
        // while the reader is held up.
        var limit = int.Parse(File.ReadAllText("/proc/sys/fs/inotify/max_queued_events"));
        for (var i = 0; i < limit / 2 + 2000; i++) File.Create(Path.Combine(Dir, "f" + i)).Dispose();
        gate.Set();
        Assert.True(await Until(() => w.Overflows > 0, 20000));
        await Task.Delay(300);
        File.WriteAllText(Path.Combine(Dir, "sub/after.txt"), "x");
        Assert.True(await Until(() => _seen.Contains("create sub/after.txt"), 20000));
    }
}

public class LocationTests
{
    [Fact]
    public void User_folders_follow_xdg_but_stay_inside_the_home()
    {
        var f = LinuxFileActivityPlatform.UserFolders("/home/a", new[] { "# c", "XDG_DESKTOP_DIR=\"$HOME/Schreibtisch\"", "XDG_DOWNLOAD_DIR=\"/etc\"", "XDG_DOCUMENTS_DIR=\"$HOME/../b/Documents\"" }).ToDictionary(x => x.Type, x => x.Path);
        Assert.Equal("/home/a/Schreibtisch", f["desktop"]);
        Assert.Equal("/home/a/Downloads", f["downloads"]);
        Assert.Equal("/home/a/Documents", f["documents"]);
    }

    [Fact]
    public void Mounts_are_classified()
    {
        var m = LinuxFileActivityPlatform.MountRoots(new[]
        {
            "/dev/sda1 / ext4 rw 0 0", "//srv/x /mnt/share cifs rw 0 0", "/dev/sdb1 /media/a/My\\040Stick vfat rw 0 0", "/dev/sdc1 /data ext4 rw 0 0", "proc /proc proc rw 0 0",
        }, d => d == "/dev/sdb1").ToList();
        Assert.Equal(new[] { ("/mnt/share", "network_drive"), ("/media/a/My Stick", "usb") }, m);
    }

    [Theory]
    [InlineData("/srv/files", "documents", true)]
    [InlineData("/etc/ssh", "documents", false)]
    [InlineData("/", "documents", false)]
    [InlineData("/srv/../etc", "documents", false)]
    [InlineData("srv", "documents", false)]
    [InlineData("/srv/files", "secret", false)]
    public void Configured_folders_are_checked(string path, string type, bool ok) =>
        Assert.Equal(ok, LinuxFileActivityPlatform.Refusal(new LinuxAgentOptions.WatchedDirectory { Path = path, LocationType = type }) is null);
}

public class UsbTests : TempDir
{
    // A sysfs tree: hub usb1, a stick on 1-1 (serial), a keyboard + mouse
    // composite on 1-2, and the root file system on sda behind port `root`.
    private LinuxUsbDeviceSource Source(string? rootPort = null, bool allow = false)
    {
        void Dev(string n, string cls, string vid = "", string pid = "", string? serial = null)
        {
            File_($"bus/usb/devices/{n}/bDeviceClass", cls);
            File_($"bus/usb/devices/{n}/authorized", "1\n");
            if (vid.Length > 0) { File_($"bus/usb/devices/{n}/idVendor", vid); File_($"bus/usb/devices/{n}/idProduct", pid); File_($"bus/usb/devices/{n}/bcdDevice", "0100"); }
            if (serial is not null) File_($"bus/usb/devices/{n}/serial", serial + "\n");
        }
        void If(string n, string c, string s, string p) { File_($"bus/usb/devices/{n}/bInterfaceClass", c); File_($"bus/usb/devices/{n}/bInterfaceSubClass", s); File_($"bus/usb/devices/{n}/bInterfaceProtocol", p); File_($"bus/usb/devices/{n}/bInterfaceNumber", "0" + n[^1]); }
        Dev("usb1", "09");
        Dev("1-1", "00", "0781", "5581", "4C5300012345");
        If("1-1:1.0", "08", "06", "50");
        Dev("1-2", "00", "046d", "c31c");
        If("1-2:1.0", "03", "01", "01");
        If("1-2:1.1", "03", "01", "02");
        if (rootPort is null) File_("mountinfo", "1 0 0:30 / / rw - overlay overlay rw\n");
        else
        {
            var disk = Path.Combine(Dir, "devices/usb1", rootPort, "block/sda");
            Directory.CreateDirectory(disk);
            Directory.CreateDirectory(Path.Combine(Dir, "dev/block"));
            if (OperatingSystem.IsLinux()) Directory.CreateSymbolicLink(Path.Combine(Dir, "dev/block/8:0"), disk);
            File_("mountinfo", "1 0 8:0 / / rw - ext4 /dev/sda rw\n");
        }
        return new LinuxUsbDeviceSource(Dir, Path.Combine(Dir, "mountinfo"), allow);
    }

    [LinuxFact]
    public void Ids_have_the_shape_the_shared_classifier_reads()
    {
        var s = Source().Snapshot();
        var stick = s.Nodes.Single(n => n.InstanceId == @"USB\VID_0781&PID_5581\4C5300012345");
        Assert.Equal(@"USB\ROOT_HUB\port&usb1", stick.ParentInstanceId);
        Assert.Contains(@"USB\Class_08&SubClass_06&Prot_50", stick.CompatibleIds);
        var keyboard = s.Nodes.Single(n => n.InstanceId == @"USB\VID_046D&PID_C31C\port&1-2");
        Assert.Contains(@"USB\COMPOSITE", keyboard.CompatibleIds);
        Assert.Equal(2, s.Nodes.Count(n => n.ParentInstanceId == keyboard.InstanceId));
    }

    // The kernel drops the interfaces of a de-authorized device; its class
    // must still be known, or a block would undo itself at the next look.
    [LinuxFact]
    public void A_deauthorized_device_keeps_its_class()
    {
        var src = Source();
        Directory.Delete(Path.Combine(Dir, "bus/usb/devices/1-1:1.0"), true);
        File_("bus/usb/devices/1-1/authorized", "0\n");
        File.WriteAllBytes(Path.Combine(Dir, "bus/usb/devices/1-1/descriptors"),
            Convert.FromHexString("12010002000000408107815500010102030109022000010100803209040000020806500007058102000200070502020002 00".Replace(" ", "")));
        var stick = src.Snapshot().Nodes.Single(n => n.InstanceId == @"USB\VID_0781&PID_5581\4C5300012345");
        Assert.True(stick.IsDisabled);
        Assert.Equal(@"USB\Class_08&SubClass_06&Prot_50", Assert.Single(stick.CompatibleIds));
    }

    // Needs a de-authorized device on the real bus (the USB/IP one of
    // LINUX_TEST_RESULTS.md); without one there is nothing to check.
    [LinuxFact]
    public void Deauthorized_devices_on_this_machine_keep_their_class()
    {
        const string bus = "/sys/bus/usb/devices";
        if (!Directory.Exists(bus)) return;
        var off = Directory.GetFileSystemEntries(bus).Where(d => File.Exists(d + "/idVendor") && !Path.GetFileName(d).StartsWith("usb") && File.ReadAllText(d + "/authorized").Trim() == "0").ToList();
        var nodes = new LinuxUsbDeviceSource(Microsoft.Extensions.Options.Options.Create(new LinuxAgentOptions())).Snapshot().Nodes;
        Assert.Equal(off.Count, nodes.Count(n => n.IsDisabled && n.InstanceId.Count(c => c == '\\') == 2 && !n.InstanceId.Contains("&MI_") && !n.CompatibleIds.Contains(@"USB\Class_00&SubClass_00&Prot_00")));
    }

    [Fact]
    public void Damaged_descriptors_do_not_loop_or_throw()
    {
        Assert.Empty(LinuxUsbDeviceSource.ParseInterfaces(new byte[] { 0, 4, 0, 0 }));
        Assert.Empty(LinuxUsbDeviceSource.ParseInterfaces(new byte[] { 9, 4, 0 }));
        Assert.Empty(LinuxUsbDeviceSource.ParseInterfaces(Array.Empty<byte>()));
    }

    [LinuxFact]
    public void Unknown_root_disk_is_reported_as_unknown()
    {
        var s = Source().Snapshot();
        Assert.Null(s.SystemDiskInstanceIds); // overlay root: storage must not be switched off
        Assert.NotNull(s.Error);
    }

    [LinuxFact]
    public void The_disk_the_system_runs_from_is_recognized()
    {
        var s = Source(rootPort: "1-1").Snapshot();
        var id = Assert.Single(s.SystemDiskInstanceIds!);
        Assert.Equal(@"USB\VID_0781&PID_5581\4C5300012345", s.Nodes.Single(n => n.InstanceId == id).ParentInstanceId);
    }

    [LinuxFact]
    public void Authorization_is_off_by_default_and_verifiable_when_allowed()
    {
        const string id = @"USB\VID_0781&PID_5581\4C5300012345";
        var off = Source();
        off.Snapshot();
        Assert.False(off.Disable(id).Success);
        Assert.Equal((true, false, 0), off.Status(id));
        var on = Source(allow: true);
        on.Snapshot();
        Assert.True(on.Disable(id).Success);
        Assert.Equal((true, true, 22), on.Status(id));
        Assert.True(on.Enable(id).Success);
        Assert.False(on.Status(id).Disabled);
        Assert.False(on.Disable("USB\\nope").Success);
    }

    [Theory]
    [InlineData("usb1", null)]
    [InlineData("1-1", "usb1")]
    [InlineData("1-1.2", "1-1")]
    [InlineData("1-1.2.3", "1-1.2")]
    public void Parents_come_from_the_port_path(string n, string? parent) => Assert.Equal(parent, LinuxUsbDeviceSource.ParentOf(n));
}

public class BluetoothTests
{
    private const string Json = """
    {"type":"a{oa{sa{sv}}}","data":[{"/org/bluez/hci0":{"org.bluez.Adapter1":{"Powered":{"type":"b","data":true}}},
     "/org/bluez/hci0/dev_A":{"org.bluez.Device1":{"Address":{"type":"s","data":"A0:B1:C2:D3:E4:F5"},"AddressType":{"type":"s","data":"public"},"Name":{"type":"s","data":"Phone"},
       "Class":{"type":"u","data":5898764},"UUIDs":{"type":"as","data":["00001105-0000-1000-8000-00805F9B34FB"]},"Paired":{"type":"b","data":true},"Connected":{"type":"b","data":false},
       "Modalias":{"type":"s","data":"bluetooth:v004Cp7111d0100"}}},
     "/org/bluez/hci0/dev_B":{"org.bluez.Device1":{"Address":{"type":"s","data":"11:22:33:44:55:66"},"Paired":{"type":"b","data":false},"Connected":{"type":"b","data":false}}}}]}
    """;

    [Fact]
    public void Only_paired_devices_are_reported()
    {
        var s = new BlueZDeviceSource(() => (Json, null)).Snapshot();
        Assert.True(s.RadioPresent);
        var d = Assert.Single(s.Devices);
        Assert.Equal(("A0B1C2D3E4F5", "classic", "004c", "bluetooth_sig", "7111", (bool?)true, (bool?)false), (d.Address, d.Transport, d.VendorId, d.VendorIdSource, d.ProductId, d.Paired, d.Connected));
        Assert.Equal("00001105-0000-1000-8000-00805f9b34fb", Assert.Single(d.ServiceUuids));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("{}")]
    [InlineData("not json")]
    public void An_unusable_answer_is_an_error_not_an_empty_list(string? json)
    {
        var src = new BlueZDeviceSource(() => (json, null));
        Assert.NotNull(src.Snapshot().Error);
        Assert.NotNull(src.LastError);
        Assert.False(src.RemovePairing("A0B1C2D3E4F5").Success);
    }
}

public class CapabilityTests
{
    private static PolicyItem Policy(string type) => System.Text.Json.JsonSerializer.Deserialize<PolicyItem>($$"""{"id":"{{Guid.NewGuid()}}","type":"{{type}}","enabled":true,"updated_at":"2026-01-01T00:00:00Z"}""")!;

    [Theory]
    [InlineData("pii_discovery", true)]
    [InlineData("monitor_usb_devices", true)]
    [InlineData("monitor_network", true)]
    [InlineData("monitor_user_activity", true)]
    [InlineData("block_usb_devices", false)]
    [InlineData("block_usb_storage", false)]
    [InlineData("block_file_copy", false)]
    [InlineData("monitor_clipboard", false)]
    [InlineData("monitor_webcam", false)]
    [InlineData("monitor_printing", false)]
    [InlineData("block_screenshots", false)]
    [InlineData("some_future_type", false)]
    public void Policies_are_supported_or_refused_with_a_reason(string type, bool supported) =>
        Assert.Equal(supported, new LinuxPlatform(Microsoft.Extensions.Options.Options.Create(new LinuxAgentOptions())).WhyUnsupported(Policy(type)) is null);

    [Fact]
    public void Nothing_unimplemented_is_called_supported()
    {
        var c = new LinuxPlatform(Microsoft.Extensions.Options.Options.Create(new LinuxAgentOptions())).Capabilities();
        foreach (var m in new[] { "clipboard", "print", "screenshot", "webcam", "browser_upload" })
            Assert.Equal(("unsupported", "unsupported"), (c[m].Monitoring, c[m].Enforcement));
        Assert.DoesNotContain(c.Values, v => v.Enforcement == "supported");
        Assert.True(new LinuxPlatform(Microsoft.Extensions.Options.Options.Create(new LinuxAgentOptions { AllowUsbAuthorization = true })).WhyUnsupported(Policy("block_usb_devices")) is null);
        Assert.False(new UnsupportedUsbStorageEnforcer().Block().Success);
        Assert.False(new UnsupportedFileCopyEnforcer().Block(new[] { "docx" }).Success);
    }
}

public class TerminationTests
{
    private static EnforcementRequest Request(int pid, string? path, DateTimeOffset? start = null, bool dry = false) => new()
    {
        RequestId = Guid.NewGuid().ToString(), Origin = EnforcementOrigins.RemoteCommand, SourceModule = "remote_command", Action = EnforcementActions.KillProcess,
        TargetType = EnforcementTargetTypes.Process, TargetId = pid.ToString(), ProcessImagePath = path, ProcessStartTime = start, ReasonCode = "test",
        Authorization = new EnforcementAuthorization("c", null, "admin_command"), Policy = new EnforcementPolicyRef(), RequestedAt = DateTimeOffset.UtcNow,
        IdempotencyKey = Guid.NewGuid().ToString(), Parameters = dry ? new Dictionary<string, string> { ["dry_run"] = "true" } : new Dictionary<string, string>(),
    };

    [Theory]
    [InlineData(1, 0, "/usr/lib/systemd/systemd")]
    [InlineData(500, 0, "/usr/bin/anything")]
    [InlineData(500, 1000, "/usr/bin/gnome-shell")]
    [InlineData(500, 1000, "/usr/lib/systemd/systemd")]
    [InlineData(500, 1000, "/usr/sbin/sshd")]
    [InlineData(500, 1000, "/opt/aegis-dlp/aegis-dlp-agent")]
    public void System_session_and_agent_processes_are_protected(int pid, int uid, string exe) => Assert.NotNull(LinuxProcessTerminationAdapter.Protected(pid, uid, exe));

    [Fact]
    public void An_ordinary_program_is_not() => Assert.Null(LinuxProcessTerminationAdapter.Protected(500, 1000, "/usr/bin/python3"));

    // Run as root in the test environment: `sleep` is started as an ordinary
    // user (uid 1000) with setpriv and is the only process ever signalled.
    [LinuxFact]
    public async Task Terminates_exactly_the_identified_process()
    {
        if (Environment.UserName != "root") return;
        using var p = Process.Start("/usr/bin/setpriv", "--reuid 1000 --regid 1000 --clear-groups /usr/bin/sleep 60")!;
        await Task.Delay(400);
        var adapter = new LinuxProcessTerminationAdapter();
        const string exe = "/usr/bin/sleep";
        Assert.Equal("rejected", (await adapter.ExecuteAsync(Request(p.Id, "/usr/bin/other"), default)).Status);
        Assert.Equal("rejected", (await adapter.ExecuteAsync(Request(p.Id, exe, DateTimeOffset.UtcNow.AddHours(-1)), default)).Status);
        Assert.Equal("rejected", (await adapter.ExecuteAsync(Request(p.Id, null), default)).Status);
        Assert.Equal("dry_run_ok", (await adapter.ExecuteAsync(Request(p.Id, exe, dry: true), default)).ResultCode);
        Assert.False(p.HasExited);
        var done = await adapter.ExecuteAsync(Request(p.Id, exe), default);
        Assert.Equal("terminated", done.ResultCode);
        Assert.True(p.WaitForExit(2000));
        Assert.Equal("process_not_found", (await adapter.ExecuteAsync(Request(int.MaxValue - 3, exe), default)).ResultCode);
    }
}

public class PhishingTests : TempDir
{
    private sealed class Http(Func<HttpRequestMessage, Task<HttpResponseMessage>> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => answer(request);
    }
    private sealed class Fixed(EndpointDlp.Agent.Options.AgentOptions value) : IOptionsMonitor<EndpointDlp.Agent.Options.AgentOptions>
    {
        public EndpointDlp.Agent.Options.AgentOptions CurrentValue => value;
        public EndpointDlp.Agent.Options.AgentOptions Get(string? name) => value;
        public IDisposable? OnChange(Action<EndpointDlp.Agent.Options.AgentOptions, string?> listener) => null;
    }

    // From the feed download through the drop folder to the upload, with the
    // classes Program.cs wires together.
    [Fact]
    public async Task A_dropped_message_is_analysed_queued_and_uploaded_and_survives_an_outage()
    {
        var encryption = new LinuxAesGcmEncryptionService(new[] { RandomNumberGenerator.GetBytes(32) });
        var options = new Fixed(new() { ManagerBaseUrl = "https://manager.test", EmailDropFolder = Path.Combine(Dir, "inbox") });
        var feeds = new PhishingThreatFeeds(
            new PhishingBlocklistFeed(NullLogger.Instance, new HttpClient(new Http(_ => Task.FromResult(new HttpResponseMessage { Content = new StringContent("http://bad.example.net/login\n") }))), Path.Combine(Dir, "feeds")),
            new PhishTankFeed(NullLogger.Instance, new HttpClient(new Http(_ => throw new HttpRequestException("offline"))), Path.Combine(Dir, "feeds")));
        var state = new PhishingDetectionState { Enabled = true, EmailSettings = EmailPhishingSettings.Default with { Enabled = true } };
        var identity = new ConfigStore(Dir, encryption);
        identity.Save(new AgentIdentity("g", "token", "e"));
        var queue = new PhishingUrlEventQueue(Dir, new DpapiSecureFileStore(encryption));
        var up = false;
        var bodies = new List<string>();
        var api = new ManagerApiClient(new HttpClient(new Http(async r =>
        {
            if (!up) throw new HttpRequestException("down");
            bodies.Add(await r.Content!.ReadAsStringAsync());
            return new HttpResponseMessage { Content = new StringContent("{\"ok\":true,\"inserted\":1}", Encoding.UTF8, "application/json") };
        })) { BaseAddress = new Uri("https://manager.test") }, options);
        LinuxPhishingWorker Uploader() => new(NullLogger<LinuxPhishingWorker>.Instance, api, identity, state, feeds, queue, options);
        var mail = new EmailPhishingWorker(NullLogger<EmailPhishingWorker>.Instance, state,
            new EmailPhishingAnalyzer(new PhishingAnalyzer(feeds, PhishingMlModel.Shared), EmailMlModel.Shared), queue, options);

        await Uploader().RefreshFeedsAsync(default);
        Assert.True(feeds.Urlhaus.IsKnownBad("bad.example.net"));
        var file = File_("inbox/m.eml", "From: a@example.org\r\nTo: b@example.com\r\nSubject: account\r\nContent-Type: text/plain\r\n\r\nPlease sign in at http://bad.example.net/login now.\r\n");
        mail.PollOnce();
        Assert.False(File.Exists(file));
        Assert.Equal(1, queue.Count());

        await Uploader().FlushAsync(default);
        Assert.Equal(1, queue.Count());
        up = true;
        await Uploader().FlushAsync(default);
        Assert.Equal(0, queue.Count());
        Assert.Contains("bad.example.net", Assert.Single(bodies));
    }
}
