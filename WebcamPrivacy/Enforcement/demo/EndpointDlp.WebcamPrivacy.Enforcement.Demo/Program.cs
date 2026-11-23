using System.IO;
using EndpointDlp.WebcamPrivacy.Enforcement;
using EndpointDlp.WebcamPrivacy.Enforcement.Windows;

// Demo / manual test mode for the webcam privacy blackout enforcement.
//
// Every detection event here is SIMULATED: no webcam is opened and no model
// is loaded. Runs as the current user, on the current desktop.
//
//   (no arguments)        interactive menu
//   --auto                scripted end-to-end check, exits 0 on success
//   --event <file.json>   send one detection event from a JSON file
//   --duration <seconds>  blackout duration (default 10; --auto uses 3)
//   --all-displays        cover every monitor, not just the primary

var auto = args.Contains("--auto");
var allDisplays = args.Contains("--all-displays");
var duration = ArgValue("--duration") is { } ds && int.TryParse(ds, out var parsed) ? parsed : auto ? 3 : 10;
var eventFile = ArgValue("--event");

var options = new PrivacyEnforcementOptions
{
    BlackoutDurationSeconds = duration,
    CooldownSeconds = auto ? 0 : 5,
    RequiredConsecutiveDetections = 3,
    MonitorAllDisplays = allDisplays,
};
var optionErrors = options.Validate();
if (optionErrors.Count > 0)
{
    Console.Error.WriteLine("Invalid options: " + string.Join("; ", optionErrors));
    return 2;
}

Banner();
var displays = new Win32DisplayProvider();
await using var overlay = new WpfBlackoutOverlay();
await using var controller = new PrivacyEnforcementController(options, overlay, displays);
controller.EnforcementRecorded += (_, r) => Console.WriteLine($"  [audit] {r.ToJson()}");
overlay.UserAction += (_, e) => Console.WriteLine($"  [overlay] user action: {e.Kind}");
controller.StateChanged += (_, s) => { if (!auto) Console.WriteLine($"  [state] {Describe(s)}"); };

Console.WriteLine($"Displays: {string.Join(", ", displays.GetDisplays().Select(d => $"{d.DeviceName} {d.Width}x{d.Height}@{d.Left},{d.Top}{(d.IsPrimary ? " (primary)" : "")}"))}");
Console.WriteLine($"Blackout: {duration}s, {(allDisplays ? "all displays" : "primary display only")}. Emergency restore on the overlay: Ctrl+Shift+R.");
Console.WriteLine();

if (auto) return await RunAutoAsync();
if (eventFile is not null) return await RunEventFileAsync(eventFile);
return await RunInteractiveAsync();

async Task<int> RunInteractiveAsync()
{
    while (true)
    {
        Console.WriteLine("""
            [1] SIMULATE phone detection (confirmed, 0.94)
            [2] SIMULATE camera detection (confirmed, 0.91)
            [3] SIMULATE low-confidence phone detection (0.35)
            [4] SIMULATE 3 consecutive unconfirmed phone detections
            [5] SIMULATE detection cleared
            [r] Manual restore     [e] Emergency restore
            [s] Show state         [q] Quit (restores the screen)
            """);
        Console.Write("> ");
        var key = Console.ReadKey(intercept: true).KeyChar;
        Console.WriteLine(key);
        switch (char.ToLowerInvariant(key))
        {
            case '1': await Send(Simulated("phone", 0.94, confirmed: true)); break;
            case '2': await Send(Simulated("camera", 0.91, confirmed: true)); break;
            case '3': await Send(Simulated("phone", 0.35, confirmed: true)); break;
            case '4':
                for (var i = 0; i < 3; i++)
                {
                    await Send(Simulated("phone", 0.88, confirmed: false));
                    await Task.Delay(300); // ~3 FPS
                }
                break;
            case '5': Print("clear", await controller.ClearDetectionAsync()); break;
            case 'r': Print("manual restore", await controller.RestoreAsync(RestoreReason.Manual)); break;
            case 'e': Print("emergency restore", await controller.RestoreAsync(RestoreReason.Emergency)); break;
            case 's': Console.WriteLine($"  {Describe(controller.State)}"); break;
            case 'q': return 0;
        }
        Console.WriteLine();
    }
}

async Task<int> RunEventFileAsync(string path)
{
    PrivacyDetectionEvent e;
    try
    {
        e = PrivacyDetectionEvent.FromJson(await File.ReadAllTextAsync(path));
    }
    catch (Exception ex) when (ex is IOException or FormatException or UnauthorizedAccessException)
    {
        Console.Error.WriteLine($"Could not read event: {ex.Message}");
        return 2;
    }
    Console.WriteLine($"SIMULATED event from {path}");
    await Send(e);
    if (controller.State.IsBlackoutActive)
    {
        Console.WriteLine($"Waiting for the {duration}s timeout (or Ctrl+Shift+R on the overlay)...");
        while (controller.State.IsBlackoutActive) await Task.Delay(100);
    }
    Console.WriteLine($"  {Describe(controller.State)}");
    return 0;
}

// Scripted run of the whole lifecycle against the real overlay, checking
// what Windows actually has on screen at each step.
async Task<int> RunAutoAsync()
{
    var failures = 0;
    void Check(bool ok, string what)
    {
        Console.WriteLine($"  {(ok ? "PASS" : "FAIL")}  {what}");
        if (!ok) failures++;
    }

    async Task CheckWindows(int expected, string when)
    {
        var diag = await overlay.GetDiagnosticsAsync();
        Check(diag.Count == expected, $"{when}: {diag.Count} overlay window(s), expected {expected}");
        foreach (var w in diag)
            Check(w.Visible && w.Topmost, $"{when}: {w.DeviceName} visible={w.Visible} topmost={w.Topmost} bounds={w.Width}x{w.Height}@{w.Left},{w.Top}");
    }

    async Task WaitInactive(TimeSpan limit)
    {
        var until = DateTime.UtcNow + limit;
        while (controller.State.IsBlackoutActive && DateTime.UtcNow < until) await Task.Delay(50);
    }

    var expectedWindows = DisplaySelector.Select(displays.GetDisplays(), allDisplays).Count;

    Console.WriteLine("1. Low-confidence detection must not black out");
    var low = await Send(Simulated("phone", 0.35, confirmed: true));
    Check(low.Action == EnforcementAction.Ignored && !overlay.IsShown, "below threshold ignored, nothing shown");

    Console.WriteLine("2. Unconfirmed detections: blackout only on the 3rd consecutive");
    var c1 = await Send(Simulated("phone", 0.88, confirmed: false));
    var c2 = await Send(Simulated("phone", 0.88, confirmed: false));
    Check(c1.Action == EnforcementAction.Counted && c2.Action == EnforcementAction.Counted && !overlay.IsShown, "first two only counted");
    var c3 = await Send(Simulated("phone", 0.88, confirmed: false));
    Check(c3.Action == EnforcementAction.BlackoutActivated, "third activates");
    await CheckWindows(expectedWindows, "while active");

    Console.WriteLine("3. Repeated events while active do not restart the overlay");
    var again = await Send(Simulated("phone", 0.95, confirmed: true));
    Check(again.Action == EnforcementAction.AlreadyActive, "repeat event -> already_active");

    Console.WriteLine($"4. Automatic restore after {duration}s");
    await WaitInactive(TimeSpan.FromSeconds(duration + 5));
    Check(!controller.State.IsBlackoutActive && controller.State.LastReason == "timeout", $"restored by timeout (last reason: {controller.State.LastReason})");
    await CheckWindows(0, "after timeout");

    Console.WriteLine("5. Emergency restore");
    await Send(Simulated("camera", 0.91, confirmed: true));
    await CheckWindows(expectedWindows, "camera blackout");
    var emergency = await controller.RestoreAsync(RestoreReason.Emergency);
    Check(emergency.Action == EnforcementAction.Restored, "emergency restore -> restored");
    await CheckWindows(0, "after emergency restore");

    Console.WriteLine("6. Shutdown during a blackout restores the screen");
    await Send(Simulated("phone", 0.94, confirmed: true));
    Check(overlay.IsShown, "blackout up before shutdown");
    await controller.DisposeAsync();
    Check(!overlay.IsShown, "screen restored after shutdown");
    await CheckWindows(0, "after shutdown");

    Console.WriteLine();
    Console.WriteLine(failures == 0 ? "AUTO DEMO: ALL CHECKS PASSED" : $"AUTO DEMO: {failures} CHECK(S) FAILED");
    return failures == 0 ? 0 : 1;
}

async Task<PrivacyEnforcementDecision> Send(PrivacyDetectionEvent e)
{
    var d = await controller.HandleDetectionAsync(e);
    Print($"SIMULATED {e.DetectionType} {e.Confidence:0.00}{(e.Confirmed ? " confirmed" : "")}", d);
    return d;
}

static void Print(string what, PrivacyEnforcementDecision d) => Console.WriteLine($"  {what} -> {d}");

static PrivacyDetectionEvent Simulated(string type, double confidence, bool confirmed) => new()
{
    EventId = $"simulated-{Guid.NewGuid():N}"[..22],
    DetectionType = type,
    Confidence = confidence,
    DetectedAt = DateTimeOffset.UtcNow,
    CameraId = "simulated-camera-0",
    Reason = $"simulated_{type}_detection",
    Confirmed = confirmed,
};

static string Describe(PrivacyEnforcementState s) =>
    $"status={s.Status} displays={s.DisplaysCovered} event={s.ActiveEventId ?? "-"} " +
    $"restore_at={s.RestoreDeadline?.ToLocalTime().ToString("HH:mm:ss") ?? "-"} " +
    $"cooldown_until={s.CooldownUntil?.ToLocalTime().ToString("HH:mm:ss") ?? "-"} " +
    $"last={s.LastAction}/{s.LastReason}{(s.LastError is { } err ? $" error={err}" : "")}";

static void Banner()
{
    Console.WriteLine("==================================================================");
    Console.WriteLine(" Aegis-DLP webcam privacy: blackout enforcement DEMO");
    Console.WriteLine(" ALL DETECTION EVENTS ARE SIMULATED. No webcam, no detection model.");
    Console.WriteLine("==================================================================");
}

string? ArgValue(string name)
{
    var i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
}
