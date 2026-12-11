using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Screenshot security (monitor_screenshots / block_screenshots, migration
// 0056): the shared vocabulary, the resolved policy settings, and policy
// evaluation. Detection lives in ScreenshotDetection.cs, application identity
// in ScreenshotApplications.cs, the user-session sensors in
// ScreenshotHelperSensors.cs. Everything here is pure and unit-tested.
//
// What v1 can and cannot do is documented in
// docs/SCREENSHOT_SECURITY_ARCHITECTURE.md. In short: shortcut keystrokes the
// helper's hook can see may be suppressed, and a clipboard image that
// screenshot evidence points to may be cleared -- both only under
// block_screenshots, both off by default, and neither is ever reported as a
// prevented capture unless Windows confirmed it. Applications are never
// terminated, no capture shield exists, and no keys are injected.

public static class ScreenshotPolicyTypes
{
    public const string Monitor = "monitor_screenshots";
    public const string Block = "block_screenshots";
}

public static class ScreenshotShortcuts
{
    public const string PrintScreen = "print_screen";           // PrtScn (Ctrl/Shift variants included)
    public const string AltPrintScreen = "alt_print_screen";    // Alt+PrtScn: active window
    public const string WinPrintScreen = "win_print_screen";    // Win+PrtScn: saved to Pictures\Screenshots
    public const string WinShiftS = "win_shift_s";              // Win+Shift+S: screen snip
    public const string GameBarPrintScreen = "game_bar_print_screen"; // Win+Alt+PrtScn: Game Bar capture

    public static readonly IReadOnlyList<string> All = new[] { PrintScreen, AltPrintScreen, WinPrintScreen, WinShiftS, GameBarPrintScreen };
    public static bool IsKnown(string? s) => s is not null && All.Contains(s, StringComparer.Ordinal);
}

public static class ScreenshotEventTypes
{
    public const string ShortcutDetected = "shortcut_detected";
    public const string ShortcutBlocked = "shortcut_blocked";
    public const string ApplicationDetected = "application_detected";
    public const string ClipboardImageDetected = "clipboard_image_detected";
    public const string ScreenshotSuspected = "screenshot_suspected";
    public const string ScreenshotDetected = "screenshot_detected";
    public const string ClipboardImageCleared = "clipboard_image_cleared";
    public const string EnforcementFailed = "enforcement_failed";

    public static readonly IReadOnlyList<string> All = new[]
    {
        ShortcutDetected, ShortcutBlocked, ApplicationDetected, ClipboardImageDetected,
        ScreenshotSuspected, ScreenshotDetected, ClipboardImageCleared, EnforcementFailed,
    };
}

public static class ScreenshotDetectionSources
{
    public const string Keyboard = "keyboard";
    public const string Process = "process";
    public const string Clipboard = "clipboard";
    public const string Correlation = "correlation";
    public const string Enforcement = "enforcement";
    public static readonly IReadOnlyList<string> All = new[] { Keyboard, Process, Clipboard, Correlation, Enforcement };
}

// observed: one raw signal (a keystroke, a launch, an image) -- not proof of a capture.
// suspected: signals point at a capture but do not establish it.
// confirmed: an image arrived whose provenance is a capture shortcut or a
//            catalogued capture tool. Still an inference, never a certainty.
public static class ScreenshotDetectionStatus
{
    public const string Observed = "observed";
    public const string Suspected = "suspected";
    public const string Confirmed = "confirmed";
    public static readonly IReadOnlyList<string> All = new[] { Observed, Suspected, Confirmed };
}

public static class ScreenshotConfidence
{
    public const string Low = "low";
    public const string Medium = "medium";
    public const string High = "high";
    public static readonly IReadOnlyList<string> All = new[] { Low, Medium, High };
    public static int Rank(string? c) => c switch { High => 3, Medium => 2, Low => 1, _ => 0 };
    public static string Max(string a, string b) => Rank(a) >= Rank(b) ? a : b;
}

public static class ScreenshotDecisions
{
    public const string Allow = "allow";             // recorded, no alert
    public const string Alert = "alert";             // recorded, alert
    public const string Block = "block";             // policy blocks it (see enforcement_status for what happened)
    public const string WouldBlock = "would_block";  // a block rule matched, but only monitor_screenshots applies
    public static readonly IReadOnlyList<string> All = new[] { Allow, Alert, Block, WouldBlock };
}

public static class ScreenshotEnforcementModes
{
    public const string DetectOnly = "detect_only"; // monitoring without alerts
    public const string Alert = "alert";            // monitor_screenshots
    public const string Enforce = "enforce";        // block_screenshots
    public static readonly IReadOnlyList<string> All = new[] { DetectOnly, Alert, Enforce };
}

public static class ScreenshotEnforcementActions
{
    public const string None = "none";
    public const string SuppressShortcut = "suppress_shortcut";
    public const string ClearClipboardImage = "clear_clipboard_image";
    public const string TerminateApplication = "terminate_application"; // never performed in v1 -> unsupported
    public static readonly IReadOnlyList<string> All = new[] { None, SuppressShortcut, ClearClipboardImage, TerminateApplication };
}

// not_requested: no enforcement asked for.
// confirmed: Windows confirmed the action (clipboard sequence changed and no image remains).
// unverified: the action ran but its effect cannot be confirmed (a swallowed
//             keystroke: whether the shell captured anyway is unknowable).
// failed: the action was attempted and did not take effect.
// unsupported: the policy asked for something this build does not do.
public static class ScreenshotEnforcementStatus
{
    public const string NotRequested = "not_requested";
    public const string Confirmed = "confirmed";
    public const string Unverified = "unverified";
    public const string Failed = "failed";
    public const string Unsupported = "unsupported";
    public static readonly IReadOnlyList<string> All = new[] { NotRequested, Confirmed, Unverified, Failed, Unsupported };
}

public static class ScreenshotFailureReasons
{
    public const string HelperUnavailable = "helper_unavailable";
    public const string HookNotInstalled = "hook_not_installed";
    public const string CaptureAfterBlock = "capture_after_block";
    public const string ClipboardBusy = "clipboard_busy";
    public const string ClipboardChanged = "clipboard_changed";
    public const string ClearNotConfirmed = "clear_not_confirmed";
    public const string TerminationNotSupported = "termination_not_supported";
    public const string KeyUpOnly = "key_up_only";
    public static readonly IReadOnlyList<string> All = new[]
    {
        HelperUnavailable, HookNotInstalled, CaptureAfterBlock, ClipboardBusy, ClipboardChanged, ClearNotConfirmed, TerminationNotSupported, KeyUpOnly,
    };
}

public static class ScreenshotClipboardActions
{
    public const string Log = "log";
    public const string Clear = "clear";
}

// Resolved screenshot_config, from one or both policies. When both apply,
// block_screenshots' keys win; enforcement keys come only from it.
public sealed record ScreenshotSettings(
    IReadOnlySet<string> DetectShortcuts,
    IReadOnlySet<string> BlockShortcuts,
    bool MonitorApplications,
    IReadOnlyList<ScreenshotAppRule> AllowedApplications,
    IReadOnlyList<ScreenshotAppRule> BlockedApplications,
    bool ClipboardImageDetection,
    string ClipboardImageAction,
    int CorrelationWindowSeconds,
    bool SensitiveScreenDetection,
    IReadOnlyList<string> ConfidentialKeywords,
    bool AlertsEnabled,
    string AlertMinConfidence,
    bool AlertOnApplicationLaunch,
    bool AlertOnShortcut,
    IReadOnlySet<string> ExcludedUsers)
{
    public const int DefaultCorrelationWindowSeconds = 5;
    public static readonly IReadOnlyList<string> DefaultConfidentialKeywords = new[]
    {
        "confidential", "strictly confidential", "internal use only", "restricted", "do not distribute",
    };

    public static ScreenshotSettings Default => From(null, null, blockPolicyApplies: false);

    public static ScreenshotSettings From(ScreenshotConfig? monitor, ScreenshotConfig? block, bool blockPolicyApplies)
    {
        T Pick<T>(Func<ScreenshotConfig, T?> f, T fallback) where T : class =>
            (block is not null ? f(block) : null) ?? (monitor is not null ? f(monitor) : null) ?? fallback;
        TV PickV<TV>(Func<ScreenshotConfig, TV?> f, TV fallback) where TV : struct =>
            (block is not null ? f(block) : null) ?? (monitor is not null ? f(monitor) : null) ?? fallback;

        var detect = Pick(c => c.DetectShortcuts, ScreenshotShortcuts.All.ToList())
            .Where(ScreenshotShortcuts.IsKnown).ToHashSet(StringComparer.Ordinal);
        // Enforcement keys only ever come from block_screenshots.
        var blockShortcuts = blockPolicyApplies && block?.BlockShortcuts is { } bs
            ? bs.Where(ScreenshotShortcuts.IsKnown).Where(detect.Contains).ToHashSet(StringComparer.Ordinal)
            : new HashSet<string>(StringComparer.Ordinal);
        var action = blockPolicyApplies && block?.ClipboardImageAction == ScreenshotClipboardActions.Clear
            ? ScreenshotClipboardActions.Clear
            : ScreenshotClipboardActions.Log;
        var minConfidence = Pick(c => c.AlertMinConfidence, ScreenshotConfidence.Medium);
        if (ScreenshotConfidence.Rank(minConfidence) == 0) minConfidence = ScreenshotConfidence.Medium;
        var keywords = Pick(c => c.ConfidentialKeywords, DefaultConfidentialKeywords.ToList())
            .Select(k => k.Trim()).Where(k => k.Length is > 0 and <= 64).Distinct(StringComparer.OrdinalIgnoreCase).Take(50).ToList();

        return new ScreenshotSettings(
            detect,
            blockShortcuts,
            PickV(c => c.MonitorApplications, true),
            ParseRules(Pick(c => c.AllowedApplications, new List<string>())),
            ParseRules(Pick(c => c.BlockedApplications, new List<string>())),
            PickV(c => c.ClipboardImageDetection, true),
            action,
            Math.Clamp(PickV(c => c.CorrelationWindowSeconds, DefaultCorrelationWindowSeconds), 1, 30),
            PickV(c => c.SensitiveScreenDetection, false),
            keywords,
            PickV(c => c.AlertsEnabled, true),
            minConfidence,
            PickV(c => c.AlertOnApplicationLaunch, false),
            PickV(c => c.AlertOnShortcut, false),
            Pick(c => c.ExcludedUsers, new List<string>()).Select(ScreenshotUsers.Normalize).Where(u => u.Length > 0)
                .ToHashSet(StringComparer.Ordinal));
    }

    private static List<ScreenshotAppRule> ParseRules(IEnumerable<string> raw) =>
        raw.Select(ScreenshotAppRule.TryParse).OfType<ScreenshotAppRule>().Take(200).ToList();

    public bool IsExcluded(string? userName) =>
        ExcludedUsers.Count > 0 && userName is not null && ExcludedUsers.Contains(ScreenshotUsers.Normalize(userName));
}

public static class ScreenshotUsers
{
    // "DOMAIN\alice" and "alice" are the same user for exclusion purposes
    // (same rule as print security's user lists).
    public static string Normalize(string? user)
    {
        if (string.IsNullOrWhiteSpace(user)) return "";
        var u = user.Trim();
        var slash = u.LastIndexOf('\\');
        if (slash >= 0) u = u[(slash + 1)..];
        var at = u.IndexOf('@');
        if (at > 0) u = u[..at];
        return u.ToLowerInvariant();
    }
}

// One allow/block application rule.
public sealed record ScreenshotAppRule(string Kind, string Value)
{
    public const string App = "app";
    public const string Sha256 = "sha256";
    public const string Signer = "signer";
    public const string File = "file";

    private static readonly Regex Hex64 = new("^[0-9a-f]{64}$", RegexOptions.CultureInvariant);

    public override string ToString() => $"{Kind}:{Value}";

    public static ScreenshotAppRule? TryParse(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var i = raw.IndexOf(':');
        if (i <= 0) return null;
        var kind = raw[..i].Trim().ToLowerInvariant();
        var value = raw[(i + 1)..].Trim();
        if (value.Length is 0 or > 128) return null;
        return kind switch
        {
            App when ScreenshotAppCatalogue.ByKey.ContainsKey(value.ToLowerInvariant()) => new(App, value.ToLowerInvariant()),
            Sha256 when Hex64.IsMatch(value.ToLowerInvariant()) => new(Sha256, value.ToLowerInvariant()),
            Signer => new(Signer, value),
            File => new(File, value.ToLowerInvariant()),
            _ => null,
        };
    }

    public bool Matches(ExecutableIdentity id, string? catalogueKey) => Kind switch
    {
        App => catalogueKey == Value,
        Sha256 => id.Sha256 == Value,
        // Only a signature Windows verified can satisfy a signer rule.
        Signer => id.SignatureStatus == ExecutableSignatureStatus.Valid && id.Signer is not null
                  && string.Equals(id.Signer, Value, StringComparison.OrdinalIgnoreCase),
        File => string.Equals(id.OriginalFilename, Value, StringComparison.OrdinalIgnoreCase)
                || string.Equals(id.ProcessName, Value, StringComparison.OrdinalIgnoreCase),
        _ => false,
    };
}

// The two policies resolved together, like ClipboardPolicySnapshot.
// block_screenshots implies monitoring.
public sealed record ScreenshotPolicySnapshot(
    bool MonitorPolicy,
    bool BlockPolicy,
    ScreenshotSettings Settings,
    string? MonitorPolicyId = null,
    string? BlockPolicyId = null,
    string? PolicyHash = null)
{
    public static readonly ScreenshotPolicySnapshot Off = new(false, false, ScreenshotSettings.Default);

    public bool Active => MonitorPolicy || BlockPolicy;

    public string EnforcementMode =>
        BlockPolicy ? ScreenshotEnforcementModes.Enforce
        : Settings.AlertsEnabled ? ScreenshotEnforcementModes.Alert
        : ScreenshotEnforcementModes.DetectOnly;

    public string? PolicyType => BlockPolicy ? ScreenshotPolicyTypes.Block : MonitorPolicy ? ScreenshotPolicyTypes.Monitor : null;
    public string? PolicyId => BlockPolicy ? BlockPolicyId : MonitorPolicyId;

    public static ScreenshotPolicySnapshot FromPolicies(IEnumerable<PolicyItem> policies, string? resolvedHash = null)
    {
        PolicyItem? monitor = null;
        PolicyItem? block = null;
        foreach (var p in policies)
        {
            if (!p.Enabled) continue;
            if (p.Type == ScreenshotPolicyTypes.Monitor) monitor ??= p;
            else if (p.Type == ScreenshotPolicyTypes.Block) block ??= p;
        }
        if (monitor is null && block is null) return Off;
        return new ScreenshotPolicySnapshot(monitor is not null, block is not null,
            ScreenshotSettings.From(monitor?.ScreenshotConfig, block?.ScreenshotConfig, block is not null),
            monitor?.Id, block?.Id, resolvedHash);
    }

    // What the helper needs, and nothing more (no app rules, no users).
    public HelperScreenshotPolicy? ToHelperPolicy() => !Active ? null : new HelperScreenshotPolicy(
        Settings.DetectShortcuts.OrderBy(s => s, StringComparer.Ordinal).ToList(),
        Settings.BlockShortcuts.OrderBy(s => s, StringComparer.Ordinal).ToList(),
        Settings.ClipboardImageDetection);

    // Records compare collections by reference; value equality for "did it change".
    public bool Equals(ScreenshotPolicySnapshot? other) =>
        other is not null && MonitorPolicy == other.MonitorPolicy && BlockPolicy == other.BlockPolicy
        && MonitorPolicyId == other.MonitorPolicyId && BlockPolicyId == other.BlockPolicyId && PolicyHash == other.PolicyHash;

    public override int GetHashCode() => HashCode.Combine(MonitorPolicy, BlockPolicy, MonitorPolicyId, BlockPolicyId, PolicyHash);
}

// In-memory switch PolicyWorker sets and the screenshot pipeline reads.
public class ScreenshotPolicyState
{
    private ScreenshotPolicySnapshot _current = ScreenshotPolicySnapshot.Off;
    public ScreenshotPolicySnapshot Current => Volatile.Read(ref _current);
    public event Action? Changed;

    public bool Apply(ScreenshotPolicySnapshot next)
    {
        ArgumentNullException.ThrowIfNull(next);
        var previous = Interlocked.Exchange(ref _current, next);
        var changed = !previous.Equals(next);
        if (changed) Changed?.Invoke();
        return changed;
    }
}

// What was detected, for policy evaluation.
public enum ScreenshotDetectionKind
{
    Shortcut,
    Application,
    ClipboardImage,
    Screenshot,           // a correlated suspected/confirmed capture
    EnforcementFailure,
}

public sealed record ScreenshotDetectionContext(
    ScreenshotDetectionKind Kind,
    string? UserName,
    string? Shortcut = null,
    bool ShortcutSuppressed = false,
    ExecutableIdentity? Identity = null,
    string? CatalogueKey = null,
    string Confidence = ScreenshotConfidence.Low,
    bool HasScreenshotEvidence = false);

// Module 6's structured decision. Decision is null when the event is not
// recorded at all (no policy, excluded user, a disabled detector).
public sealed record ScreenshotPolicyDecision(
    string? PolicyId,
    string? PolicyType,
    string DetectionType,
    string? Decision,
    string Reason,
    string EnforcementMode,
    string? ResolvedHash,
    string EnforcementAction,
    bool Alert,
    string? MatchedRule = null)
{
    public bool Recorded => Decision is not null;
}

public static class ScreenshotPolicyEvaluator
{
    public static ScreenshotPolicyDecision Evaluate(ScreenshotPolicySnapshot policy, ScreenshotDetectionContext ctx)
    {
        var s = policy.Settings;
        var detectionType = ctx.Kind switch
        {
            ScreenshotDetectionKind.Shortcut => "shortcut",
            ScreenshotDetectionKind.Application => "application",
            ScreenshotDetectionKind.ClipboardImage => "clipboard_image",
            ScreenshotDetectionKind.Screenshot => "screenshot",
            _ => "enforcement",
        };
        ScreenshotPolicyDecision D(string? decision, string reason, string action = ScreenshotEnforcementActions.None, bool alert = false, string? rule = null) =>
            new(policy.PolicyId, policy.PolicyType, detectionType, decision, reason, policy.EnforcementMode, policy.PolicyHash, action,
                alert && decision is not null, rule);

        if (!policy.Active) return D(null, "no_policy");
        if (s.IsExcluded(ctx.UserName)) return D(null, "excluded_user");

        switch (ctx.Kind)
        {
            case ScreenshotDetectionKind.Shortcut:
                if (ctx.Shortcut is null || !s.DetectShortcuts.Contains(ctx.Shortcut)) return D(null, "shortcut_not_monitored");
                if (ctx.ShortcutSuppressed || (policy.BlockPolicy && s.BlockShortcuts.Contains(ctx.Shortcut)))
                {
                    return D(ScreenshotDecisions.Block, "blocked_shortcut", ScreenshotEnforcementActions.SuppressShortcut, s.AlertsEnabled);
                }
                return D(s.AlertsEnabled && s.AlertOnShortcut ? ScreenshotDecisions.Alert : ScreenshotDecisions.Allow, "shortcut_monitored",
                    alert: s.AlertsEnabled && s.AlertOnShortcut);

            case ScreenshotDetectionKind.Application:
            {
                if (!s.MonitorApplications || ctx.Identity is null) return D(null, "applications_not_monitored");
                var allowed = s.AllowedApplications.FirstOrDefault(r => r.Matches(ctx.Identity, ctx.CatalogueKey));
                var blocked = s.BlockedApplications.FirstOrDefault(r => r.Matches(ctx.Identity, ctx.CatalogueKey));
                if (blocked is not null)
                {
                    // Block beats allow. v1 never terminates: the block is reported as unsupported.
                    return policy.BlockPolicy
                        ? D(ScreenshotDecisions.Block, "blocked_application", ScreenshotEnforcementActions.TerminateApplication, s.AlertsEnabled, blocked.ToString())
                        : D(ScreenshotDecisions.WouldBlock, "blocked_application", alert: s.AlertsEnabled, rule: blocked.ToString());
                }
                if (allowed is not null) return D(ScreenshotDecisions.Allow, "allowed_application", rule: allowed.ToString());
                if (ctx.CatalogueKey is null) return D(null, "not_a_screenshot_application");
                var alert = s.AlertsEnabled && s.AlertOnApplicationLaunch;
                return D(alert ? ScreenshotDecisions.Alert : ScreenshotDecisions.Allow, "known_screenshot_application", alert: alert);
            }

            case ScreenshotDetectionKind.ClipboardImage:
                if (!s.ClipboardImageDetection) return D(null, "clipboard_images_not_monitored");
                // An image on its own is never a screenshot and is never cleared.
                return D(ScreenshotDecisions.Allow, "clipboard_image");

            case ScreenshotDetectionKind.Screenshot:
            {
                // A capture made with an allowed tool is recorded, never alerted or cleared.
                if (ctx.Identity is not null
                    && s.AllowedApplications.FirstOrDefault(r => r.Matches(ctx.Identity, ctx.CatalogueKey)) is { } allowedTool
                    && !s.BlockedApplications.Any(r => r.Matches(ctx.Identity, ctx.CatalogueKey)))
                {
                    return D(ScreenshotDecisions.Allow, "allowed_application", rule: allowedTool.ToString());
                }
                var alert = s.AlertsEnabled && ScreenshotConfidence.Rank(ctx.Confidence) >= ScreenshotConfidence.Rank(s.AlertMinConfidence);
                if (policy.BlockPolicy && s.ClipboardImageAction == ScreenshotClipboardActions.Clear && ctx.HasScreenshotEvidence)
                {
                    return D(ScreenshotDecisions.Block, "clear_screenshot_from_clipboard", ScreenshotEnforcementActions.ClearClipboardImage, alert);
                }
                return D(alert ? ScreenshotDecisions.Alert : ScreenshotDecisions.Allow, "screenshot_activity", alert: alert);
            }

            default:
                // Enforcement failures are always recorded and always alert:
                // a block the admin configured did not happen.
                return D(ScreenshotDecisions.Block, "enforcement_failed", alert: true);
        }
    }
}
