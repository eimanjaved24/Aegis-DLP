using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Clipboard security settings, content classification, destination
// applications and risk scoring. Everything clipboard decides comes from the
// clipboard policies (monitor_clipboard / block_sensitive_clipboard and their
// clipboard_config) -- never from pii_discovery or any other policy.

public sealed record ClipboardDetectionSettings(IReadOnlySet<string> EnabledDetectors, double MinConfidence)
{
    public bool Enabled(string detector) => EnabledDetectors.Contains(detector);
}

public static class ClipboardHandling
{
    public const string Ignore = "ignore"; // not detected / not reported
    public const string Log = "log";       // reported, paste allowed
    public const string Block = "block";   // reported, paste blocked while block_sensitive_clipboard is on

    public static readonly IReadOnlyList<string> All = new[] { Ignore, Log, Block };

    // Defaults: secrets, credentials, payment data and authentication codes
    // are blocked; identity data (an email address, a phone number) and the
    // rest are logged -- blocking every pasted email address would make the
    // control unusable.
    public static readonly IReadOnlyDictionary<string, string> Defaults = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        [ClipboardCategories.Credentials] = Block,
        [ClipboardCategories.Secrets] = Block,
        [ClipboardCategories.Financial] = Block,
        [ClipboardCategories.Authentication] = Block,
        [ClipboardCategories.Identity] = Log,
        [ClipboardCategories.Urls] = Log,
        [ClipboardCategories.Files] = Log,
        // Off by default: copying a screenshot is not, by itself, sensitive,
        // and images are never read (no OCR) -- only their size is known.
        [ClipboardCategories.Images] = Ignore,
    };
}

public static class ClipboardBlockModes
{
    public const string Everywhere = "everywhere";           // block sensitive pastes except into allowed apps
    public const string ListedAppsOnly = "listed_apps_only"; // block only into blocked apps
}

public static class ClipboardEnforcement
{
    public const string Keyboard = "keyboard";                           // keyboard paste hook only
    public const string KeyboardAndClipboard = "keyboard_and_clipboard"; // + clipboard guard (delayed rendering)
}

// The effective clipboard settings (from clipboard_config, defaults filled in).
public sealed record ClipboardSecuritySettings(
    ClipboardDetectionSettings Detection,
    int MinRisk,
    IReadOnlyDictionary<string, string> Handling,
    string BlockMode,
    IReadOnlyList<string> AllowedApps,
    IReadOnlyList<string> BlockedApps,
    bool IncludeFileNames,
    string Enforcement)
{
    public const double DefaultMinConfidence = 0.5;

    public static readonly ClipboardSecuritySettings Default = From(null, null);

    // Value identity of the settings (records compare collections by
    // reference): equal settings from two policy syncs compare equal.
    public string Fingerprint =>
        string.Join("|",
            string.Join(",", Detection.EnabledDetectors.OrderBy(d => d, StringComparer.Ordinal)),
            Detection.MinConfidence.ToString("0.00", System.Globalization.CultureInfo.InvariantCulture),
            MinRisk,
            string.Join(",", Handling.OrderBy(h => h.Key, StringComparer.Ordinal).Select(h => h.Key + "=" + h.Value)),
            BlockMode, string.Join(",", AllowedApps), string.Join(",", BlockedApps), IncludeFileNames, Enforcement);

    public bool Equals(ClipboardSecuritySettings? other) => other is not null && Fingerprint == other.Fingerprint;

    public override int GetHashCode() => Fingerprint.GetHashCode(StringComparison.Ordinal);

    // What the helper needs to apply the destination rules at paste time.
    public HelperPastePolicy ToHelperPastePolicy() =>
        new(BlockMode, AllowedApps.ToList(), BlockedApps.ToList(), GuardClipboard: Enforcement == ClipboardEnforcement.KeyboardAndClipboard);

    public string HandlingFor(string category) =>
        Handling.TryGetValue(category, out var h) ? h : ClipboardHandling.Log;

    // Detection-side keys from the monitoring policy's config (else the
    // blocking policy's); blocking-side keys (mode, app lists, enforcement)
    // from the blocking policy's config (else the monitoring policy's).
    public static ClipboardSecuritySettings From(ClipboardConfig? detectionConfig, ClipboardConfig? blockingConfig)
    {
        var d = detectionConfig ?? blockingConfig;
        var b = blockingConfig ?? detectionConfig;
        var enabled = d?.Detectors is { } list
            ? list.Where(ClipboardDetectors.All.Contains).ToHashSet(StringComparer.Ordinal)
            : ClipboardDetectors.All.ToHashSet(StringComparer.Ordinal);
        var handling = new Dictionary<string, string>(ClipboardHandling.Defaults, StringComparer.Ordinal);
        foreach (var (category, value) in d?.Handling ?? new Dictionary<string, string>())
        {
            if (ClipboardCategories.Handled.Contains(category) && ClipboardHandling.All.Contains(value)) handling[category] = value;
        }
        foreach (var (category, value) in handling.ToList())
        {
            if (value == ClipboardHandling.Ignore)
            {
                // ignoring a category switches its detectors off entirely
                foreach (var det in ClipboardDetectors.All.Where(x => ClipboardDetectors.CategoryOf(x) == category)) enabled.Remove(det);
            }
        }
        return new ClipboardSecuritySettings(
            new ClipboardDetectionSettings(enabled,
                d?.MinConfidence is { } mc && double.IsFinite(mc) ? Math.Clamp(mc, 0, 1) : DefaultMinConfidence),
            d?.MinRisk is { } mr ? Math.Clamp(mr, 0, 100) : 0,
            handling,
            b?.PasteBlockMode == ClipboardBlockModes.ListedAppsOnly ? ClipboardBlockModes.ListedAppsOnly : ClipboardBlockModes.Everywhere,
            NormalizeApps(b?.AllowedApps),
            NormalizeApps(b?.BlockedApps),
            d?.IncludeFileNames ?? false,
            b?.PasteEnforcement == ClipboardEnforcement.Keyboard ? ClipboardEnforcement.Keyboard : ClipboardEnforcement.KeyboardAndClipboard);
    }

    private static IReadOnlyList<string> NormalizeApps(IEnumerable<string>? apps) =>
        (apps ?? Array.Empty<string>()).Select(ClipboardApplications.Normalize).Where(a => a != ClipboardApplications.Unknown)
            .Distinct(StringComparer.Ordinal).OrderBy(a => a, StringComparer.Ordinal).Take(200).ToList();
}

// --- content classification ---------------------------------------------------------------

public static class ClipboardContentKinds
{
    public const string Text = "text";
    public const string Url = "url";
    public const string Files = "files";
    public const string Image = "image";
    public const string Html = "html";
    public const string Rtf = "rtf";
    public const string Mixed = "mixed";
    public const string Unknown = "unknown";
    public const string Excluded = "excluded"; // the source asked monitors to skip it (password managers)

    public static readonly IReadOnlyList<string> All = new[] { Text, Url, Files, Image, Html, Rtf, Mixed, Unknown, Excluded };
}

public static class ClipboardTextTypes
{
    public const string OrdinaryText = "ordinary_text";
    public const string Email = "email";
    public const string Phone = "phone";
    public const string NationalId = "national_id";
    public const string Card = "card";
    public const string Iban = "iban";
    public const string BankAccount = "bank_account";
    public const string Credential = "credential";
    public const string Secret = "secret";
    public const string ApiKey = "api_key";
    public const string Token = "token";
    public const string PrivateKey = "private_key";
    public const string Otp = "otp";
    public const string SourceCode = "source_code";
    public const string Url = "url";
    public const string StructuredData = "structured_data";
    public const string None = "none";
    public const string Unknown = "unknown";

    public static readonly IReadOnlyList<string> All = new[]
    {
        OrdinaryText, Email, Phone, NationalId, Card, Iban, BankAccount, Credential, Secret, ApiKey, Token, PrivateKey, Otp,
        SourceCode, Url, StructuredData, None, Unknown,
    };
}

public sealed record ClipboardClassification(string ContentKind, string TextType, int Size);

public static class ClipboardContentClassifier
{
    private static readonly Regex SingleUrl = new(@"^\s*(?:https?://|www\.)\S+\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly Regex CodeTokens = new(
        @"(?:^|\s)(?:function|def|class|import|from|return|public|private|static|void|const|let|var|using|namespace|#include|package|func|fn|elif|lambda)\b|[{};]\s*$|=>|\)\s*\{|^\s*(?://|#)",
        RegexOptions.Multiline | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(250));

    public static ClipboardClassification Classify(ClipboardFormatInfo formats, string? text, IReadOnlyList<ClipboardFinding> findings)
    {
        string kind;
        if (formats.Excluded) kind = ClipboardContentKinds.Excluded;
        else if (formats.HasFiles) kind = formats.HasImage || formats.HasUnicodeText ? ClipboardContentKinds.Mixed : ClipboardContentKinds.Files;
        else if (formats.HasImage) kind = formats.HasUnicodeText || formats.HasAnsiText || formats.HasHtml ? ClipboardContentKinds.Mixed : ClipboardContentKinds.Image;
        else if (formats.HasRtf) kind = ClipboardContentKinds.Rtf;
        else if (formats.HasHtml) kind = ClipboardContentKinds.Html;
        else if (formats.HasUnicodeText || formats.HasAnsiText) kind = text is not null && SingleUrl.IsMatch(text) ? ClipboardContentKinds.Url : ClipboardContentKinds.Text;
        else kind = ClipboardContentKinds.Unknown;

        return new ClipboardClassification(kind, TextType(text, findings), text?.Length ?? 0);
    }

    internal static string TextType(string? text, IReadOnlyList<ClipboardFinding> findings)
    {
        if (string.IsNullOrWhiteSpace(text)) return ClipboardTextTypes.None;
        var top = findings.OrderByDescending(f => RankOf(f.Detector)).ThenByDescending(f => f.Confidence).FirstOrDefault();
        if (top is not null)
        {
            return top.Detector switch
            {
                ClipboardDetectors.PrivateKey => ClipboardTextTypes.PrivateKey,
                ClipboardDetectors.ApiKey => ClipboardTextTypes.ApiKey,
                ClipboardDetectors.Jwt or ClipboardDetectors.BearerToken => ClipboardTextTypes.Token,
                ClipboardDetectors.Secret => ClipboardTextTypes.Secret,
                ClipboardDetectors.Password or ClipboardDetectors.ConnectionString => ClipboardTextTypes.Credential,
                ClipboardDetectors.Otp or ClipboardDetectors.RecoveryCodes => ClipboardTextTypes.Otp,
                ClipboardDetectors.CardNumber => ClipboardTextTypes.Card,
                ClipboardDetectors.Iban => ClipboardTextTypes.Iban,
                ClipboardDetectors.BankAccount => ClipboardTextTypes.BankAccount,
                ClipboardDetectors.NationalId => ClipboardTextTypes.NationalId,
                ClipboardDetectors.Phone => ClipboardTextTypes.Phone,
                ClipboardDetectors.Email => ClipboardTextTypes.Email,
                ClipboardDetectors.SuspiciousUrl => ClipboardTextTypes.Url,
                _ => ClipboardTextTypes.Unknown,
            };
        }
        if (SingleUrl.IsMatch(text)) return ClipboardTextTypes.Url;
        if (LooksLikeStructuredData(text)) return ClipboardTextTypes.StructuredData;
        if (LooksLikeCode(text)) return ClipboardTextTypes.SourceCode;
        return ClipboardTextTypes.OrdinaryText;
    }

    private static int RankOf(string detector) => detector switch
    {
        ClipboardDetectors.PrivateKey => 9,
        ClipboardDetectors.ApiKey or ClipboardDetectors.Jwt or ClipboardDetectors.BearerToken or ClipboardDetectors.Secret => 8,
        ClipboardDetectors.Password or ClipboardDetectors.ConnectionString => 7,
        ClipboardDetectors.CardNumber or ClipboardDetectors.Iban or ClipboardDetectors.BankAccount => 6,
        ClipboardDetectors.Otp or ClipboardDetectors.RecoveryCodes => 5,
        ClipboardDetectors.NationalId => 4,
        ClipboardDetectors.SuspiciousUrl => 3,
        _ => 1,
    };

    internal static bool LooksLikeCode(string text)
    {
        var lines = text.Split('\n').Where(l => l.Trim().Length > 0).Take(400).ToList();
        if (lines.Count < 2) return false;
        try
        {
            var codey = lines.Count(l => CodeTokens.IsMatch(l));
            return codey >= 2 && codey >= lines.Count * 0.3;
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    // CSV/TSV with a consistent column count over 10+ rows, or a JSON array.
    internal static bool LooksLikeStructuredData(string text)
    {
        var t = text.TrimStart();
        if ((t.StartsWith('[') || t.StartsWith('{')) && text.Length > 500 && text.Count(c => c == '{') >= 10) return true;
        var lines = text.Split('\n').Where(l => l.Trim().Length > 0).Take(200).ToList();
        if (lines.Count < 10) return false;
        foreach (var sep in new[] { ',', '\t', ';', '|' })
        {
            var counts = lines.Select(l => l.Count(c => c == sep)).ToList();
            if (counts[0] >= 2 && counts.Count(c => c == counts[0]) >= lines.Count * 0.8) return true;
        }
        return false;
    }
}

// --- destination applications ------------------------------------------------------------

public static class ClipboardApplications
{
    public const string Unknown = "unknown";

    public static class Categories
    {
        public const string Browser = "browser";
        public const string Terminal = "terminal";
        public const string RemoteDesktop = "remote_desktop";
        public const string Messaging = "messaging";
        public const string Email = "email";
        public const string CloudStorage = "cloud_storage";
        public const string Office = "office";
        public const string Ide = "ide";
        public const string Other = "other";
        public const string Unknown = "unknown";

        public static readonly IReadOnlyList<string> All = new[] { Browser, Terminal, RemoteDesktop, Messaging, Email, CloudStorage, Office, Ide, Other, Unknown };
    }

    private static readonly Dictionary<string, string> CategoryByExe = new(StringComparer.Ordinal)
    {
        ["chrome.exe"] = Categories.Browser, ["msedge.exe"] = Categories.Browser, ["firefox.exe"] = Categories.Browser,
        ["brave.exe"] = Categories.Browser, ["opera.exe"] = Categories.Browser, ["vivaldi.exe"] = Categories.Browser,
        ["iexplore.exe"] = Categories.Browser, ["arc.exe"] = Categories.Browser,
        ["cmd.exe"] = Categories.Terminal, ["powershell.exe"] = Categories.Terminal, ["pwsh.exe"] = Categories.Terminal,
        ["windowsterminal.exe"] = Categories.Terminal, ["wt.exe"] = Categories.Terminal, ["conhost.exe"] = Categories.Terminal,
        ["bash.exe"] = Categories.Terminal, ["wsl.exe"] = Categories.Terminal, ["mintty.exe"] = Categories.Terminal,
        ["putty.exe"] = Categories.Terminal, ["kitty.exe"] = Categories.Terminal, ["openconsole.exe"] = Categories.Terminal,
        ["mstsc.exe"] = Categories.RemoteDesktop, ["msrdc.exe"] = Categories.RemoteDesktop, ["anydesk.exe"] = Categories.RemoteDesktop,
        ["teamviewer.exe"] = Categories.RemoteDesktop, ["vncviewer.exe"] = Categories.RemoteDesktop, ["rdcman.exe"] = Categories.RemoteDesktop,
        ["parsecd.exe"] = Categories.RemoteDesktop,
        ["slack.exe"] = Categories.Messaging, ["teams.exe"] = Categories.Messaging, ["ms-teams.exe"] = Categories.Messaging,
        ["whatsapp.exe"] = Categories.Messaging, ["telegram.exe"] = Categories.Messaging, ["discord.exe"] = Categories.Messaging,
        ["signal.exe"] = Categories.Messaging, ["zoom.exe"] = Categories.Messaging, ["skype.exe"] = Categories.Messaging,
        ["outlook.exe"] = Categories.Email, ["olk.exe"] = Categories.Email, ["thunderbird.exe"] = Categories.Email, ["hxoutlook.exe"] = Categories.Email,
        ["onedrive.exe"] = Categories.CloudStorage, ["dropbox.exe"] = Categories.CloudStorage, ["googledrivefs.exe"] = Categories.CloudStorage,
        ["box.exe"] = Categories.CloudStorage, ["megasync.exe"] = Categories.CloudStorage,
        ["winword.exe"] = Categories.Office, ["excel.exe"] = Categories.Office, ["powerpnt.exe"] = Categories.Office,
        ["onenote.exe"] = Categories.Office, ["notepad.exe"] = Categories.Office, ["notepad++.exe"] = Categories.Office,
        ["wordpad.exe"] = Categories.Office, ["acrord32.exe"] = Categories.Office,
        ["code.exe"] = Categories.Ide, ["devenv.exe"] = Categories.Ide, ["rider64.exe"] = Categories.Ide, ["idea64.exe"] = Categories.Ide,
        ["pycharm64.exe"] = Categories.Ide, ["sublime_text.exe"] = Categories.Ide, ["cursor.exe"] = Categories.Ide,
    };

    // "C:\Program Files\Google\Chrome\chrome.exe", "Chrome", "CHROME.EXE"
    // -> "chrome.exe". Executable name only; anything unusable -> "unknown".
    public static string Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Trim().Equals(Unknown, StringComparison.OrdinalIgnoreCase)) return Unknown;
        var name = value.Trim().Replace('/', '\\');
        name = name[(name.LastIndexOf('\\') + 1)..].ToLowerInvariant();
        if (!name.EndsWith(".exe", StringComparison.Ordinal)) name += ".exe";
        return name.Length is > 4 and <= 64 && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or '+' or ' ')
            ? name
            : Unknown;
    }

    public static string CategoryOf(string? exe)
    {
        var n = Normalize(exe);
        return n == Unknown ? Categories.Unknown : CategoryByExe.GetValueOrDefault(n, Categories.Other);
    }

    public enum Decision { Allow, Block }

    public sealed record AppDecision(Decision Decision, string Reason);

    // Precedence for sensitive content (handling = block):
    //   1. destination in blocked_apps   -> block   ("blocked_app")
    //   2. destination in allowed_apps   -> allow   ("allowed_app")
    //   3. paste_block_mode everywhere   -> block   ("default_block")
    //      paste_block_mode listed_apps_only -> allow ("default_allow")
    // An unidentifiable destination ("unknown") falls through to step 3.
    public static AppDecision Decide(string? destination, IReadOnlyList<string> blockedApps, IReadOnlyList<string> allowedApps, string blockMode)
    {
        var d = Normalize(destination);
        if (d != Unknown && blockedApps.Contains(d)) return new AppDecision(Decision.Block, "blocked_app");
        if (d != Unknown && allowedApps.Contains(d)) return new AppDecision(Decision.Allow, "allowed_app");
        return blockMode == ClipboardBlockModes.ListedAppsOnly
            ? new AppDecision(Decision.Allow, "default_allow")
            : new AppDecision(Decision.Block, "default_block");
    }
}

// --- risk scoring --------------------------------------------------------------------------

public static class ClipboardOperations
{
    public const string Copy = "copy";
    public const string Paste = "paste";
    public const string PasteBlocked = "paste_blocked";
}

public sealed record ClipboardRiskReason(string Code, int Points);

public sealed record ClipboardRiskResult(int Score, string Band, double Confidence, IReadOnlyList<ClipboardRiskReason> Reasons);

public sealed record ClipboardBehavior(int RecentSensitiveCopies, int RecentSensitivePastes, bool RapidCopyPaste, bool LargeVolume);

// How dangerous a clipboard event is (0-100), deterministic and explained:
//
//   content    the most dangerous finding's base, scaled by its confidence
//              (0.5 + 0.5 x confidence):  private key 60 | secret / API key /
//              token / credential 55 | card 50 | IBAN / bank account 45 |
//              CNIC / OTP / recovery codes 40 | sensitive file 35 |
//              suspicious URL 35 | phone / email 15 | ordinary content 0
//   operation  copy +0 | paste +10 | blocked paste +15
//   destination (pastes)  explicitly blocked app +20 | terminal / remote
//              desktop +15 | browser / messaging / email / cloud storage +10 |
//              unknown +10 | explicitly allowed app -10
//   behaviour  3+ sensitive copies in 10 min +10 | 3+ sensitive pastes in
//              10 min +10 | paste within 10 s of the copy +5 | large volume
//              (> 10k chars, > 20 findings or > 10 files) +10
//
// No findings -> 0. Bounded 0-100; while the event's confidence is below 0.5 the score is
// capped at 49 (medium) -- a weak finding never becomes high or critical.
// Bands: low 0-24, medium 25-49, high 50-74, critical 75-100.
public static class ClipboardRiskScorer
{
    public static string BandOf(int score) => score switch
    {
        >= 75 => "critical",
        >= 50 => "high",
        >= 25 => "medium",
        _ => "low",
    };

    public static int ContentBase(string detector) => detector switch
    {
        ClipboardDetectors.PrivateKey => 60,
        ClipboardDetectors.ApiKey or ClipboardDetectors.Secret or ClipboardDetectors.Jwt or ClipboardDetectors.BearerToken
            or ClipboardDetectors.Password or ClipboardDetectors.ConnectionString => 55,
        ClipboardDetectors.CardNumber => 50,
        ClipboardDetectors.Iban or ClipboardDetectors.BankAccount => 45,
        ClipboardDetectors.NationalId or ClipboardDetectors.Otp or ClipboardDetectors.RecoveryCodes => 40,
        ClipboardDetectors.SensitiveFile or ClipboardDetectors.SuspiciousUrl => 35,
        ClipboardDetectors.Image => 20,
        ClipboardDetectors.Phone or ClipboardDetectors.Email => 15,
        _ => 0,
    };

    public static ClipboardRiskResult Score(
        IReadOnlyList<ClipboardFinding> findings, string operation, string? destination, ClipboardApplications.AppDecision? appDecision,
        ClipboardBehavior behavior)
    {
        if (findings.Count == 0)
        {
            // No sensitive content, no risk: operation, destination and
            // behaviour only ever add to a finding's risk.
            return new ClipboardRiskResult(0, BandOf(0), 0, Array.Empty<ClipboardRiskReason>());
        }
        var reasons = new List<ClipboardRiskReason>();
        // Confidence of the event: noisy-OR across findings.
        var confidence = findings.Count == 0 ? 0 : Math.Round(1 - findings.Aggregate(1.0, (acc, f) => acc * (1 - Math.Clamp(f.Confidence, 0, 0.999))), 2);

        var top = findings.OrderByDescending(f => ContentBase(f.Detector) * (0.5 + 0.5 * f.Confidence)).FirstOrDefault();
        if (top is not null)
        {
            var points = (int)Math.Round(ContentBase(top.Detector) * (0.5 + 0.5 * top.Confidence));
            if (points > 0) reasons.Add(new ClipboardRiskReason($"content:{top.Detector}", points));
        }

        if (operation == ClipboardOperations.Paste) reasons.Add(new("operation:paste", 10));
        else if (operation == ClipboardOperations.PasteBlocked) reasons.Add(new("operation:paste_blocked", 15));

        if (operation != ClipboardOperations.Copy)
        {
            var category = ClipboardApplications.CategoryOf(destination);
            if (appDecision?.Reason == "blocked_app") reasons.Add(new("destination:blocked_app", 20));
            else if (appDecision?.Reason == "allowed_app") reasons.Add(new("destination:allowed_app", -10));
            else if (category is ClipboardApplications.Categories.Terminal or ClipboardApplications.Categories.RemoteDesktop)
                reasons.Add(new($"destination:{category}", 15));
            else if (category is ClipboardApplications.Categories.Browser or ClipboardApplications.Categories.Messaging
                     or ClipboardApplications.Categories.Email or ClipboardApplications.Categories.CloudStorage or ClipboardApplications.Categories.Unknown)
                reasons.Add(new($"destination:{category}", 10));
        }

        if (findings.Count > 0)
        {
            if (behavior.RecentSensitiveCopies >= 3) reasons.Add(new("behavior:repeated_sensitive_copies", 10));
            if (behavior.RecentSensitivePastes >= 3) reasons.Add(new("behavior:repeated_sensitive_pastes", 10));
            if (behavior.RapidCopyPaste && operation != ClipboardOperations.Copy) reasons.Add(new("behavior:rapid_copy_paste", 5));
            if (behavior.LargeVolume) reasons.Add(new("behavior:large_volume", 10));
        }

        var score = Math.Clamp(reasons.Sum(r => r.Points), 0, 100);
        if (confidence < 0.5) score = Math.Min(score, 49);
        return new ClipboardRiskResult(score, BandOf(score), confidence, reasons);
    }
}
