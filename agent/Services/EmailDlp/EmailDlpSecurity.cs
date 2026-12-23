using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services.EmailDlp;

public static class EmailDlpPolicyTypes
{
    public const string EmailDlp = "email_dlp";
}

public static class EmailDlpDecisions
{
    public const string Quarantined = "quarantined";
    public const string Released = "released";
    public const string Alerted = "alerted";
    // Held in the browser before it was sent (webmail pre-send check).
    public const string Blocked = "blocked";
}

public static class EmailDlpChannels
{
    public const string PickupFolder = "pickup_folder";
    public const string GmailWeb = "gmail_web";
}

// An email_dlp policy's settings with every default applied. Mirrors the
// manager's CONFIG_DEFAULTS (lib/emailDlp.js).
public sealed record EmailDlpSettings(
    bool Quarantine,
    IReadOnlySet<string> TrustedDomains,
    IReadOnlySet<string> InternalDomains,
    int LearnTrustedAfter,
    bool NotifySender,
    IReadOnlySet<string> DetectionTypes,
    double MinConfidence)
{
    public static readonly IReadOnlyList<string> SupportedTypes = new[]
    {
        PiiDetectionTypes.CardNumber, PiiDetectionTypes.Iban, PiiDetectionTypes.BankAccount, PiiDetectionTypes.NationalId,
        PiiDetectionTypes.Phone, PiiDetectionTypes.Email, PiiDetectionTypes.PassportNumber, PiiDetectionTypes.DateOfBirth,
    };

    public static readonly IReadOnlyList<string> DefaultTypes = new[]
    {
        PiiDetectionTypes.CardNumber, PiiDetectionTypes.Iban, PiiDetectionTypes.BankAccount, PiiDetectionTypes.NationalId,
        PiiDetectionTypes.PassportNumber,
    };

    public static EmailDlpSettings Default => From(null);

    public static EmailDlpSettings From(EmailDlpConfig? c)
    {
        static HashSet<string> Domains(IEnumerable<string>? list) =>
            new((list ?? Enumerable.Empty<string>()).Select(NormalizeDomain).Where(d => d.Length > 0), StringComparer.Ordinal);
        var types = (c?.DetectionTypes is { Count: > 0 } t ? t : DefaultTypes).Where(SupportedTypes.Contains).ToHashSet(StringComparer.Ordinal);
        if (types.Count == 0) types = DefaultTypes.ToHashSet(StringComparer.Ordinal);
        return new EmailDlpSettings(
            Quarantine: c?.Action != "alert",
            TrustedDomains: Domains(c?.TrustedDomains),
            InternalDomains: Domains(c?.InternalDomains),
            LearnTrustedAfter: Math.Clamp(c?.LearnTrustedAfter ?? 3, 0, 100),
            NotifySender: c?.NotifySender ?? true,
            DetectionTypes: types,
            MinConfidence: Math.Clamp(c?.MinConfidence ?? 0.7, 0, 1));
    }

    public static string NormalizeDomain(string? d) =>
        (d ?? "").Trim().TrimStart('@').TrimEnd('.').ToLowerInvariant();

    // Only the detectors the policy asked for run.
    public PiiDiscoveryDetector.DetectorConfig DetectorConfig() => new(
        CardNumber: DetectionTypes.Contains(PiiDetectionTypes.CardNumber),
        Iban: DetectionTypes.Contains(PiiDetectionTypes.Iban),
        NationalId: DetectionTypes.Contains(PiiDetectionTypes.NationalId),
        Phone: DetectionTypes.Contains(PiiDetectionTypes.Phone),
        PassportNumber: DetectionTypes.Contains(PiiDetectionTypes.PassportNumber),
        Email: DetectionTypes.Contains(PiiDetectionTypes.Email),
        BankAccount: DetectionTypes.Contains(PiiDetectionTypes.BankAccount),
        DateOfBirth: DetectionTypes.Contains(PiiDetectionTypes.DateOfBirth),
        MinConfidence: MinConfidence);
}

public sealed record EmailDlpPolicySnapshot(bool Enabled, EmailDlpSettings Settings, string? PolicyId)
{
    public static readonly EmailDlpPolicySnapshot Off = new(false, EmailDlpSettings.Default, null);

    // The first enabled email_dlp policy the manager resolved for this endpoint.
    public static EmailDlpPolicySnapshot FromPolicies(IEnumerable<PolicyItem> policies)
    {
        var item = policies.FirstOrDefault(p => p.Type == EmailDlpPolicyTypes.EmailDlp && p.Enabled);
        return item is null ? Off : new EmailDlpPolicySnapshot(true, EmailDlpSettings.From(item.EmailDlpConfig), item.Id);
    }
}

public sealed class EmailDlpPolicyState
{
    private volatile EmailDlpPolicySnapshot _current = EmailDlpPolicySnapshot.Off;
    public EmailDlpPolicySnapshot Current => _current;
    public void Apply(EmailDlpPolicySnapshot snapshot) => _current = snapshot;
}

// Domains the endpoint has sent clean mail to, and how often. A domain counts
// as trusted once it reached the policy's learn_trusted_after. Kept in the
// agent's ProgramData folder (administrators and SYSTEM only), bounded, and
// written atomically. Only clean messages teach it, so sending sensitive data
// to a new domain never makes that domain trusted.
public sealed class RecipientTrustStore
{
    public const int MaxDomains = 5000;
    private readonly object _lock = new();
    private readonly string? _path;
    private Dictionary<string, int> _counts;

    public RecipientTrustStore(string? path)
    {
        _path = path;
        _counts = Load(path);
    }

    public static string DefaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP", "email-dlp-trust.json");

    public int CountFor(string domain)
    {
        lock (_lock) return _counts.TryGetValue(domain, out var n) ? n : 0;
    }

    public void RecordClean(IEnumerable<string> domains)
    {
        lock (_lock)
        {
            foreach (var d in domains.Distinct(StringComparer.Ordinal))
            {
                if (d == EmailDlpWorker.UnknownDomain) continue;
                if (!_counts.ContainsKey(d) && _counts.Count >= MaxDomains) continue;
                _counts[d] = _counts.TryGetValue(d, out var n) ? Math.Min(n + 1, 1_000_000) : 1;
            }
            Save();
        }
    }

    private static Dictionary<string, int> Load(string? path)
    {
        try
        {
            if (path is not null && File.Exists(path)
                && JsonSerializer.Deserialize<Dictionary<string, int>>(File.ReadAllBytes(path)) is { } d)
            {
                return new Dictionary<string, int>(d.Where(kv => kv.Value > 0).Take(MaxDomains), StringComparer.Ordinal);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { }
        return new Dictionary<string, int>(StringComparer.Ordinal);
    }

    private void Save()
    {
        if (_path is null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var tmp = _path + ".tmp";
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(_counts));
            File.Move(tmp, _path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}

public sealed record EmailDlpVerdict(
    IReadOnlyList<EmailDlpFinding> Findings,
    IReadOnlyList<string> RecipientDomains,
    IReadOnlyList<string> UntrustedDomains,
    // null = clean: release and record nothing
    string? Decision);

public static class EmailDlpDecider
{
    public const int MaxFindingTypes = 20;

    public static bool IsUnder(string domain, IReadOnlySet<string> set)
    {
        for (var d = domain; d.Length > 0;)
        {
            if (set.Contains(d)) return true;
            var dot = d.IndexOf('.');
            if (dot < 0) break;
            d = d[(dot + 1)..];
        }
        return false;
    }

    public static bool IsTrusted(string domain, EmailDlpSettings s, RecipientTrustStore trust) =>
        domain != EmailDlpWorker.UnknownDomain
        && (IsUnder(domain, s.InternalDomains) || IsUnder(domain, s.TrustedDomains)
            || (s.LearnTrustedAfter > 0 && trust.CountFor(domain) >= s.LearnTrustedAfter));

    // Findings grouped by type, keeping the first masked value as the sample.
    public static List<EmailDlpFinding> Group(IEnumerable<PiiDiscoveryDetector.DetectionMatch> matches, EmailDlpSettings s) =>
        matches.Where(m => s.DetectionTypes.Contains(m.DetectionType) && m.Confidence >= s.MinConfidence)
            .GroupBy(m => m.DetectionType, StringComparer.Ordinal)
            .Select(g => new EmailDlpFinding(g.Key, g.Count(), Sample(g.First().MaskedValue)))
            .OrderByDescending(f => f.Count).ThenBy(f => f.Type, StringComparer.Ordinal)
            .Take(MaxFindingTypes)
            .ToList();

    private static string? Sample(string? masked) =>
        string.IsNullOrEmpty(masked) ? null : masked.Length <= 64 ? masked : masked[..64];

    public static EmailDlpVerdict Decide(IReadOnlyList<EmailDlpFinding> findings, IReadOnlyList<string> recipientDomains,
        EmailDlpSettings s, RecipientTrustStore trust)
    {
        if (findings.Count == 0) return new EmailDlpVerdict(findings, recipientDomains, Array.Empty<string>(), null);
        var untrusted = recipientDomains.Where(d => !IsTrusted(d, s, trust)).ToList();
        var decision = untrusted.Count == 0 ? EmailDlpDecisions.Released
            : s.Quarantine ? EmailDlpDecisions.Quarantined : EmailDlpDecisions.Alerted;
        return new EmailDlpVerdict(findings, recipientDomains, untrusted, decision);
    }

    // A UUID derived from the message hash, so a message scanned twice is one event.
    public static string EventIdFor(string messageHash)
    {
        var b = SHA256.HashData(Encoding.UTF8.GetBytes("aegis-email-dlp|" + messageHash))[..16];
        b[6] = (byte)((b[6] & 0x0F) | 0x40);
        b[8] = (byte)((b[8] & 0x3F) | 0x80);
        var hex = Convert.ToHexString(b).ToLowerInvariant();
        return $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..]}";
    }
}

// The notice a held or flagged message's sender receives, as an RFC 5322
// message for the relay to deliver. It names the recipient domains and the
// kinds of data found -- never the message's content, subject or the masked
// values -- and is marked Auto-Submitted so mail systems do not answer it.
public static class EmailDlpNotice
{
    private static readonly IReadOnlyDictionary<string, string> Labels = new Dictionary<string, string>
    {
        [PiiDetectionTypes.CardNumber] = "card numbers",
        [PiiDetectionTypes.Iban] = "IBANs",
        [PiiDetectionTypes.BankAccount] = "bank account numbers",
        [PiiDetectionTypes.NationalId] = "national ID numbers",
        [PiiDetectionTypes.Phone] = "phone numbers",
        [PiiDetectionTypes.Email] = "email addresses",
        [PiiDetectionTypes.PassportNumber] = "passport numbers",
        [PiiDetectionTypes.DateOfBirth] = "dates of birth",
    };

    public static string Label(string type) => Labels.TryGetValue(type, out var l) ? l : type.Replace('_', ' ');

    public static byte[] Build(string senderAddress, string fromAddress, EmailDlpVerdict v, string? quarantineId, DateTimeOffset now)
    {
        var held = v.Decision == EmailDlpDecisions.Quarantined;
        var kinds = string.Join(", ", v.Findings.Select(f => $"{Label(f.Type)} ({f.Count})"));
        var subject = held
            ? "Your message was held: it contains sensitive data for an external recipient"
            : "Your message was sent, but flagged: it contains sensitive data for an external recipient";
        var body = new StringBuilder()
            .Append(held
                ? "Aegis-DLP held a message you sent because it contains sensitive data and is addressed to a domain your organisation does not trust.\r\n\r\n"
                : "Aegis-DLP let a message you sent go through, but reported it: it contains sensitive data and is addressed to a domain your organisation does not trust.\r\n\r\n")
            .Append("Sensitive data found: ").Append(kinds).Append("\r\n")
            .Append("Untrusted recipient domains: ").Append(string.Join(", ", v.UntrustedDomains)).Append("\r\n");
        if (held && quarantineId is not null) body.Append("Reference: ").Append(quarantineId).Append("\r\n");
        body.Append("\r\n").Append(held
            ? "The message has not been delivered. If it should be sent, contact your security team and quote the reference above.\r\n"
            : "No action is needed unless the data should not have been sent. If so, contact your security team.\r\n");

        var sb = new StringBuilder()
            .Append("From: Aegis-DLP <").Append(fromAddress).Append(">\r\n")
            .Append("To: <").Append(senderAddress).Append(">\r\n")
            .Append("Subject: ").Append(subject).Append("\r\n")
            .Append("Date: ").Append(now.ToString("ddd, dd MMM yyyy HH:mm:ss +0000", System.Globalization.CultureInfo.InvariantCulture)).Append("\r\n")
            .Append("Message-ID: <").Append(Guid.NewGuid().ToString("N")).Append("@aegis-dlp.invalid>\r\n")
            .Append("Auto-Submitted: auto-generated\r\n")
            .Append("X-Aegis-DLP: notice\r\n")
            .Append("MIME-Version: 1.0\r\n")
            .Append("Content-Type: text/plain; charset=utf-8\r\n")
            .Append("Content-Transfer-Encoding: 8bit\r\n")
            .Append("\r\n")
            .Append(body);
        return Encoding.UTF8.GetBytes(sb.ToString());
    }
}
