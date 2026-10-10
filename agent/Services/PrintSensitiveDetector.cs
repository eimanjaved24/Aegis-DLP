namespace EndpointDlp.Agent.Services;

// Print-specific sensitive-content detection over text extracted from a
// spooled job (PrintContentInspector). Its own detector set, categories,
// findings (one per distinct masked value, with an occurrence count) and
// configuration (print_config.detectors / min_confidence) -- not the PII
// discovery engine, and no other module's policy has to be enabled.
//
// The low-level matching (regexes, Luhn / mod-97 checks, placeholder and
// "test/sample" suppression, masking) is the pure matcher already used for
// clipboard text, called with print's own settings: it is a stateless
// function, so reusing it shares only well-tested pattern code, not policy.
// Documents are long, so text is scanned in overlapping windows.
public static class PrintDetectors
{
    public const string CardNumber = ClipboardDetectors.CardNumber;
    public const string Iban = ClipboardDetectors.Iban;
    public const string BankAccount = ClipboardDetectors.BankAccount;
    public const string NationalId = ClipboardDetectors.NationalId;
    public const string Phone = ClipboardDetectors.Phone;
    public const string Email = ClipboardDetectors.Email;
    public const string Password = ClipboardDetectors.Password;
    public const string ConnectionString = ClipboardDetectors.ConnectionString;
    public const string ApiKey = ClipboardDetectors.ApiKey;
    public const string Secret = ClipboardDetectors.Secret;
    public const string Jwt = ClipboardDetectors.Jwt;
    public const string BearerToken = ClipboardDetectors.BearerToken;
    public const string PrivateKey = ClipboardDetectors.PrivateKey;

    public static readonly IReadOnlyList<string> All = new[]
    {
        CardNumber, Iban, BankAccount, NationalId, Phone, Email, Password, ConnectionString, ApiKey, Secret, Jwt, BearerToken, PrivateKey,
    };

    public static string CategoryOf(string detector) => detector switch
    {
        CardNumber or Iban or BankAccount => PrintCategories.Financial,
        NationalId => PrintCategories.Identity,
        Phone or Email => PrintCategories.Contact,
        Password or ConnectionString => PrintCategories.Credentials,
        _ => PrintCategories.Secrets,
    };

    public static string Label(string detector) => detector switch
    {
        CardNumber => "payment card number",
        Iban => "IBAN",
        BankAccount => "bank account number",
        NationalId => "national identity number",
        Phone => "phone number",
        Email => "email address",
        Password => "password",
        ConnectionString => "connection string with a password",
        ApiKey => "API key",
        Secret => "secret / access token",
        Jwt => "JSON web token",
        BearerToken => "bearer token",
        PrivateKey => "private key",
        _ => detector.Replace('_', ' '),
    };
}

public static class PrintCategories
{
    public const string Financial = "financial";
    public const string Identity = "identity";
    public const string Contact = "contact";
    public const string Credentials = "credentials";
    public const string Secrets = "secrets";

    public static readonly IReadOnlyList<string> All = new[] { Financial, Identity, Contact, Credentials, Secrets };
}

// One distinct sensitive value: masked, never raw. Count = occurrences in
// the inspected text.
public sealed record PrintFinding(string Detector, string Category, double Confidence, string MaskedValue, int Count, string Reason);

public static class PrintSensitiveDetector
{
    public const int MaxFindings = 50;
    private const int Window = ClipboardSensitiveDetector.MaxTextChars;
    private const int Overlap = 512;

    public static IReadOnlyList<PrintFinding> Detect(string? text, IReadOnlySet<string> detectors, double minConfidence)
    {
        if (string.IsNullOrWhiteSpace(text) || detectors.Count == 0) return Array.Empty<PrintFinding>();
        var settings = new ClipboardDetectionSettings(
            detectors.Where(PrintDetectors.All.Contains).ToHashSet(StringComparer.Ordinal), Math.Clamp(minConfidence, 0, 1));

        // (detector, absolute start) -> finding: an occurrence inside two
        // overlapping windows is counted once.
        var occurrences = new Dictionary<(string, int), ClipboardFinding>();
        for (var offset = 0; offset < text.Length; offset += Window - Overlap)
        {
            var length = Math.Min(Window, text.Length - offset);
            foreach (var f in ClipboardSensitiveDetector.Detect(text.Substring(offset, length), settings))
            {
                if (!PrintDetectors.All.Contains(f.Detector)) continue;
                occurrences.TryAdd((f.Detector, offset + f.Start), f);
            }
            if (offset + length >= text.Length) break;
        }

        return occurrences.Values
            .GroupBy(f => (f.Detector, f.MaskedValue))
            .Select(g =>
            {
                var best = g.OrderByDescending(f => f.Confidence).First();
                return new PrintFinding(best.Detector, PrintDetectors.CategoryOf(best.Detector), Math.Round(best.Confidence, 2),
                    best.MaskedValue, g.Count(), best.Reason);
            })
            .OrderByDescending(f => PrintRiskScorer.ContentBase(f.Detector))
            .ThenByDescending(f => f.Confidence)
            .ThenBy(f => f.MaskedValue, StringComparer.Ordinal)
            .Take(MaxFindings)
            .ToList();
    }
}
