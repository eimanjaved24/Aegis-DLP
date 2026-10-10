using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

// Clipboard security's own sensitive-content detection. Deliberately
// independent of the PII discovery engine (PiiDiscoveryDetector) and of the
// pii_discovery policy: clipboard has different needs (secrets, tokens,
// private keys, OTPs, connection strings matter more on a clipboard than in
// files at rest) and its own settings (clipboard_config on the clipboard
// policies). Nothing here reads a PII policy or calls the PII detector.
//
// Every detector is local, deterministic and bounded (compiled regexes with
// match timeouts, capped input and match counts). A finding carries only a
// masked value -- never the raw secret -- plus the detector's confidence and
// a short reason.
public static class ClipboardDetectors
{
    // financial
    public const string CardNumber = "card_number";
    public const string Iban = "iban";
    public const string BankAccount = "bank_account";
    // identity
    public const string NationalId = "national_id";
    public const string Phone = "phone";
    public const string Email = "email";
    // credentials
    public const string Password = "password";
    public const string ConnectionString = "connection_string";
    // secrets
    public const string ApiKey = "api_key";
    public const string Secret = "secret";
    public const string Jwt = "jwt";
    public const string BearerToken = "bearer_token";
    public const string PrivateKey = "private_key";
    // authentication
    public const string Otp = "otp";
    public const string RecoveryCodes = "recovery_codes";
    // other
    public const string SuspiciousUrl = "suspicious_url";
    public const string SensitiveFile = "sensitive_file";
    public const string Image = "image";

    public static readonly IReadOnlyList<string> All = new[]
    {
        CardNumber, Iban, BankAccount, NationalId, Phone, Email, Password, ConnectionString, ApiKey, Secret, Jwt,
        BearerToken, PrivateKey, Otp, RecoveryCodes, SuspiciousUrl, SensitiveFile, Image,
    };

    public static string CategoryOf(string detector) => detector switch
    {
        CardNumber or Iban or BankAccount => ClipboardCategories.Financial,
        NationalId or Phone or Email => ClipboardCategories.Identity,
        Password or ConnectionString => ClipboardCategories.Credentials,
        ApiKey or Secret or Jwt or BearerToken or PrivateKey => ClipboardCategories.Secrets,
        Otp or RecoveryCodes => ClipboardCategories.Authentication,
        SuspiciousUrl => ClipboardCategories.Urls,
        SensitiveFile => ClipboardCategories.Files,
        Image => ClipboardCategories.Images,
        _ => ClipboardCategories.Other,
    };
}

public static class ClipboardCategories
{
    public const string Credentials = "credentials";
    public const string Secrets = "secrets";
    public const string Financial = "financial";
    public const string Identity = "identity";
    public const string Authentication = "authentication";
    public const string Urls = "urls";
    public const string Files = "files";
    public const string Images = "images";
    public const string Other = "other";

    public static readonly IReadOnlyList<string> Handled = new[] { Credentials, Secrets, Financial, Identity, Authentication, Urls, Files, Images };
}

public sealed record ClipboardFinding(
    string Detector,
    string Category,
    double Confidence,
    string MaskedValue,
    string Reason,
    int Start = 0,
    int End = 0);

public static class ClipboardSensitiveDetector
{
    public const int MaxTextChars = 100_000;
    public const int MaxFindingsPerDetector = 50;
    public const int MaxFindings = 200;
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(250);
    private const RegexOptions O = RegexOptions.Compiled | RegexOptions.CultureInvariant;
    private const RegexOptions OI = O | RegexOptions.IgnoreCase;

    // --- financial --------------------------------------------------------------------------

    // 13-19 digits, single space/dash separators allowed.
    private static readonly Regex Card = new(@"(?<![\d\-])\d(?:[ \-]?\d){12,18}(?![\d\-])", O, Timeout);
    private static readonly Regex CardContext = new(@"\b(?:card|credit|debit|visa|master ?card|amex|american express|discover|cvv|cvc|expir(?:y|es|ation)|exp\b|pan\b)", OI, Timeout);
    // Published processor test numbers: Luhn-valid, never real cards.
    private static readonly HashSet<string> TestCards = new(StringComparer.Ordinal)
    {
        "4111111111111111", "4242424242424242", "4012888888881881", "4000056655665556", "5555555555554444",
        "5105105105105100", "2223003122003222", "378282246310005", "371449635398431", "6011111111111117",
        "6011000990139424", "3530111333300000", "30569309025904", "4000000000000002",
    };
    private static readonly Regex Iban = new(@"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b", OI, Timeout);
    private static readonly Regex BankAccount = new(
        @"\b(?:bank\s+)?(?:account|acct|a/c)\s*(?:number|no\.?|num|#)\s*[:#=\-]?\s*(?<v>\d(?:[ \-]?\d){7,19})(?![\d\-])", OI, Timeout);

    // --- identity ---------------------------------------------------------------------------

    private static readonly Regex CnicDashed = new(@"(?<![\d\-])\d{5}-\d{7}-\d(?![\d\-])", O, Timeout);
    private static readonly Regex CnicContextual = new(@"\b(?:cnic|nicop|nic|national\s+id(?:entity)?(?:\s+card)?)\b\D{0,15}(?<v>\d{13})(?!\d)", OI, Timeout);
    private static readonly Regex PhonePk = new(@"(?:(?<![\w+])\+92|(?<!\d)0)[ \-]?3\d{2}[ \-]?\d{7}(?!\d)", O, Timeout);
    private static readonly Regex PhoneIntl = new(@"(?<![\w+])\+[1-9]\d{0,2}(?>(?:[ .\-]?\(?\d{1,4}\)?){2,5})(?![\d\w])", O, Timeout);
    private static readonly Regex PhoneContext = new(@"\b(?:phone|tel|mobile|cell|whatsapp|contact|call)\b", OI, Timeout);
    private static readonly Regex Email = new(
        @"(?<![\w.%+\-])[A-Za-z0-9_%+\-](?:[A-Za-z0-9._%+\-]{0,62}[A-Za-z0-9_%+\-])?@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,24}(?![\w\-])", O, Timeout);

    // --- credentials -----------------------------------------------------------------------

    // "password: X", "pwd=X", "my password is X". The value must look like a
    // literal (no code expression, variable reference or placeholder).
    private static readonly Regex Password = new(
        @"(?<![A-Za-z0-9])(?:password|passwd|pwd|passphrase|passcode|pass)\b[""']?\s*(?:[:=]{1,2}|\bis\b)\s*(?<q>[""'`]?)(?<v>[^\s""'`,;(){}\[\]<>]{6,128})\k<q>", OI, Timeout);
    // URI credentials (postgres://user:pass@host) and ADO-style Password=...;
    private static readonly Regex UriCredentials = new(@"\b[a-z][a-z0-9+.\-]{1,20}://[^\s/:@]{1,64}:(?<v>[^\s/@]{3,128})@[^\s/]{1,253}", OI, Timeout);
    private static readonly Regex AdoPassword = new(@"(?:^|;)\s*(?:password|pwd)\s*=\s*(?<v>[^;\s]{3,128})", OI | RegexOptions.Multiline, Timeout);
    private static readonly Regex AdoMarker = new(@"\b(?:server|data source|host|user id|uid|initial catalog|database)\s*=", OI, Timeout);

    // --- secrets ------------------------------------------------------------------------------

    private static readonly (string Name, Regex Pattern, double Confidence)[] KeyPatterns =
    {
        ("AWS access key", new Regex(@"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", O, Timeout), 0.95),
        ("GitHub token", new Regex(@"\bgh[pousr]_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b", O, Timeout), 0.97),
        ("GitLab token", new Regex(@"\bglpat-[A-Za-z0-9_\-]{20,}\b", O, Timeout), 0.95),
        ("Slack token", new Regex(@"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b", O, Timeout), 0.95),
        ("Google API key", new Regex(@"\bAIza[0-9A-Za-z_\-]{35}\b", O, Timeout), 0.9),
        ("Stripe key", new Regex(@"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b", O, Timeout), 0.95),
        ("Stripe test key", new Regex(@"\b(?:sk|rk)_test_[0-9A-Za-z]{16,}\b", O, Timeout), 0.6),
        ("OpenAI-style key", new Regex(@"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b", O, Timeout), 0.85),
        ("npm token", new Regex(@"\bnpm_[A-Za-z0-9]{36}\b", O, Timeout), 0.9),
        ("SendGrid key", new Regex(@"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", O, Timeout), 0.95),
        ("Azure storage key", new Regex(@"\bAccountKey=[A-Za-z0-9+/]{40,}={0,2}", O, Timeout), 0.9),
    };
    private static readonly Regex GenericSecret = new(
        @"\b(?:secret|token|api[_\-]?key|apikey|access[_\-]?key|secret[_\-]?key|client[_\-]?secret|auth[_\-]?token|access[_\-]?token|refresh[_\-]?token|private[_\-]?key)\b[""']?\s*[:=]{1,2}\s*(?<q>[""'`]?)(?<v>[A-Za-z0-9+/=_\-.]{16,256})\k<q>",
        OI, Timeout);
    private static readonly Regex JwtPattern = new(@"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", O, Timeout);
    private static readonly Regex Bearer = new(@"\bBearer\s+(?<v>[A-Za-z0-9\-._~+/]{20,}=*)", O, Timeout);
    private static readonly Regex PrivateKeyMarker = new(
        @"-----BEGIN (?<kind>(?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----", O, Timeout);

    // --- authentication --------------------------------------------------------------------

    private static readonly Regex Otp = new(
        @"\b(?:otp|one[\- ]time (?:pass(?:word|code)|code|pin)|verification code|security code|2fa code|authentication code|login code|sign[\- ]in code|confirmation code)\b\D{0,24}(?<v>\d{4,8})(?!\d)", OI, Timeout);
    private static readonly Regex RecoveryHeader = new(@"\b(?:recovery|backup|2fa|two[\- ]factor)\s+codes?\b", OI, Timeout);
    private static readonly Regex RecoveryCode = new(@"\b(?:[a-z0-9]{4,5}-[a-z0-9]{4,5}|\d{8,10}|[a-z0-9]{10})\b", OI, Timeout);

    // --- placeholders / code ----------------------------------------------------------------

    private static readonly Regex Placeholder = new(
        @"^(?:\$|%|\{|<|\[)|[}>\]]$|^(?:true|false|null|none|nil|undefined|changeme|change_?me|password\d?|passw0rd|secret|token|example|sample|dummy|placeholder|your[_\-]?\w+|xxx+|\*+|\.{3}|todo|tbd|redacted|hidden|masked|test\w*)$|^(?:process\.env|os\.environ|env\.|config\.|settings\.|self\.|this\.|getenv)",
        OI, Timeout);
    private static readonly Regex NegativeContext = new(@"\b(?:test|sample|dummy|example|placeholder|fake|mock|demo|fixture)\b", OI, Timeout);

    public static IReadOnlyList<ClipboardFinding> Detect(string? text, ClipboardDetectionSettings settings, Func<string, IReadOnlyList<ClipboardFinding>>? urlAnalyzer = null)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return Array.Empty<ClipboardFinding>();
        }
        if (text.Length > MaxTextChars) text = text[..MaxTextChars];

        var findings = new List<ClipboardFinding>();
        bool On(string d) => settings.Enabled(d);
        void Run(string detector, Action<Action<ClipboardFinding>> body)
        {
            if (!On(detector)) return;
            var count = 0;
            try
            {
                body(f =>
                {
                    if (count++ < MaxFindingsPerDetector && f.Confidence >= settings.MinConfidence) findings.Add(f);
                });
            }
            catch (RegexMatchTimeoutException)
            {
                // one detector timing out never costs the others
            }
        }

        Run(ClipboardDetectors.PrivateKey, add =>
        {
            foreach (Match m in PrivateKeyMarker.Matches(text))
                add(F(ClipboardDetectors.PrivateKey, 0.99, $"-----BEGIN {m.Groups["kind"].Value}----- [key material masked]", "private key block", m));
        });

        Run(ClipboardDetectors.ApiKey, add =>
        {
            foreach (var (name, pattern, confidence) in KeyPatterns)
                foreach (Match m in pattern.Matches(text))
                    add(F(ClipboardDetectors.ApiKey, confidence, MaskSecret(m.Value, keepPrefix: PrefixOf(m.Value)), $"{name} format", m));
        });

        Run(ClipboardDetectors.Jwt, add =>
        {
            foreach (Match m in JwtPattern.Matches(text))
            {
                var alg = JwtAlgorithm(m.Value);
                if (alg is null) continue; // not a JSON header: just base64-ish text
                add(F(ClipboardDetectors.Jwt, 0.95, $"eyJ***.eyJ***.*** (JWT, alg {alg})", "signed JSON web token", m));
            }
        });

        Run(ClipboardDetectors.BearerToken, add =>
        {
            foreach (Match m in Bearer.Matches(text))
            {
                var v = m.Groups["v"].Value;
                if (Entropy(v) < 3.0) continue;
                add(F(ClipboardDetectors.BearerToken, 0.85, "Bearer " + MaskSecret(v), "HTTP bearer token", m.Groups["v"]));
            }
        });

        Run(ClipboardDetectors.Secret, add =>
        {
            foreach (Match m in GenericSecret.Matches(text))
            {
                var v = m.Groups["v"].Value;
                if (IsPlaceholder(v) || Entropy(v) < 3.5 || !v.Any(char.IsDigit)) continue;
                add(F(ClipboardDetectors.Secret, 0.75, MaskSecret(v), "high-entropy value assigned to a secret/token/key name", m.Groups["v"]));
            }
        });

        Run(ClipboardDetectors.ConnectionString, add =>
        {
            foreach (Match m in UriCredentials.Matches(text))
            {
                if (IsPlaceholder(m.Groups["v"].Value)) continue;
                add(F(ClipboardDetectors.ConnectionString, 0.9, MaskUriCredentials(m.Value), "URL with an embedded password", m));
            }
            if (AdoMarker.IsMatch(text))
            {
                foreach (Match m in AdoPassword.Matches(text))
                {
                    if (IsPlaceholder(m.Groups["v"].Value)) continue;
                    add(F(ClipboardDetectors.ConnectionString, 0.9, "Password=" + MaskSecret(m.Groups["v"].Value), "connection string with a password", m.Groups["v"]));
                }
            }
        });

        Run(ClipboardDetectors.Password, add =>
        {
            foreach (Match m in Password.Matches(text))
            {
                var v = m.Groups["v"].Value;
                if (IsPlaceholder(v) || LooksLikeCodeExpression(v)) continue;
                var quotedValue = m.Groups["q"].Value.Length > 0;
                var after = m.Index + m.Length < text.Length ? text[m.Index + m.Length] : ' ';
                if (!quotedValue && (after == '(' || LooksLikeIdentifier(v))) continue; // password = getPassword() / userPassword
                var classes = (v.Any(char.IsLetter) ? 1 : 0) + (v.Any(char.IsDigit) ? 1 : 0) + (v.Any(c => !char.IsLetterOrDigit(c)) ? 1 : 0);
                var quoted = m.Groups["q"].Value.Length > 0;
                var confidence = classes >= 2 ? 0.85 : quoted ? 0.7 : 0.55;
                add(F(ClipboardDetectors.Password, confidence, MaskSecret(v, showLength: true), "password assigned a literal value", m.Groups["v"]));
            }
        });

        Run(ClipboardDetectors.CardNumber, add =>
        {
            foreach (Match m in Card.Matches(text))
            {
                var digits = Digits(m.Value);
                if (digits.Length is < 13 or > 19 || !ClipboardChecksums.Luhn(digits) || digits.Distinct().Count() <= 2) continue;
                if (!ConsistentGrouping(m.Value)) continue;
                var known = digits[0] is '2' or '3' or '4' or '5' or '6';
                var grouped = m.Value.Contains(' ') || m.Value.Contains('-');
                var context = CardContext.IsMatch(Window(text, m.Index, m.Length));
                double confidence = (known, grouped, context) switch
                {
                    (true, _, true) => 0.95,
                    (true, true, false) => 0.9,
                    (true, false, false) => 0.75,
                    (false, _, true) => 0.6,
                    _ => 0.4, // a Luhn-valid digit run with no card shape or context
                };
                var reason = "Luhn-valid card number";
                if (TestCards.Contains(digits))
                {
                    confidence = 0.35; // published test number: reported only below the default bar
                    reason = "well-known test card number";
                }
                add(F(ClipboardDetectors.CardNumber, confidence, "**** **** **** " + digits[^4..], reason, m));
            }
        });

        Run(ClipboardDetectors.Iban, add =>
        {
            foreach (Match m in Iban.Matches(text))
            {
                var compact = m.Value.Replace(" ", "").ToUpperInvariant();
                if (!ClipboardChecksums.Iban(compact)) continue;
                add(F(ClipboardDetectors.Iban, 0.95, compact[..4] + new string('*', compact.Length - 8) + compact[^4..], "mod-97-valid IBAN", m));
            }
        });

        Run(ClipboardDetectors.BankAccount, add =>
        {
            foreach (Match m in BankAccount.Matches(text))
            {
                var digits = Digits(m.Groups["v"].Value);
                if (digits.Distinct().Count() <= 1) continue;
                add(F(ClipboardDetectors.BankAccount, 0.75, new string('*', digits.Length - 4) + digits[^4..], "number after an account label", m.Groups["v"]));
            }
        });

        Run(ClipboardDetectors.NationalId, add =>
        {
            foreach (Match m in CnicDashed.Matches(text))
                add(F(ClipboardDetectors.NationalId, 0.85, m.Value[..5] + "-*******-" + m.Value[^1..], "CNIC format", m));
            foreach (Match m in CnicContextual.Matches(text))
            {
                var v = m.Groups["v"].Value;
                add(F(ClipboardDetectors.NationalId, 0.8, v[..5] + "-*******-" + v[^1..], "13 digits after a CNIC/national ID label", m.Groups["v"]));
            }
        });

        Run(ClipboardDetectors.Phone, add =>
        {
            foreach (Match m in PhonePk.Matches(text))
            {
                var context = PhoneContext.IsMatch(Window(text, m.Index, m.Length));
                add(F(ClipboardDetectors.Phone, context ? 0.8 : 0.65, MaskKeep(m.Value, 3, 2), "Pakistani mobile number", m));
            }
            foreach (Match m in PhoneIntl.Matches(text))
            {
                var digits = Digits(m.Value);
                if (digits.Length is < 8 or > 15 || m.Value.StartsWith("+92", StringComparison.Ordinal)) continue;
                var context = PhoneContext.IsMatch(Window(text, m.Index, m.Length));
                add(F(ClipboardDetectors.Phone, context ? 0.75 : 0.55, MaskKeep(m.Value, 3, 2), "international phone number", m));
            }
        });

        Run(ClipboardDetectors.Email, add =>
        {
            foreach (Match m in Email.Matches(text))
            {
                var at = m.Value.IndexOf('@');
                var tld = m.Value[(m.Value.LastIndexOf('.') + 1)..];
                if (m.Value[..at].Contains("..") || tld is "png" or "jpg" or "gif" or "svg" or "webp" or "js" or "css") continue;
                add(F(ClipboardDetectors.Email, 0.6, m.Value[..1] + "***" + m.Value[at..].ToLowerInvariant(), "email address", m));
            }
        });

        Run(ClipboardDetectors.Otp, add =>
        {
            foreach (Match m in Otp.Matches(text))
                add(F(ClipboardDetectors.Otp, 0.75, new string('*', m.Groups["v"].Length), "one-time code after an OTP/verification label", m.Groups["v"]));
        });

        Run(ClipboardDetectors.RecoveryCodes, add =>
        {
            foreach (Match header in RecoveryHeader.Matches(text))
            {
                var tail = text.Substring(header.Index, Math.Min(2000, text.Length - header.Index));
                var codes = RecoveryCode.Matches(tail).Count;
                if (codes < 3) continue;
                add(new ClipboardFinding(ClipboardDetectors.RecoveryCodes, ClipboardCategories.Authentication, 0.85,
                    $"[{codes} recovery codes masked]", "list of account recovery/backup codes", header.Index, header.Index + Math.Min(tail.Length, 2000)));
                break;
            }
        });

        if (urlAnalyzer is not null)
        {
            Run(ClipboardDetectors.SuspiciousUrl, add =>
            {
                foreach (var f in urlAnalyzer(text)) add(f);
            });
        }

        // Context words like "sample"/"test" right next to a finding mark it
        // as documentation: reduced confidence, re-checked against the bar.
        var adjusted = findings.Select(f =>
        {
            if (f.Category is ClipboardCategories.Urls or ClipboardCategories.Files || f.End <= f.Start) return f;
            return NegativeContext.IsMatch(Window(text, f.Start, f.End - f.Start, 30))
                ? f with { Confidence = Math.Round(f.Confidence * 0.6, 2), Reason = f.Reason + " (next to test/sample wording)" }
                : f;
        }).Where(f => f.Confidence >= settings.MinConfidence).ToList();

        return SuppressOverlaps(adjusted).Take(MaxFindings).ToList();
    }

    // Copied files: judged by name/extension only. Contents are never opened.
    private static readonly HashSet<string> KeyFileExtensions = new(StringComparer.OrdinalIgnoreCase)
        { "pem", "key", "pfx", "p12", "ppk", "kdbx", "kdb", "jks", "keystore", "ovpn", "gpg", "asc", "p8", "der" };
    private static readonly HashSet<string> SecretFileNames = new(StringComparer.OrdinalIgnoreCase)
        { "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".env", ".npmrc", ".pypirc", ".netrc", ".git-credentials", "credentials", "wallet.dat", "secrets.json", "web.config" };
    private static readonly HashSet<string> DataDumpExtensions = new(StringComparer.OrdinalIgnoreCase) { "sql", "bak", "dump", "mdf", "ldf", "db", "sqlite" };

    public static IReadOnlyList<ClipboardFinding> DetectFiles(IReadOnlyList<string> paths, ClipboardDetectionSettings settings)
    {
        var findings = new List<ClipboardFinding>();
        if (!settings.Enabled(ClipboardDetectors.SensitiveFile)) return findings;
        foreach (var path in paths.Take(SessionHelperProtocol.MaxFiles))
        {
            var name = Path.GetFileName(path.Replace('/', '\\').TrimEnd('\\'));
            var ext = Path.GetExtension(name).TrimStart('.');
            (double Confidence, string Reason)? hit =
                SecretFileNames.Contains(name) || name.StartsWith(".env", StringComparison.OrdinalIgnoreCase) ? (0.9, "credential/secret file") :
                KeyFileExtensions.Contains(ext) ? (0.9, $"key or credential store (.{ext.ToLowerInvariant()})") :
                DataDumpExtensions.Contains(ext) ? (0.6, $"database file (.{ext.ToLowerInvariant()})") :
                Regex.IsMatch(name, @"password|passwd|credential|secret|private[_\- ]?key", RegexOptions.IgnoreCase, Timeout) ? (0.6, "file name mentions passwords/credentials") :
                null;
            if (hit is { } h && h.Confidence >= settings.MinConfidence)
            {
                findings.Add(new ClipboardFinding(ClipboardDetectors.SensitiveFile, ClipboardCategories.Files, h.Confidence,
                    "*." + (ext.Length > 0 ? ext.ToLowerInvariant() : "(none)"), h.Reason));
            }
        }
        return findings;
    }

    // --- helpers ---------------------------------------------------------------------------

    private static ClipboardFinding F(string detector, double confidence, string masked, string reason, Group g) =>
        new(detector, ClipboardDetectors.CategoryOf(detector), confidence, masked, reason, g.Index, g.Index + g.Length);

    private static List<ClipboardFinding> SuppressOverlaps(List<ClipboardFinding> findings)
    {
        var kept = new List<ClipboardFinding>();
        foreach (var f in findings.OrderByDescending(f => f.Confidence).ThenBy(f => f.Start))
        {
            if (f.End > f.Start && kept.Any(k => k.End > k.Start && k.Start < f.End && f.Start < k.End)) continue;
            kept.Add(f);
        }
        return kept.OrderBy(f => f.Start).ToList();
    }

    internal static bool IsPlaceholder(string v) => Placeholder.IsMatch(v);

    // "getPassword()", "user.password", "args[0]" -- code, not a value.
    private static bool LooksLikeCodeExpression(string v) =>
        v.Contains('.') && Regex.IsMatch(v, @"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$", RegexOptions.None, Timeout);

    // camelCase / snake_case names with no digits or symbols: a variable,
    // not a password ("password = currentPassword").
    private static bool LooksLikeIdentifier(string v) =>
        v.All(c => char.IsAsciiLetter(c) || c == '_')
        && (v.Contains('_') || Enumerable.Range(1, v.Length - 1).Any(i => char.IsLower(v[i - 1]) && char.IsUpper(v[i])));

    private static string Digits(string s) => new(s.Where(char.IsAsciiDigit).ToArray());

    // 4111 1111 1111 1111 / 4111-1111-1111-1111 / 4111111111111111 -- not
    // a mix of separators, and groups of 2-6 digits.
    private static bool ConsistentGrouping(string s)
    {
        var hasSpace = s.Contains(' ');
        var hasDash = s.Contains('-');
        if (hasSpace && hasDash) return false;
        if (!hasSpace && !hasDash) return true;
        return s.Split(hasSpace ? ' ' : '-').All(g => g.Length is >= 2 and <= 6);
    }

    private static string Window(string text, int index, int length, int radius = 40)
    {
        var start = Math.Max(0, index - radius);
        var end = Math.Min(text.Length, index + length + radius);
        return string.Concat(text.AsSpan(start, index - start), " ", text.AsSpan(Math.Min(text.Length, index + length), end - Math.Min(text.Length, index + length)));
    }

    private static string? PrefixOf(string v)
    {
        foreach (var p in new[] { "AKIA", "ASIA", "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "AIza", "sk_live_", "rk_live_", "sk_test_", "rk_test_", "sk-proj-", "sk-", "npm_", "SG.", "AccountKey=" })
            if (v.StartsWith(p, StringComparison.Ordinal)) return p;
        return null;
    }

    // Never more than a known prefix and the length.
    internal static string MaskSecret(string v, string? keepPrefix = null, bool showLength = true) =>
        (keepPrefix ?? "") + "****" + (showLength ? $" ({v.Length} chars)" : "");

    private static string MaskKeep(string v, int start, int end) =>
        v.Length <= start + end ? new string('*', v.Length) : v[..start] + new string('*', v.Length - start - end) + v[^end..];

    private static string MaskUriCredentials(string v)
    {
        var at = v.LastIndexOf('@');
        var colon = v.IndexOf(':', v.IndexOf("://", StringComparison.Ordinal) + 3);
        return colon > 0 && colon < at ? v[..(colon + 1)] + "****" + v[at..] : "****";
    }

    internal static double Entropy(string s)
    {
        if (s.Length == 0) return 0;
        return s.GroupBy(c => c).Sum(g => { var p = (double)g.Count() / s.Length; return -p * Math.Log2(p); });
    }

    private static string? JwtAlgorithm(string token)
    {
        try
        {
            var header = token[..token.IndexOf('.')].Replace('-', '+').Replace('_', '/');
            header = header.PadRight(header.Length + (4 - header.Length % 4) % 4, '=');
            using var doc = JsonDocument.Parse(Convert.FromBase64String(header));
            return doc.RootElement.TryGetProperty("alg", out var alg) && alg.ValueKind == JsonValueKind.String
                ? new string(alg.GetString()!.Where(char.IsLetterOrDigit).Take(10).ToArray())
                : null;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
        {
            return null;
        }
    }
}

// Clipboard's own checksum validators (no dependency on the PII engine).
public static class ClipboardChecksums
{
    public static bool Luhn(string digits)
    {
        var sum = 0;
        var alt = false;
        for (var i = digits.Length - 1; i >= 0; i--)
        {
            var n = digits[i] - '0';
            if (n is < 0 or > 9) return false;
            if (alt && (n *= 2) > 9) n -= 9;
            sum += n;
            alt = !alt;
        }
        return digits.Length > 0 && sum % 10 == 0;
    }

    public static bool Iban(string iban)
    {
        if (iban.Length is < 15 or > 34 || !iban.All(char.IsAsciiLetterOrDigit)) return false;
        var rearranged = iban[4..] + iban[..4];
        var remainder = 0;
        foreach (var c in rearranged)
        {
            var value = char.IsAsciiDigit(c) ? (c - '0').ToString() : (char.ToUpperInvariant(c) - 'A' + 10).ToString();
            foreach (var d in value) remainder = (remainder * 10 + (d - '0')) % 97;
        }
        return remainder == 1;
    }
}
