using System.Text;
using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

// PII / sensitive-data discovery detection engine.
//
// Extracted and rewritten from split/pii-detection (commit f9537a9) for
// the discovery feature. That branch's PiiDetector was built around a
// trained ML.NET classifier (PiiClassifierService) that every candidate
// funneled through, plus OCR-tolerance normalization (dash/letter-digit
// lookalike handling) tuned for noisy screen-OCR input. Both are out of
// scope here: detection is local, offline and deterministic -- checksum
// validators (Luhn, IBAN mod-97), bounded regex shapes, label/context
// rules and a small address heuristic -- so every result is explainable
// and testable against known vectors. No external service or ML model is
// involved anywhere in this file.
//
// Detection types (wire names in PiiDetectionTypes):
//   card_number     -- 13-19 digits, Luhn-validated
//   iban            -- IBAN shape, mod-97-validated
//   bank_account    -- 8-20 digits, ONLY right after an account label
//                      ("Account number:", "A/C No", "bank account #" ...)
//   national_id     -- Pakistani CNIC (5-7-1 digits)
//   phone           -- Pakistani mobile (03xx / +92 3xx), any '+'-prefixed
//                      international number (E.164 length), or a local
//                      number right after a phone label ("Tel:", "Mobile:")
//   email           -- RFC-5322-style common addresses
//   passport_number -- Pakistani passport shape (2 letters + 7 digits)
//   customer_id     -- an identifier right after a customer label
//   order_id        -- an identifier right after an order label
//   address         -- a heuristic over address components (see
//                      DetectAddresses for exactly what counts)
//   date_of_birth   -- a real, plausible past date right after a
//                      birth-date label
//   custom_regex / custom_keyword -- admin-defined rules from the policy
//
// Confidence: see ComputeConfidence. It is a deterministic EVIDENCE SCORE in
// [0, 1], not a statistical probability -- nothing here is trained.
public static class PiiDiscoveryDetector
{
    // Built-in patterns are linear by construction, but every one still
    // gets a match timeout as a backstop: scanning runs on endpoints, and a
    // pathological input must never hang a scan. A detector that times out
    // is skipped (see RunDetector); the others still run.
    private static readonly TimeSpan BuiltInTimeout = TimeSpan.FromSeconds(2);

    private const RegexOptions Opts = RegexOptions.Compiled | RegexOptions.CultureInvariant;
    private const RegexOptions OptsI = Opts | RegexOptions.IgnoreCase;

    // --- Built-in detector patterns (from split/pii-detection, OCR
    // tolerance stripped) --------------------------------------------

    private static readonly Regex CardNumberPattern =
        new(@"\b(?:\d[ -]?){13,19}\b", Opts, BuiltInTimeout);

    // Case-insensitive: real IBANs are printed in caps, but plenty of
    // people type them lowercase (e.g. "gb29nwbk..."), and the shape
    // check has no reason to reject that -- the checksum below is the
    // real validation gate either way.
    //
    // Compact ("PK36SCBL0000001123456702") or in the print format of ISO
    // 13616, groups of four separated by single spaces ("PK36 SCBL 0000
    // 0011 2345 6702"), which is how banks print them. A grouped match can
    // run on into a following four-letter word ("... 6702 from"); see
    // FindIbans, which trims trailing groups until the checksum holds.
    private static readonly Regex IbanPattern =
        new(@"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", OptsI, BuiltInTimeout);

    // A Pakistani CNIC written with its dashes (5-7-1) is never a card
    // number, even when its 13 digits happen to pass Luhn (about 1 in 10).
    private static readonly Regex CnicLayout =
        new(@"^\d{5}-\d{7}-\d$", Opts, BuiltInTimeout);

    // Pakistani CNIC: 5 digits - 7 digits - 1 digit, dash optional.
    // Strictly digits only (the source branch's OCR-confusable letter
    // tolerance is dropped -- real file reads don't have that noise).
    private static readonly Regex NationalIdPattern =
        new(@"\b\d{5}-?\d{7}-?\d{1}\b", Opts, BuiltInTimeout);

    // Pakistani mobile format: +92 or 0, then 3xx, then 7 digits, with
    // optional space/dash separators. Each alternative has its own
    // boundary: \b0 for the digit-led branch, (?<!\d)\+92 for the plus-led
    // one ('+' is not a word character, so a shared leading \b made the
    // +92 branch unreachable after whitespace/punctuation -- the bug
    // PiiDiscoveryDetectorTests.Phone_InternationalFormat_IsDetected
    // found). The [- ]? after the prefix allows "+92 300 1234567" and
    // "+92-300-1234567" as well as the compact form.
    private static readonly Regex PhonePattern =
        new(@"(?:\b0|(?<!\d)\+92)[- ]?3\d{2}[- ]?\d{7}\b", Opts, BuiltInTimeout);

    // International numbers: a '+' and country code, then 2-5 digit groups
    // with optional single separators / parentheses. The groups are atomic
    // so a long digit run fails fast instead of trying every split; the
    // E.164 length rule (8-15 digits in total) is checked after matching.
    // A '+' is required: a bare digit run without one is far too ambiguous
    // to call a phone number (see LabeledPhonePattern for the labeled case).
    private static readonly Regex InternationalPhonePattern =
        new(@"(?<![\w+])\+[1-9]\d{0,2}(?>(?:[ .-]?\(?\d{1,4}\)?){2,5})(?![\d\w])", Opts, BuiltInTimeout);

    // A local number with no '+', but only right after a phone label.
    private static readonly Regex LabeledPhonePattern =
        new(@"\b(?:phone|tel|telephone|mobile|cell|cellphone|landline|fax|whatsapp)(?:[ \t]*(?:no\.?|number|#))?[ \t]*[:#=.-]?[ \t]*" +
            @"(?<value>\(?\d{2,5}\)?[ .-]?\d{3,4}[ .-]?\d{3,5})(?![\d\w])", OptsI, BuiltInTimeout);

    // Pakistani passport format: 2 letters + 7 digits (e.g. AB1234567).
    // No checksum digit exists for this format; context words are the
    // only lever (see the confidence model).
    private static readonly Regex PassportPattern =
        new(@"\b[A-Z]{2}\d{7}\b", Opts, BuiltInTimeout);

    // Email: local part of the common unquoted form (no leading/trailing or
    // doubled dot -- checked after matching), '@', 1-8 dot-separated domain
    // labels and an alphabetic TLD. The lookbehind keeps it from starting
    // mid-token, the lookahead from stopping mid-domain. Quoted local parts
    // and IP-literal domains (legal per RFC 5322, vanishingly rare in real
    // documents) are deliberately not matched.
    private static readonly Regex EmailPattern =
        new(@"(?<![\w.%+-])(?<local>[A-Za-z0-9_%+-](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9_%+-])?)@" +
            @"(?<domain>(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}(?<tld>[A-Za-z]{2,24}))(?![\w-]|\.[A-Za-z0-9])",
            Opts, BuiltInTimeout);

    // "logo@2x.png", "icon@3x.svg" -- asset names that look exactly like
    // an address. A TLD that is a common file extension is never an email.
    private static readonly HashSet<string> FileExtensionTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "png", "jpg", "jpeg", "gif", "svg", "webp", "bmp", "ico", "tif", "tiff", "js", "mjs", "ts", "css",
        "txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "json", "xml", "html", "htm",
        "log", "csv", "exe", "dll", "md",
    };

    // --- Labeled identifiers --------------------------------------------
    //
    // Customer IDs, order IDs and bank account numbers have no shape of
    // their own -- "12345" is everything and nothing. These detectors only
    // ever fire on a value that directly follows a label naming what it is,
    // and the confidence model scores how specific that label and value are.
    // Every quantifier is bounded, and labels/separators are disjoint
    // character sets, so these stay linear.

    // Shared "label ... value" separator: up to a few spaces, an optional
    // ':', '=', '#', '-' or "is", up to a few more spaces, optional '#'.
    private const string LabelSeparator = @"[ \t]{0,3}(?:[:=#-]|is\b)?[ \t]{0,3}#?[ \t]{0,2}";

    // Optional letter prefix (CUST-, C, ORD), a digit run, optional extra
    // segments (ORD-2026-00123). Pure-digit values need at least 4 digits
    // -- enforced after matching, so "Order #1" never counts.
    private const string IdentifierValue =
        @"(?<value>(?<prefix>[A-Za-z]{1,6}[-_]?)?\d{3,12}(?:[-_/][A-Za-z0-9]{1,10}){0,3})(?![\w-])";

    private static readonly Regex CustomerIdPattern =
        new(@"\b(?<label>(?:customer|client|cust\.?)[ \t_-]{0,2}(?<kind>id(?:entifier)?|number|num|no\.?|#|ref(?:erence)?|code))" +
            LabelSeparator + IdentifierValue, OptsI, BuiltInTimeout);

    private static readonly Regex OrderIdPattern =
        new(@"\b(?<label>(?:purchase[ \t]+order|order|ord\.?)[ \t_-]{0,2}(?<kind>id(?:entifier)?|number|num|no\.?|#|ref(?:erence)?|code))" +
            LabelSeparator + IdentifierValue, OptsI, BuiltInTimeout);

    // Account labels, most specific first. "account number" on its own is
    // accepted (the classic "Account number: ...") -- the bank-context
    // bonus is what lifts a bare one higher.
    private static readonly Regex BankAccountPattern =
        new(@"(?<label>\bbank[ \t]+(?:account|acct\.?|a/c)(?:[ \t_-]{0,2}(?:number|num|no\.?|#))?" +
            @"|\b(?:account|acct\.?)[ \t_-]{0,2}(?:number|num|no\.?|#)" +
            @"|(?<![\w/])a/c(?:[ \t]{0,2}(?:number|num|no\.?|#))?)" +
            LabelSeparator + @"(?<value>\d(?:[ -]?\d){7,19})(?![\d\w-])", OptsI, BuiltInTimeout);

    // --- Date of birth ---------------------------------------------------

    private const string MonthNames =
        "jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?";

    // A birth-date label, then one of four date forms (named groups say
    // which; the *y groups are the year, kept visible when masking):
    //   2002-05-12 (ISO)   12/05/2002 or 05/12/02 (numeric)
    //   12 May 2002        May 12, 2002
    private static readonly Regex DateOfBirthPattern =
        new(@"\b(?<label>d\.?o\.?b\b\.?|date[ \t_-]{0,2}of[ \t_-]{0,2}birth|birth[ \t_-]{0,2}date|birthdate|birthday|born(?:[ \t]+on)?)" +
            LabelSeparator +
            @"(?<value>(?<iy>\d{4})[-/.](?<im>\d{1,2})[-/.](?<id>\d{1,2})" +
            @"|(?<na>\d{1,2})[-/.](?<nb>\d{1,2})[-/.](?<ny>\d{4}|\d{2})" +
            @"|(?<td>\d{1,2})(?:st|nd|rd|th)?[ \t]+(?<tm>" + MonthNames + @")\.?,?[ \t]+(?<ty>\d{4})" +
            @"|(?<um>" + MonthNames + @")\.?[ \t]+(?<ud>\d{1,2})(?:st|nd|rd|th)?,?[ \t]+(?<uy>\d{4}))(?![\d\w])",
            OptsI, BuiltInTimeout);

    private const int MaxPlausibleAgeYears = 130;

    // --- Address components (see DetectAddresses) -------------------------

    private static readonly Regex AddressLabelPattern =
        new(@"\b(?:(?:home|residential|postal|mailing|billing|shipping|delivery|permanent|current|present)[ \t]+)?address\b[ \t]*[:=-]" +
            @"|\baddr\.?[ \t]*:", OptsI, BuiltInTimeout);

    // "House 12", "H. No 5", "Flat #3", "Plot 45-B", "Apt 4".
    private static readonly Regex AddressHousePattern =
        new(@"\b(?:house|h\.?[ \t]?no|plot|flat|apartment|apt|unit|suite|building|bldg|shop)\.?[ \t]*(?:no\.?|number|#)?[ \t]*[:#]?[ \t]*\d{1,5}(?:[ \t]?-?[A-Za-z]\b)?",
            OptsI, BuiltInTimeout);

    // A leading number that is followed (within two Capitalised words) by
    // a street word: "123 Main Street", "12-B, Street 7". Capitalisation is
    // required for the in-between words so prose like "3 times on main
    // street" does not count.
    private static readonly Regex AddressNumberedStreetPattern =
        new(@"\b\d{1,5}(?:-?[A-Za-z])?\b,?[ \t]+(?=(?-i:(?:[A-Z][A-Za-z]{0,20}[ \t]+){0,2})(?:street|road|avenue|lane|boulevard|highway|st\.|rd\.|ave\.)(?![\w]))",
            OptsI, BuiltInTimeout);

    private static readonly Regex AddressStreetPattern =
        new(@"(?:\b(?:street|road|avenue|lane|boulevard|highway|gali|mohalla)\b|\b(?:st|rd|ave|blvd)\.)(?:[ \t]*(?:no\.?|#)?[ \t]*\d{1,4}\b)?",
            OptsI, BuiltInTimeout);

    // "Sector G-10", "Block 7", "Phase 5", Islamabad-style sectors ("F-8",
    // "I-8/4") and a few well-known housing areas.
    private static readonly Regex AddressAreaPattern =
        new(@"\b(?:sector|block|phase|colony|society|scheme)[ \t]*[:#-]?[ \t]*[A-Za-z]?-?\d{1,3}(?:/\d{1,2})?\b" +
            @"|\b(?-i:[A-I]-\d{1,2}(?:/\d)?)\b" +
            @"|\b(?-i:DHA|Bahria Town|Gulberg|Clifton|Model Town|Johar Town|Gulshan-e-Iqbal|Cantt)\b",
            OptsI, BuiltInTimeout);

    // Capitalised city names only (a lowercase "lahore" in prose is rarer
    // in an address and cheaper to miss than to over-flag). Pakistani
    // cities first, then a short list of large international ones -- not a
    // gazetteer; see the limitations note on DetectAddresses.
    private static readonly Regex AddressCityPattern =
        new(@"\b(?-i:Islamabad|Rawalpindi|Lahore|Karachi|Peshawar|Quetta|Multan|Faisalabad|Hyderabad|Sialkot|Gujranwala|" +
            @"Abbottabad|Bahawalpur|Sargodha|Sukkur|Mardan|Gujrat|Larkana|Sheikhupura|Muzaffarabad|" +
            @"London|Manchester|Birmingham|Dubai|Abu Dhabi|Sharjah|Riyadh|Jeddah|Doha|Toronto|Vancouver|" +
            @"New York|Chicago|Los Angeles|Houston|Sydney|Melbourne)\b", Opts, BuiltInTimeout);

    // 5-digit (PK/US, with optional ZIP+4) or UK-style postcodes.
    private static readonly Regex AddressPostalPattern =
        new(@"\b\d{5}(?:-\d{4})?\b|\b(?-i:[A-Z]{1,2}\d[A-Z\d]?[ \t]?\d[A-Z]{2})\b", Opts, BuiltInTimeout);

    // Components further apart than this (or on different lines) are not
    // the same address.
    private const int AddressMaxGap = 25;

    // --- Context words (confidence model) ----------------------------------

    // Words that, near a match, corroborate what it is. Matched on word
    // boundaries in the context window around the match (not the match).
    private static readonly Regex CardContext = Ctx("card", "credit", "debit", "visa", "mastercard", "amex", "cc", "cvv", "expiry", "exp");
    private static readonly Regex IbanContext = Ctx("iban", "bank", "account", "swift", "bic", "beneficiary", "transfer");
    private static readonly Regex BankContext = Ctx("bank", "branch", "iban", "swift", "bic", "beneficiary", "title", "transfer", "deposit");
    private static readonly Regex NationalIdContext = Ctx("cnic", "nic", "nicop", "national id", "national identity", "identity card", "id card", "nadra");
    private static readonly Regex PhoneContext = Ctx("phone", "tel", "telephone", "mobile", "cell", "call", "contact", "whatsapp", "sms", "fax");
    private static readonly Regex EmailContext = Ctx("email", "e-mail", "mail", "contact", "reach", "write to");
    private static readonly Regex PassportContext = Ctx("passport", "travel document");

    private static Regex Ctx(params string[] words) =>
        new(@"\b(?:" + string.Join("|", words.Select(Regex.Escape)) + @")\b", OptsI, BuiltInTimeout);

    // Negative keywords: a structurally/checksum-valid value next to one of
    // these is a documentation/test placeholder (Visa's public test number
    // 4111111111111111 is genuinely Luhn-valid), so it is suppressed
    // outright. Checked in the context AROUND a match, not in the matched
    // text itself -- otherwise an address at example.com, or a custom
    // keyword rule for the word "demo", would always suppress itself.
    private static readonly string[] NegativeKeywords =
    {
        "test", "sample", "dummy", "example", "lorem", "placeholder", "version", "demo",
        "fake", "mock", "fixture", "specimen", "synthetic", "boilerplate", "hypothetical",
        "for illustration", "for demonstration", "redacted", "todo", "tbd",
    };

    private const int ContextWindowRadius = 40;

    // A file full of one type (a 5MB CSV of emails) would otherwise build a
    // record per row. Past this many instances of one detector/rule in one
    // scan, further instances add nothing: the group is already bulk (see
    // BulkInstanceThreshold), reported as one event, and the file is
    // already restricted. Bounds memory and the overlap pass.
    public const int MaxMatchesPerDetector = 10_000;

    public record DetectionMatch(
        string DetectionType,
        string MaskedValue,
        // Deterministic evidence score in [0, 1], rounded to 2 decimals
        // (what pii_scan_events.confidence numeric(3,2) stores, so the
        // policy threshold compares exactly what is persisted). NOT a
        // probability -- see ComputeConfidence.
        double Confidence,
        int RiskScore,
        bool HasChecksum,
        bool ChecksumValid,
        int NegativeKeywordHits,
        // Where in the (normalized) scanned text this match was found --
        // lets a caller tell two matches with the same MaskedValue apart,
        // and is what overlapping matches are de-duplicated on.
        int StartIndex,
        int EndIndex,
        string? RuleName = null); // set for custom_regex / custom_keyword matches

    // Admin-defined custom rules, sourced from the active discovery
    // policy. Kept as simple named wrappers so the caller controls
    // compilation/caching lifetime (see PiiDetectorConfigCache).
    public record CustomRegexRule(string Name, Regex Pattern);

    public record CustomKeywordRule(string Name, IReadOnlyList<string> Keywords);

    // Which built-in detectors are active for a given scan -- driven by
    // the active policy's detector list, never hardcoded to "all on".
    // The detectors added after the first release default to off, so a
    // caller that doesn't name them never gets them.
    //
    // MinConfidence is the policy's discovery_config.min_confidence: a
    // match scoring below it is dropped before anything else sees it (no
    // event, no incident, no classification, no bulk count). 0 = report
    // everything, the behavior before the threshold existed.
    public record DetectorConfig(
        bool CardNumber,
        bool Iban,
        bool NationalId,
        bool Phone,
        bool PassportNumber,
        IReadOnlyList<CustomRegexRule>? CustomRegexRules = null,
        IReadOnlyList<CustomKeywordRule>? CustomKeywordRules = null,
        bool Email = false,
        bool BankAccount = false,
        bool CustomerId = false,
        bool OrderId = false,
        bool Address = false,
        bool DateOfBirth = false,
        double MinConfidence = 0.0);

    // Entry point. Every caller must pass a DetectorConfig built from the
    // active policy -- there is no "scan everything" default. Not calling
    // Scan() at all when no policy applies is the caller's job (the
    // file-scan hook's gating prevents the file *read* itself).
    public static IReadOnlyList<DetectionMatch> Scan(string text, DetectorConfig config)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return Array.Empty<DetectionMatch>();
        }

        // Evasion resistance: fold full-width digits (e.g. "４１１１") to
        // ASCII and strip zero-width characters (U+200B/200C/200D, U+FEFF)
        // that would otherwise sit invisibly between digits and break every
        // regex below. StartIndex/EndIndex on the results are offsets into
        // this normalized text, not the original file content.
        text = NormalizeForEvasionResistance(text);

        var matches = new List<DetectionMatch>();
        var counts = new Dictionary<(string, string?), int>();

        // Adds a match unless it was suppressed, is below the policy's
        // threshold, or its detector/rule already hit the per-scan cap.
        // Returns false once the cap is reached so the loop can stop.
        bool Add(DetectionMatch? match)
        {
            if (match is null || match.Confidence < config.MinConfidence)
            {
                return true;
            }
            var key = (match.DetectionType, match.RuleName);
            counts.TryGetValue(key, out var n);
            if (n >= MaxMatchesPerDetector)
            {
                return false;
            }
            counts[key] = n + 1;
            matches.Add(match);
            return true;
        }

        // Checksum-valid IBANs, found once: the IBAN detector reports them,
        // and the card detector must not report the digit groups inside
        // one (an IBAN's last 16 digits pass Luhn about 1 time in 10) --
        // whether or not the policy enables IBAN detection.
        List<(int Index, int Length, string Compact)>? ibans = null;
        List<(int Index, int Length, string Compact)> Ibans() => ibans ??= FindIbans(text);

        // Values right after a bank-account label ("Account number: ...").
        List<(int Index, int Length)>? accountValues = null;
        List<(int Index, int Length)> AccountValues() => accountValues ??=
            BankAccountPattern.Matches(text).Select(a => (a.Groups["value"].Index, a.Groups["value"].Length)).ToList();

        if (config.CardNumber)
        {
            RunDetector(() =>
            {
                foreach (Match m in CardNumberPattern.Matches(text))
                {
                    var digitsOnly = Regex.Replace(m.Value, @"[ -]", "");
                    if (digitsOnly.Length is < 13 or > 19 || !PassesLuhn(digitsOnly))
                    {
                        continue; // digit run that isn't actually a valid card number
                    }
                    if (CnicLayout.IsMatch(m.Value.Trim()) || Ibans().Any(i => m.Index < i.Index + i.Length && i.Index < m.Index + m.Length))
                    {
                        continue; // a CNIC's layout, or digits inside an IBAN
                    }
                    // A plain digit run the text itself labels as something
                    // else -- an account number, or a 13-digit CNIC next to
                    // CNIC / NADRA wording -- is that, not a card, unless
                    // card wording is near too (1 in 10 such numbers passes
                    // Luhn). A number printed in a card's groups ("4111
                    // 1111 1111 1111") stays a card whatever its label.
                    var plainRun = digitsOnly.Length == m.Value.Trim().Length;
                    if (plainRun && !HasContext(text, m.Index, m.Length, CardContext)
                        && (AccountValues().Any(a => m.Index < a.Index + a.Length && a.Index < m.Index + m.Length)
                            || (digitsOnly.Length == 13 && HasContext(text, m.Index, m.Length, NationalIdContext))))
                    {
                        continue;
                    }

                    var confidence = ComputeConfidence(ChecksumValidated, HasContext(text, m.Index, m.Length, CardContext) ? ChecksumContextBonus : 0, checksumValid: true);
                    if (!Add(BuildMatch(PiiDetectionTypes.CardNumber, MaskCardNumber(digitsOnly), text, m.Index, m.Length,
                            hasChecksum: true, checksumValid: true, confidence))) break;
                }
            });
        }

        if (config.Iban)
        {
            RunDetector(() =>
            {
                foreach (var (index, length, compact) in Ibans())
                {
                    var confidence = ComputeConfidence(ChecksumValidated, HasContext(text, index, length, IbanContext) ? ChecksumContextBonus : 0, checksumValid: true);
                    if (!Add(BuildMatch(PiiDetectionTypes.Iban, MaskGeneric(compact, keepStart: 4, keepEnd: 2), text, index,
                            length, hasChecksum: true, checksumValid: true, confidence))) break;
                }
            });
        }

        if (config.BankAccount)
        {
            RunDetector(() => DetectBankAccounts(text, Add));
        }

        if (config.NationalId)
        {
            RunDetector(() =>
            {
                foreach (Match m in NationalIdPattern.Matches(text))
                {
                    // No checksum digit exists for CNIC -- shape plus context.
                    var confidence = ComputeConfidence(ShapeOnly, HasContext(text, m.Index, m.Length, NationalIdContext) ? ShapeContextBonus : 0);
                    if (!Add(BuildMatch(PiiDetectionTypes.NationalId, MaskNationalId(m.Value), text, m.Index, m.Length,
                            hasChecksum: false, checksumValid: false, confidence))) break;
                }
            });
        }

        if (config.Phone)
        {
            RunDetector(() => DetectPhones(text, Add));
        }

        if (config.Email)
        {
            RunDetector(() => DetectEmails(text, Add));
        }

        if (config.PassportNumber)
        {
            RunDetector(() =>
            {
                foreach (Match m in PassportPattern.Matches(text))
                {
                    // 2 letters + 7 digits also matches invoice numbers and
                    // tracking codes; "passport" nearby is what makes it one.
                    var confidence = ComputeConfidence(ShapeOnly, HasContext(text, m.Index, m.Length, PassportContext) ? PassportContextBonus : 0);
                    if (!Add(BuildMatch(PiiDetectionTypes.PassportNumber, MaskGeneric(m.Value, keepStart: 2, keepEnd: 2), text,
                            m.Index, m.Length, hasChecksum: false, checksumValid: false, confidence))) break;
                }
            });
        }

        if (config.CustomerId)
        {
            RunDetector(() => DetectLabeledIdentifiers(text, CustomerIdPattern, PiiDetectionTypes.CustomerId, Add));
        }

        if (config.OrderId)
        {
            RunDetector(() => DetectLabeledIdentifiers(text, OrderIdPattern, PiiDetectionTypes.OrderId, Add));
        }

        if (config.DateOfBirth)
        {
            RunDetector(() => DetectDatesOfBirth(text, DateTime.UtcNow.Date, Add));
        }

        if (config.Address)
        {
            RunDetector(() => DetectAddresses(text, Add));
        }

        foreach (var rule in config.CustomRegexRules ?? Array.Empty<CustomRegexRule>())
        {
            List<Match> ruleMatches;
            try
            {
                // MatchCollection is lazily enumerated, so the rule's own
                // matchTimeout (500ms, set in PiiDetectorConfigCache) can
                // fire partway through enumeration -- materializing inside
                // this try is what actually catches that.
                ruleMatches = rule.Pattern.Matches(text).Cast<Match>().ToList();
            }
            catch (RegexMatchTimeoutException)
            {
                // A pathological custom pattern (catastrophic backtracking,
                // not necessarily malicious) must not take down the rest
                // of this scan -- skip just this rule.
                continue;
            }

            foreach (var m in ruleMatches)
            {
                if (m.Length == 0) continue; // an empty match (e.g. "a*") is not a finding
                if (!Add(BuildMatch(PiiDetectionTypes.CustomRegex, MaskGeneric(m.Value, keepStart: 2, keepEnd: 2), text,
                        m.Index, m.Length, hasChecksum: false, checksumValid: false, CustomRegexConfidence, ruleName: rule.Name))) break;
            }
        }

        foreach (var rule in config.CustomKeywordRules ?? Array.Empty<CustomKeywordRule>())
        {
            foreach (var keyword in rule.Keywords)
            {
                if (string.IsNullOrWhiteSpace(keyword)) continue;

                // An escaped literal is linear; no timeout needed.
                foreach (Match m in Regex.Matches(text, Regex.Escape(keyword), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                {
                    if (!Add(BuildMatch(PiiDetectionTypes.CustomKeyword, MaskGeneric(m.Value, keepStart: 1, keepEnd: 0), text,
                            m.Index, m.Length, hasChecksum: false, checksumValid: false, CustomKeywordConfidence, ruleName: rule.Name))) break;
                }
            }
        }

        return ApplyInstanceCountEscalation(SuppressOverlappingMatches(matches));
    }

    // Runs one built-in detector; a regex timeout skips that detector only
    // (matches it already added stay -- each was complete and valid).
    private static void RunDetector(Action detector)
    {
        try
        {
            detector();
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    // --- Confidence model ---------------------------------------------------
    //
    // Deterministic and explainable: every score is a base for how strong
    // the evidence of the match itself is, plus bonuses/penalties for named
    // signals, clamped to [0.05, cap] and rounded to 2 decimals.
    //
    //   Evidence (base)                                   score
    //   checksum-validated (Luhn card, mod-97 IBAN)       0.95  (+0.03 with corroborating context)
    //   structurally strong (email address)               0.80  (+0.08 context)
    //   labeled date of birth, valid plausible date       0.85  ("born" label 0.75; -0.05 two-digit
    //                                                            year; -0.05 day/month ambiguous)
    //   labeled bank account                              0.75  (a/c / acct label 0.70; +0.10 bank context)
    //   labeled customer/order id                         0.60  (+0.10 letter prefix like CUST-/ORD-,
    //                                                            +0.10 explicit "id"/"number" label)
    //   labeled local phone                               0.70
    //   shape-only built-in (CNIC, PK phone, passport)    0.65  (+0.15 context; passport +0.20)
    //   international '+' phone                           0.60  (+0.15 context)
    //   address heuristic                                 0.40 + 0.10/component (+0.10 label), max 0.80
    //   custom regex rule / custom keyword rule           0.60 / 0.50 (admin-defined: no further signal)
    //
    // Only a checksum-validated match can reach 0.90 or more: everything
    // else is capped at NonChecksumCap. FileClassifier's "restricted" level
    // (risk >= 90) and the alert severity split both rely on that line
    // meaning "mathematically validated" -- a well-labeled DOB is strong
    // evidence, but it is not proof the way a passing checksum is.
    //
    // Negative-keyword context (test/sample/example...) is not a penalty
    // but a hard suppression (see BuildMatch), as before.
    private const double ChecksumValidated = 0.95;
    private const double ChecksumContextBonus = 0.03;
    private const double ShapeOnly = 0.65;
    private const double ShapeContextBonus = 0.15;
    private const double PassportContextBonus = 0.20;
    private const double InternationalPhone = 0.60;
    private const double LabeledPhone = 0.70;
    private const double EmailBase = 0.80;
    private const double EmailContextBonus = 0.08;
    private const double BankAccountStrongLabel = 0.75;
    private const double BankAccountWeakLabel = 0.70;
    private const double BankContextBonus = 0.10;
    private const double IdentifierBase = 0.60;
    private const double IdentifierPrefixBonus = 0.10;
    private const double IdentifierExplicitLabelBonus = 0.10;
    private const double DobStrongLabel = 0.85;
    private const double DobWeakLabel = 0.75;
    private const double DobAmbiguityPenalty = 0.05;
    private const double AddressBase = 0.40;
    private const double AddressPerComponent = 0.10;
    private const double AddressLabelBonus = 0.10;
    private const double AddressCap = 0.80;
    private const double CustomRegexConfidence = 0.60;
    private const double CustomKeywordConfidence = 0.50;

    public const double NonChecksumCap = 0.89;

    internal static double ComputeConfidence(double baseScore, double adjustments = 0, bool checksumValid = false, double cap = 1.0)
    {
        var upper = Math.Min(cap, checksumValid ? 0.99 : NonChecksumCap);
        return Math.Round(Math.Clamp(baseScore + adjustments, 0.05, upper), 2);
    }

    // Context-word check on the window around a match, excluding the match.
    private static bool HasContext(string text, int index, int length, Regex words) =>
        words.IsMatch(ExtractContextWindow(text, index, length));

    // --- Detectors with more than a pattern -------------------------------

    private static void DetectPhones(string text, Func<DetectionMatch?, bool> add)
    {
        foreach (Match m in PhonePattern.Matches(text))
        {
            var confidence = ComputeConfidence(ShapeOnly, HasContext(text, m.Index, m.Length, PhoneContext) ? ShapeContextBonus : 0);
            if (!add(BuildMatch(PiiDetectionTypes.Phone, MaskGeneric(m.Value, keepStart: 3, keepEnd: 2), text, m.Index,
                    m.Length, hasChecksum: false, checksumValid: false, confidence))) return;
        }

        // Also +92: a Pakistani landline ("+92 51 1234567") only matches
        // here, and a +92 mobile matched by both scores higher above, so
        // overlap suppression keeps that one.
        foreach (Match m in InternationalPhonePattern.Matches(text))
        {
            var digits = CountDigits(m.Value);
            if (digits is < 8 or > 15) continue; // E.164: at most 15 digits; under 8 is not a full number
            var confidence = ComputeConfidence(InternationalPhone, HasContext(text, m.Index, m.Length, PhoneContext) ? ShapeContextBonus : 0);
            if (!add(BuildMatch(PiiDetectionTypes.Phone, MaskGeneric(m.Value, keepStart: 3, keepEnd: 2), text, m.Index,
                    m.Length, hasChecksum: false, checksumValid: false, confidence))) return;
        }

        foreach (Match m in LabeledPhonePattern.Matches(text))
        {
            var value = m.Groups["value"];
            var digits = CountDigits(value.Value);
            if (digits is < 9 or > 12) continue;
            if (!add(BuildMatch(PiiDetectionTypes.Phone, MaskGeneric(value.Value, keepStart: 3, keepEnd: 2), text, value.Index,
                    value.Length, hasChecksum: false, checksumValid: false, ComputeConfidence(LabeledPhone)))) return;
        }
    }

    private static void DetectEmails(string text, Func<DetectionMatch?, bool> add)
    {
        foreach (Match m in EmailPattern.Matches(text))
        {
            var local = m.Groups["local"].Value;
            if (m.Length > 254 || local.Contains("..", StringComparison.Ordinal) || local.StartsWith('.') || local.EndsWith('.'))
            {
                continue; // not a valid address (RFC 5321 length / dot-atom rules)
            }
            if (FileExtensionTlds.Contains(m.Groups["tld"].Value))
            {
                continue; // "logo@2x.png" -- an asset name, not an address
            }

            var masked = local[..1] + "***@" + m.Groups["domain"].Value.ToLowerInvariant();
            var confidence = ComputeConfidence(EmailBase, HasContext(text, m.Index, m.Length, EmailContext) ? EmailContextBonus : 0);
            if (!add(BuildMatch(PiiDetectionTypes.Email, masked, text, m.Index, m.Length,
                    hasChecksum: false, checksumValid: false, confidence))) return;
        }
    }

    private static void DetectBankAccounts(string text, Func<DetectionMatch?, bool> add)
    {
        foreach (Match m in BankAccountPattern.Matches(text))
        {
            var value = m.Groups["value"];
            var digits = new string(value.Value.Where(char.IsAsciiDigit).ToArray());
            if (digits.Length is < 8 or > 20)
            {
                continue;
            }
            // Values that are something more specific are left to that
            // detector, so one number is never reported twice over:
            //   a dashed CNIC (5-7-1) -- national_id
            //   a Pakistani mobile (03xxxxxxxxx / 923xxxxxxxxx) -- phone
            //   one repeated digit (00000000) -- a filler, not an account
            if (NationalIdPattern.IsMatch(value.Value) && value.Value.Contains('-')
                || (digits.Length == 11 && digits.StartsWith("03", StringComparison.Ordinal))
                || (digits.Length == 12 && digits.StartsWith("923", StringComparison.Ordinal))
                || digits.All(c => c == digits[0]))
            {
                continue;
            }

            var label = m.Groups["label"].Value;
            var strongLabel = label.Contains("account", StringComparison.OrdinalIgnoreCase)
                              || label.StartsWith("bank", StringComparison.OrdinalIgnoreCase);
            var bankContext = BankContext.IsMatch(ExtractContextWindow(text, value.Index, value.Length))
                              || label.StartsWith("bank", StringComparison.OrdinalIgnoreCase);
            var confidence = ComputeConfidence(strongLabel ? BankAccountStrongLabel : BankAccountWeakLabel, bankContext ? BankContextBonus : 0);
            if (!add(BuildMatch(PiiDetectionTypes.BankAccount, MaskKeepLast(digits, 4), text, value.Index, value.Length,
                    hasChecksum: false, checksumValid: false, confidence))) return;
        }
    }

    private static void DetectLabeledIdentifiers(string text, Regex pattern, string type, Func<DetectionMatch?, bool> add)
    {
        foreach (Match m in pattern.Matches(text))
        {
            var value = m.Groups["value"];
            var hasPrefix = m.Groups["prefix"].Success;
            if (!hasPrefix && CountDigits(value.Value) < 4)
            {
                continue; // "Order #12" -- too short to be an identifier rather than a count
            }

            var kind = m.Groups["kind"].Value.ToLowerInvariant();
            var explicitLabel = kind.StartsWith("id", StringComparison.Ordinal) || kind == "number"
                                || kind.StartsWith("ref", StringComparison.Ordinal) || kind == "code";
            var confidence = ComputeConfidence(IdentifierBase,
                (hasPrefix ? IdentifierPrefixBonus : 0) + (explicitLabel ? IdentifierExplicitLabelBonus : 0));
            if (!add(BuildMatch(type, MaskGeneric(value.Value, keepStart: 2, keepEnd: 2), text, value.Index, value.Length,
                    hasChecksum: false, checksumValid: false, confidence))) return;
        }
    }

    // today is a parameter so tests can pin "now".
    internal static void DetectDatesOfBirth(string text, DateTime today, Func<DetectionMatch?, bool> add)
    {
        foreach (Match m in DateOfBirthPattern.Matches(text))
        {
            if (!TryParseBirthDate(m, today, out var yearGroup, out var penalty))
            {
                continue; // impossible (31/02), future, or implausibly old date
            }

            var label = m.Groups["label"].Value;
            var weakLabel = label.StartsWith("born", StringComparison.OrdinalIgnoreCase)
                            || label.Equals("birthday", StringComparison.OrdinalIgnoreCase);
            var value = m.Groups["value"];
            var confidence = ComputeConfidence(weakLabel ? DobWeakLabel : DobStrongLabel, -penalty);
            if (!add(BuildMatch(PiiDetectionTypes.DateOfBirth, MaskDateKeepingYear(value, yearGroup), text, value.Index,
                    value.Length, hasChecksum: false, checksumValid: false, confidence))) return;
        }
    }

    private static bool TryParseBirthDate(Match m, DateTime today, out Group yearGroup, out double penalty)
    {
        penalty = 0;
        if (m.Groups["iy"].Success)
        {
            yearGroup = m.Groups["iy"];
            return IsPlausibleBirthDate(int.Parse(yearGroup.Value), int.Parse(m.Groups["im"].Value), int.Parse(m.Groups["id"].Value), today);
        }
        if (m.Groups["ty"].Success)
        {
            yearGroup = m.Groups["ty"];
            return IsPlausibleBirthDate(int.Parse(yearGroup.Value), MonthNumber(m.Groups["tm"].Value), int.Parse(m.Groups["td"].Value), today);
        }
        if (m.Groups["uy"].Success)
        {
            yearGroup = m.Groups["uy"];
            return IsPlausibleBirthDate(int.Parse(yearGroup.Value), MonthNumber(m.Groups["um"].Value), int.Parse(m.Groups["ud"].Value), today);
        }

        // Numeric a/b/y: day-first (PK/UK) or month-first (US). Valid if
        // either reading is a real plausible date; ambiguous (both valid,
        // different) costs a little confidence, as does a two-digit year.
        yearGroup = m.Groups["ny"];
        var year = int.Parse(yearGroup.Value);
        if (yearGroup.Value.Length == 2)
        {
            year += year > today.Year % 100 ? 1900 : 2000;
            penalty += DobAmbiguityPenalty;
        }
        var a = int.Parse(m.Groups["na"].Value);
        var b = int.Parse(m.Groups["nb"].Value);
        var dayFirst = IsPlausibleBirthDate(year, b, a, today);
        var monthFirst = IsPlausibleBirthDate(year, a, b, today);
        if (dayFirst && monthFirst && a != b)
        {
            penalty += DobAmbiguityPenalty;
        }
        return dayFirst || monthFirst;
    }

    private static bool IsPlausibleBirthDate(int year, int month, int day, DateTime today)
    {
        if (month is < 1 or > 12 || day < 1 || year < 1 || day > DateTime.DaysInMonth(year, month))
        {
            return false;
        }
        var date = new DateTime(year, month, day);
        return date <= today && date >= today.AddYears(-MaxPlausibleAgeYears);
    }

    private static int MonthNumber(string name) =>
        name[..3].ToLowerInvariant() switch
        {
            "jan" => 1, "feb" => 2, "mar" => 3, "apr" => 4, "may" => 5, "jun" => 6,
            "jul" => 7, "aug" => 8, "sep" => 9, "oct" => 10, "nov" => 11, _ => 12,
        };

    // Address detection: a deliberately conservative heuristic, not
    // natural-language address parsing.
    //
    // Each component pattern runs once over the whole text, collecting
    // hits in five categories -- house/building number, street, area
    // (sector/block/phase, Islamabad-style sectors, known housing areas),
    // city, postal code -- plus address labels ("Address:"). Hits on the
    // same line within AddressMaxGap characters of each other form a
    // cluster. A cluster is an address only if it has at least one
    // location-specific component (house, street or area) AND either
    //   * three or more distinct categories, or
    //   * an address label and two or more categories.
    // So "123 Main Street, Lahore" and "Address: House 12, Street 4, F-8,
    // Islamabad" are addresses; "we met in Lahore" or "see Main Street"
    // alone are not.
    //
    // Limitations (by design): the city list is short and capitalisation-
    // sensitive; addresses spread over several lines are only caught line
    // by line; addresses with no house/street/area words (e.g. a bare "PO
    // Box") are not detected; and the score stays at or below 0.80
    // because a heuristic is weaker evidence than a validated pattern.
    private static void DetectAddresses(string text, Func<DetectionMatch?, bool> add)
    {
        var hits = new List<(int Category, int Start, int End)>();
        void Collect(Regex pattern, int category)
        {
            foreach (Match m in pattern.Matches(text))
            {
                if (m.Length > 0) hits.Add((category, m.Index, m.Index + m.Length));
            }
        }

        const int label = 0, house = 1, street = 2, area = 3, city = 4, postal = 5;
        Collect(AddressLabelPattern, label);
        Collect(AddressHousePattern, house);
        Collect(AddressNumberedStreetPattern, house);
        Collect(AddressStreetPattern, street);
        Collect(AddressAreaPattern, area);
        Collect(AddressCityPattern, city);
        Collect(AddressPostalPattern, postal);
        if (hits.Count == 0)
        {
            return;
        }

        hits.Sort((x, y) => x.Start.CompareTo(y.Start));

        var i = 0;
        while (i < hits.Count)
        {
            var clusterEnd = hits[i].End;
            var j = i + 1;
            while (j < hits.Count
                   && hits[j].Start - clusterEnd <= AddressMaxGap
                   && text.IndexOf('\n', Math.Min(clusterEnd, hits[j].Start), Math.Max(0, hits[j].Start - clusterEnd)) < 0)
            {
                clusterEnd = Math.Max(clusterEnd, hits[j].End);
                j++;
            }

            var cluster = hits.GetRange(i, j - i);
            i = j;

            var categories = cluster.Where(h => h.Category != label).Select(h => h.Category).Distinct().ToList();
            var hasLabel = cluster.Any(h => h.Category == label);
            var specific = categories.Any(c => c is house or street or area);
            if (!specific || !(categories.Count >= 3 || (hasLabel && categories.Count >= 2)))
            {
                continue;
            }

            var components = cluster.Where(h => h.Category != label).ToList();
            var start = components.Min(h => h.Start);
            var end = components.Max(h => h.End);
            var cityHit = components.FirstOrDefault(h => h.Category == city);
            var masked = cityHit.End > 0 ? "****, " + text[cityHit.Start..cityHit.End] : "****";
            var confidence = ComputeConfidence(AddressBase,
                AddressPerComponent * categories.Count + (hasLabel ? AddressLabelBonus : 0), cap: AddressCap);
            if (!add(BuildMatch(PiiDetectionTypes.Address, masked, text, start, end - start,
                    hasChecksum: false, checksumValid: false, confidence))) return;
        }
    }

    private static int CountDigits(string s)
    {
        var n = 0;
        foreach (var c in s)
        {
            if (char.IsAsciiDigit(c)) n++;
        }
        return n;
    }

    // Bulk-instance escalation, the same idea Microsoft Purview and
    // similar tools use: a file containing many instances of the same
    // sensitive-data type is a much stronger signal of a real leak (a
    // database export, a bulk report gone to the wrong place) than any
    // single match's own confidence suggests.
    //
    // This escalates RiskScore only, never Confidence: Confidence stays
    // the per-match evidence score, RiskScore is the separate "how
    // urgently should this be treated" signal, and volume is a legitimate
    // reason to raise it.
    //
    // Grouped by (DetectionType, RuleName) so two unrelated custom rules
    // that are both "custom_regex" aren't conflated. Public so the
    // reporting layer's bulk collapsing uses the exact same number.
    public const int BulkInstanceThreshold = 10;
    private const int EscalatedRiskScore = 100;

    private static List<DetectionMatch> ApplyInstanceCountEscalation(List<DetectionMatch> matches)
    {
        if (matches.Count < BulkInstanceThreshold)
        {
            return matches; // can't possibly reach the threshold -- skip the grouping work
        }

        var countByKey = matches
            .GroupBy(m => (m.DetectionType, m.RuleName))
            .ToDictionary(g => g.Key, g => g.Count());

        return matches
            .Select(m => countByKey[(m.DetectionType, m.RuleName)] >= BulkInstanceThreshold
                ? m with { RiskScore = EscalatedRiskScore }
                : m)
            .ToList();
    }

    // Drops the lower-confidence match whenever two detections' spans
    // overlap -- the built-in patterns aren't mutually exclusive (a
    // CNIC's 13 digits also fit the card shape; a labeled account number
    // can be a valid card; a +92 mobile is also an international number).
    // Highest confidence wins each overlapping cluster; a tie keeps the one
    // found first (detector order).
    //
    // Matches are swept in text order into clusters of transitively
    // overlapping spans, and the greedy choice runs inside each cluster
    // only -- clusters can't affect each other, so the result is the same
    // as a global greedy pass, without its O(n^2) cost on a file with tens
    // of thousands of matches.
    private static List<DetectionMatch> SuppressOverlappingMatches(List<DetectionMatch> matches)
    {
        if (matches.Count < 2)
        {
            return matches; // nothing to overlap with
        }

        var ordered = matches
            .Select((m, foundOrder) => (Match: m, FoundOrder: foundOrder))
            .OrderBy(x => x.Match.StartIndex)
            .ToList();

        var result = new List<DetectionMatch>(matches.Count);
        var i = 0;
        while (i < ordered.Count)
        {
            var clusterEnd = ordered[i].Match.EndIndex;
            var j = i + 1;
            while (j < ordered.Count && ordered[j].Match.StartIndex < clusterEnd)
            {
                clusterEnd = Math.Max(clusterEnd, ordered[j].Match.EndIndex);
                j++;
            }

            if (j - i == 1)
            {
                result.Add(ordered[i].Match);
            }
            else
            {
                var kept = new List<DetectionMatch>();
                foreach (var candidate in ordered.GetRange(i, j - i)
                             .OrderByDescending(x => x.Match.Confidence)
                             .ThenBy(x => x.FoundOrder)
                             .Select(x => x.Match))
                {
                    if (!kept.Any(k => SpansOverlap(k, candidate)))
                    {
                        kept.Add(candidate);
                    }
                }
                result.AddRange(kept);
            }

            i = j;
        }

        // Text order -- what a caller scanning a document expects.
        return result.OrderBy(m => m.StartIndex).ToList();
    }

    private static bool SpansOverlap(DetectionMatch a, DetectionMatch b) =>
        a.StartIndex < b.EndIndex && b.StartIndex < a.EndIndex;

    // Applies the negative-keyword suppression to an already-scored
    // candidate. Any negative keyword in the context around the match
    // (e.g. "test", "sample", "example") suppresses it outright -- a hard
    // cutoff, not a confidence reduction.
    private static DetectionMatch? BuildMatch(
        string type, string maskedValue, string fullText, int matchIndex, int matchLength,
        bool hasChecksum, bool checksumValid, double confidence, string? ruleName = null)
    {
        var window = ExtractContextWindow(fullText, matchIndex, matchLength);
        var negativeHits = CountKeywords(window, NegativeKeywords);

        if (negativeHits > 0)
        {
            return null; // suppressed: looks like a documentation/test placeholder, not real data
        }

        var riskScore = (int)Math.Round(Math.Clamp(confidence, 0, 1) * 100);

        return new DetectionMatch(
            type,
            maskedValue,
            confidence,
            riskScore,
            hasChecksum,
            checksumValid,
            negativeHits,
            matchIndex,
            matchIndex + matchLength,
            ruleName);
    }

    private static readonly char[] ZeroWidthCharacters =
    {
        '\u200B', // zero width space
        '\u200C', // zero width non-joiner
        '\u200D', // zero width joiner
        '\uFEFF', // zero width no-break space / BOM
    };

    private static string NormalizeForEvasionResistance(string text)
    {
        var withoutZeroWidth = text.IndexOfAny(ZeroWidthCharacters) < 0
            ? text
            : new string(text.Where(c => Array.IndexOf(ZeroWidthCharacters, c) < 0).ToArray());
        // FormKC ("compatibility composition") folds full-width variants
        // (U+FF10-FF19 digits, etc.) down to their ASCII equivalents.
        var folded = ReplaceUnpairedSurrogates(withoutZeroWidth).Normalize(NormalizationForm.FormKC);
        return FoldNonAsciiDigits(folded);
    }

    // string.Normalize throws on an unpaired UTF-16 surrogate. Text from a
    // damaged file or a clipboard can contain one, and a single stray
    // surrogate must not make the whole document unscannable (it would
    // otherwise be an easy way to slip anything past discovery). Each one
    // becomes U+FFFD, one char for one char.
    private static string ReplaceUnpairedSurrogates(string text)
    {
        char[]? chars = null;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                i++; // a valid pair
                continue;
            }
            if (char.IsSurrogate(c))
            {
                chars ??= text.ToCharArray();
                chars[i] = (char)0xFFFD;
            }
        }
        return chars is null ? text : new string(chars);
    }

    // FormKC leaves other scripts' decimal digits alone -- Arabic-Indic
    // (U+0660-0669), Extended Arabic-Indic / Urdu (U+06F0-06F9), Devanagari
    // and so on. .NET's \d matches all of them, but the checksums, masking
    // and date parsing here assume '0'-'9': unfolded, an Urdu-digit card
    // number would get a meaningless Luhn result and a DOB written in them
    // would throw. Folding them (one char for one char, so offsets don't
    // move) is correct and also closes an easy evasion route.
    private static string FoldNonAsciiDigits(string text)
    {
        char[]? chars = null;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c > '\u007F' && char.IsDigit(c))
            {
                chars ??= text.ToCharArray();
                chars[i] = (char)('0' + (int)char.GetNumericValue(c));
            }
        }
        return chars is null ? text : new string(chars);
    }

    // The text around a match -- up to ContextWindowRadius characters on
    // each side, NOT including the match itself.
    private static string ExtractContextWindow(string text, int matchIndex, int matchLength)
    {
        var start = Math.Max(0, matchIndex - ContextWindowRadius);
        var matchEnd = Math.Min(text.Length, matchIndex + matchLength);
        var end = Math.Min(text.Length, matchEnd + ContextWindowRadius);
        return string.Concat(text.AsSpan(start, matchIndex - start), " ", text.AsSpan(matchEnd, end - matchEnd));
    }

    private static int CountKeywords(string window, string[] keywords)
    {
        var lower = window.ToLowerInvariant();
        return keywords.Count(lower.Contains);
    }

    // --- Checksum validators (unchanged from split/pii-detection) ----------

    private static bool PassesLuhn(string digits)
    {
        int sum = 0;
        bool alternate = false;
        for (int i = digits.Length - 1; i >= 0; i--)
        {
            int n = digits[i] - '0';
            if (alternate)
            {
                n *= 2;
                if (n > 9) n -= 9;
            }
            sum += n;
            alternate = !alternate;
        }
        return sum % 10 == 0;
    }

    // Every IBAN in the text that passes mod-97, compact or grouped. A
    // grouped candidate that fails is retried without its trailing groups
    // (a following word such as "from" fits the group shape), longest first.
    private static List<(int Index, int Length, string Compact)> FindIbans(string text)
    {
        var found = new List<(int, int, string)>();
        foreach (Match m in IbanPattern.Matches(text))
        {
            var value = m.Value;
            while (true)
            {
                // Upper-case once so the checksum/masking helpers only ever
                // see the canonical form.
                var compact = value.Replace(" ", "").ToUpperInvariant();
                if (PassesIbanChecksum(compact))
                {
                    found.Add((m.Index, value.Length, compact));
                    break;
                }
                var cut = value.LastIndexOf(' ');
                if (cut < 4) break; // shape matched but mod-97 failed -- not a real IBAN
                value = value[..cut];
            }
            if (found.Count >= MaxMatchesPerDetector) break;
        }
        return found;
    }

    private static bool PassesIbanChecksum(string iban)
    {
        if (iban.Length is < 15 or > 34) return false;

        var rearranged = iban[4..] + iban[..4];
        var numeric = new StringBuilder();
        foreach (var c in rearranged)
        {
            if (char.IsDigit(c))
            {
                numeric.Append(c);
            }
            else if (c is >= 'A' and <= 'Z')
            {
                numeric.Append(c - 'A' + 10);
            }
            else
            {
                return false;
            }
        }

        var remainder = 0;
        foreach (var digit in numeric.ToString())
        {
            remainder = (remainder * 10 + (digit - '0')) % 97;
        }

        return remainder == 1;
    }

    // --- Masking helpers -----------------------------------------------------
    //
    // Every DetectionMatch carries only a masked value: no raw match text
    // leaves this file.

    private static string MaskCardNumber(string digits) =>
        $"{digits[..4]} **** **** {digits[^4..]}";

    private static string MaskNationalId(string value)
    {
        var parts = value.Split('-');
        if (parts.Length != 3)
        {
            var digitsOnly = value.Replace("-", "");
            if (digitsOnly.Length == 13)
            {
                parts = new[] { digitsOnly[..5], digitsOnly[5..12], digitsOnly[12..] };
            }
            else
            {
                return MaskGeneric(value, 4, 1);
            }
        }

        var middle = parts[1];
        var maskedMiddle = middle.Length > 3
            ? new string('*', middle.Length - 3) + middle[^3..]
            : middle;
        return $"{parts[0]}-{maskedMiddle}-{parts[2]}";
    }

    private static string MaskGeneric(string value, int keepStart, int keepEnd)
    {
        if (value.Length <= keepStart + keepEnd) return new string('*', value.Length);
        var middleLength = value.Length - keepStart - keepEnd;
        return value[..keepStart] + new string('*', middleLength) + value[^keepEnd..];
    }

    // Account numbers: only the last few digits, the way a bank statement
    // shows them ("******7890").
    private static string MaskKeepLast(string digits, int keep) =>
        digits.Length <= keep ? new string('*', digits.Length) : new string('*', digits.Length - keep) + digits[^keep..];

    // Dates of birth: every letter/digit masked except the year
    // ("**/**/2002", "2002-**-**", "** *** 2002") -- the year alone is an
    // age bracket, not the identifying date.
    private static string MaskDateKeepingYear(Group value, Group year)
    {
        var chars = value.Value.ToCharArray();
        var yearStart = year.Index - value.Index;
        var yearEnd = yearStart + year.Length;
        for (var k = 0; k < chars.Length; k++)
        {
            if ((k < yearStart || k >= yearEnd) && char.IsLetterOrDigit(chars[k]))
            {
                chars[k] = '*';
            }
        }
        return new string(chars);
    }
}
