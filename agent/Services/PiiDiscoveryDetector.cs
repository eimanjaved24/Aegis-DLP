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
// scope for this feature (real file content reads, not OCR): this file
// keeps only the parts that are genuinely data-source-agnostic --
// checksum validators (Luhn, IBAN mod-97), the 5 in-scope regex shapes,
// and the masking helpers -- and replaces the ML scoring stage with a
// deterministic checksum + negative-keyword heuristic so detection stays
// fully explainable and testable against known vectors, per this round's
// scope ("regex + checksum only, ML.NET stage deferred").
//
// Scope: card_number, iban, national_id (CNIC), phone, passport_number,
// plus admin-defined custom regex and custom keyword rules. Nothing else
// -- no email/IP/cloud-credential/e-commerce/insider-threat types from
// the source branch; those were out of scope for this round and are not
// reproduced here even partially.
public static class PiiDiscoveryDetector
{
    // --- Built-in detector patterns (from split/pii-detection, OCR
    // tolerance stripped) --------------------------------------------

    private static readonly Regex CardNumberPattern =
        new(@"\b(?:\d[ -]?){13,19}\b", RegexOptions.Compiled);

    private static readonly Regex IbanPattern =
        new(@"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b", RegexOptions.Compiled);

    // Pakistani CNIC: 5 digits - 7 digits - 1 digit, dash optional.
    // Source branch also tolerated a set of OCR-confusable letters
    // (O/o, I/l, S/s, B/b, Z/z, U/u) in digit positions and normalized
    // them back to digits before masking -- that's OCR-noise tolerance,
    // dropped here since real file reads don't have that noise source.
    // Strictly digits only.
    private static readonly Regex NationalIdPattern =
        new(@"\b\d{5}-?\d{7}-?\d{1}\b", RegexOptions.Compiled);

    // Pakistani mobile format: +92 or 0, then 3xx, then 7 digits, with
    // optional space/dash separators.
    //
    // FIXED from source branch's pattern (a bug found by
    // PiiDiscoveryDetectorTests.Phone_InternationalFormat_IsDetected,
    // not present in the split/pii-detection original either): a single
    // leading \b before "(?:\+92|0)" cannot correctly bound both
    // alternatives. \b requires a word/non-word transition; '0' is a
    // word character, so \b0 behaves as expected, but '+' is NOT a word
    // character, so \b immediately before '+92' requires the preceding
    // character to also be a word character -- which is never true when
    // a phone number follows whitespace, punctuation, or the start of a
    // string (i.e. essentially every real case). The +92 branch was
    // effectively unreachable in practice. Fixed by giving each
    // alternative its own boundary: \b0 for the digit-led branch
    // (unchanged behavior -- still correctly rejects a bare '0' embedded
    // mid-word, e.g. doesn't match inside "no03001234567"), and a
    // negative lookbehind for a digit, (?<!\d)\+92, for the plus-led
    // branch (allows '+92' after whitespace/punctuation/string-start,
    // still blocks matching mid-digit-run).
    private static readonly Regex PhonePattern =
        new(@"(?:\b0|(?<!\d)\+92)3\d{2}[- ]?\d{7}\b", RegexOptions.Compiled);

    // Pakistani passport format: 2 letters + 7 digits (e.g. AB1234567).
    // No checksum digit exists for this format -- same honest limitation
    // as the source branch; context (negative keywords) is the only
    // lever available to cut false positives here.
    private static readonly Regex PassportPattern =
        new(@"\b[A-Z]{2}\d{7}\b", RegexOptions.Compiled);

    // Negative keywords: the same false-positive signal the source
    // branch used (a structurally/checksum-valid value that's obviously
    // a documentation/test placeholder, e.g. Visa's own public test
    // number 4111111111111111 is genuinely Luhn-valid). Carried forward
    // as-is since it's data-source-agnostic and doesn't depend on the ML
    // stage at all.
    private static readonly string[] NegativeKeywords =
    {
        "test", "sample", "dummy", "example", "lorem", "placeholder", "version", "demo",
        "fake", "mock", "fixture", "specimen", "synthetic", "boilerplate", "hypothetical",
        "for illustration", "for demonstration", "redacted", "todo", "tbd",
    };

    private const int ContextWindowRadius = 40;

    public record DetectionMatch(
        string DetectionType,
        string MaskedValue,
        double Confidence,
        int RiskScore,
        bool HasChecksum,
        bool ChecksumValid,
        int NegativeKeywordHits,
        string? RuleName = null); // set for custom_regex / custom_keyword matches

    // Admin-defined custom rules, sourced from the active discovery
    // policy. Kept as simple named wrappers (not compiled once at policy
    // load time in this file) so the caller controls compilation/caching
    // lifetime against however often policy content changes.
    public record CustomRegexRule(string Name, Regex Pattern);

    public record CustomKeywordRule(string Name, IReadOnlyList<string> Keywords);

    // Which built-in detectors are active for a given scan -- driven by
    // the active policy's detector list, never hardcoded to "all on".
    public record DetectorConfig(
        bool CardNumber,
        bool Iban,
        bool NationalId,
        bool Phone,
        bool PassportNumber,
        IReadOnlyList<CustomRegexRule>? CustomRegexRules = null,
        IReadOnlyList<CustomKeywordRule>? CustomKeywordRules = null);

    // Entry point. Every caller (the file-scan hook) must pass a
    // DetectorConfig built from the active policy -- there is no
    // "scan everything" default so a caller can't accidentally scan with
    // detectors the policy never enabled. Returns nothing at all (not
    // even an empty-but-invoked scan) is the caller's responsibility to
    // enforce by not calling Scan() when no policy applies -- see the
    // file-scan hook's policy-gating, which must prevent the file *read*
    // itself, not just discard results from here.
    public static IReadOnlyList<DetectionMatch> Scan(string text, DetectorConfig config)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return Array.Empty<DetectionMatch>();
        }

        var matches = new List<DetectionMatch>();

        if (config.CardNumber)
        {
            foreach (Match m in CardNumberPattern.Matches(text))
            {
                var digitsOnly = Regex.Replace(m.Value, @"[ -]", "");
                if (digitsOnly.Length is < 13 or > 19 || !PassesLuhn(digitsOnly))
                {
                    continue; // digit run that isn't actually a valid card number
                }

                var match = BuildMatch("card_number", MaskCardNumber(digitsOnly), text, m.Index, m.Length,
                    hasChecksum: true, checksumValid: true);
                if (match is not null) matches.Add(match);
            }
        }

        if (config.Iban)
        {
            foreach (Match m in IbanPattern.Matches(text))
            {
                if (!PassesIbanChecksum(m.Value))
                {
                    continue; // shape matched but mod-97 failed -- not a real IBAN
                }

                var match = BuildMatch("iban", MaskGeneric(m.Value, keepStart: 4, keepEnd: 2), text, m.Index,
                    m.Length, hasChecksum: true, checksumValid: true);
                if (match is not null) matches.Add(match);
            }
        }

        if (config.NationalId)
        {
            foreach (Match m in NationalIdPattern.Matches(text))
            {
                // No checksum digit exists for CNIC -- negative-keyword
                // context is the only false-positive lever here, same
                // honest limitation as the source branch.
                var match = BuildMatch("national_id", MaskNationalId(m.Value), text, m.Index, m.Length,
                    hasChecksum: false, checksumValid: false);
                if (match is not null) matches.Add(match);
            }
        }

        if (config.Phone)
        {
            foreach (Match m in PhonePattern.Matches(text))
            {
                var match = BuildMatch("phone", MaskGeneric(m.Value, keepStart: 3, keepEnd: 2), text, m.Index,
                    m.Length, hasChecksum: false, checksumValid: false);
                if (match is not null) matches.Add(match);
            }
        }

        if (config.PassportNumber)
        {
            foreach (Match m in PassportPattern.Matches(text))
            {
                var match = BuildMatch("passport_number", MaskGeneric(m.Value, keepStart: 2, keepEnd: 2), text,
                    m.Index, m.Length, hasChecksum: false, checksumValid: false);
                if (match is not null) matches.Add(match);
            }
        }

        foreach (var rule in config.CustomRegexRules ?? Array.Empty<CustomRegexRule>())
        {
            foreach (Match m in rule.Pattern.Matches(text))
            {
                var match = BuildMatch("custom_regex", MaskGeneric(m.Value, keepStart: 2, keepEnd: 2), text,
                    m.Index, m.Length, hasChecksum: false, checksumValid: false, ruleName: rule.Name);
                if (match is not null) matches.Add(match);
            }
        }

        foreach (var rule in config.CustomKeywordRules ?? Array.Empty<CustomKeywordRule>())
        {
            foreach (var keyword in rule.Keywords)
            {
                if (string.IsNullOrWhiteSpace(keyword)) continue;

                foreach (Match m in Regex.Matches(text, Regex.Escape(keyword), RegexOptions.IgnoreCase))
                {
                    var match = BuildMatch("custom_keyword", MaskGeneric(m.Value, keepStart: 1, keepEnd: 0), text,
                        m.Index, m.Length, hasChecksum: false, checksumValid: false, ruleName: rule.Name);
                    if (match is not null) matches.Add(match);
                }
            }
        }

        return matches;
    }

    // Deterministic scoring: checksum-backed types get a high flat
    // confidence when the checksum passes (Luhn/mod-97 already did the
    // hard work of ruling out random digit runs). Shape-only types get a
    // lower base confidence. Either way, any negative keyword in the
    // surrounding context (e.g. "test", "sample", "example") suppresses
    // the match outright -- there is no ML stage in this round to blend
    // a soft probability, so suppression is a hard cutoff rather than a
    // confidence reduction. This is a deliberate, simpler, and fully
    // explainable replacement for the source branch's ML-based scoring;
    // documented here as a stated design choice, not an oversight.
    private static DetectionMatch? BuildMatch(
        string type, string maskedValue, string fullText, int matchIndex, int matchLength,
        bool hasChecksum, bool checksumValid, string? ruleName = null)
    {
        var window = ExtractContextWindow(fullText, matchIndex, matchLength);
        var negativeHits = CountKeywords(window, NegativeKeywords);

        if (negativeHits > 0)
        {
            return null; // suppressed: looks like a documentation/test placeholder, not real data
        }

        var confidence = checksumValid ? 0.95 : type switch
        {
            "custom_regex" => 0.60,
            "custom_keyword" => 0.50,
            _ => 0.65,
        };

        var riskScore = (int)Math.Round(Math.Clamp(confidence, 0, 1) * 100);

        return new DetectionMatch(
            type,
            maskedValue,
            confidence,
            riskScore,
            hasChecksum,
            checksumValid,
            negativeHits,
            ruleName);
    }

    private static string ExtractContextWindow(string text, int matchIndex, int matchLength)
    {
        var start = Math.Max(0, matchIndex - ContextWindowRadius);
        var end = Math.Min(text.Length, matchIndex + matchLength + ContextWindowRadius);
        return text[start..end];
    }

    private static int CountKeywords(string window, string[] keywords)
    {
        var lower = window.ToLowerInvariant();
        return keywords.Count(lower.Contains);
    }

    // --- Checksum validators (unchanged from split/pii-detection --
    // these are genuinely data-source-agnostic, no OCR-tolerance
    // involved) ---------------------------------------------------------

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

    // --- Masking helpers (unchanged from split/pii-detection) ----------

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
}