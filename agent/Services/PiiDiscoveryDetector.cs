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

    // Case-insensitive: real IBANs are printed in caps, but plenty of
    // people type them lowercase (e.g. "gb29nwbk..."), and the shape
    // check has no reason to reject that -- the checksum below is the
    // real validation gate either way.
    private static readonly Regex IbanPattern =
        new(@"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b", RegexOptions.Compiled | RegexOptions.IgnoreCase);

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
    //
    // SECOND FIX (found manually, not by a failing test this time): the
    // pattern above only allowed a separator between the "3xx" exchange
    // and the last 7 digits, never between the country code and the
    // exchange -- so "+923001234567" and "+92300-1234567" matched, but
    // the equally common "+92 300 1234567" or "+92-300-1234567" (a
    // separator right after the country code) did not, silently.
    // Verified with a small script against both the old and new pattern
    // before changing this, to confirm the fix closes exactly this gap
    // without opening up new false positives on unrelated digit runs. A
    // second optional [- ]? after the (?:\b0|(?<!\d)\+92) group closes
    // it for both branches -- harmless for the "0" branch too (a bare
    // local number essentially never has a separator directly after the
    // leading 0, so this doesn't meaningfully loosen that branch).
    private static readonly Regex PhonePattern =
        new(@"(?:\b0|(?<!\d)\+92)[- ]?3\d{2}[- ]?\d{7}\b", RegexOptions.Compiled);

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
        // Where in the scanned text this match was found. Already
        // computed by every caller of BuildMatch (used internally for
        // the negative-keyword context window) -- exposed here so a
        // caller can tell two matches apart even when they produced the
        // same MaskedValue, and so overlapping matches across detector
        // types can be de-duplicated (see SuppressOverlappingMatches).
        int StartIndex,
        int EndIndex,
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

        // Evasion resistance: fold full-width digits (e.g. the CJK-locale
        // "４１１１" someone might paste in from a full-width-input source)
        // down to their ASCII equivalents, and strip zero-width
        // characters (U+200B/200C/200D, U+FEFF) that are invisible in any
        // viewer but would otherwise sit between digits and silently
        // break every regex below. Both are cheap, well-known ways to
        // dodge a naive digit-shape scanner, so this runs unconditionally
        // before any detector sees the text.
        //
        // Note: this can shift character positions relative to the raw
        // file bytes (stripped characters no longer occupy space), so
        // StartIndex/EndIndex on the results below are offsets into this
        // normalized text, not the original file content.
        text = NormalizeForEvasionResistance(text);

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
                // Normalize case once here rather than teaching the
                // checksum/masking helpers to be case-insensitive
                // themselves -- everything downstream of this line always
                // sees upper-case, exactly as if the source text had been
                // typed in caps to begin with.
                var upper = m.Value.ToUpperInvariant();
                if (!PassesIbanChecksum(upper))
                {
                    continue; // shape matched but mod-97 failed -- not a real IBAN
                }

                var match = BuildMatch("iban", MaskGeneric(upper, keepStart: 4, keepEnd: 2), text, m.Index,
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
            List<Match> ruleMatches;
            try
            {
                // MatchCollection is lazily enumerated, so the matchTimeout
                // set when this rule was compiled (see
                // FileActivityWatcher.GetOrBuildDetectorConfig, which
                // already passes TimeSpan.FromMilliseconds(500)) can fire
                // partway through enumeration -- materializing into a
                // list inside this try is what actually catches that,
                // not just a call to Matches() itself timing out.
                ruleMatches = rule.Pattern.Matches(text).Cast<Match>().ToList();
            }
            catch (RegexMatchTimeoutException)
            {
                // A pathological custom pattern (accidental catastrophic
                // backtracking, not necessarily malicious) must not take
                // down the rest of this scan -- skip just this one rule
                // and keep going with every other detector/rule. This
                // class is deliberately static and dependency-free (no
                // logger), matching the compile-time failure case in
                // GetOrBuildDetectorConfig, which already logs a warning
                // for a rule that fails to *compile* -- if visibility
                // into a rule that times out while *matching* is wanted
                // too, that's the natural place to add it.
                continue;
            }

            foreach (var m in ruleMatches)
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

        return ApplyInstanceCountEscalation(SuppressOverlappingMatches(matches));
    }

    // Bulk-instance escalation, the same idea Microsoft Purview and
    // similar tools use: a file containing many instances of the same
    // sensitive-data type is a much stronger signal of a real leak (a
    // database export, a bulk report gone to the wrong place) than any
    // single match's own confidence suggests -- regardless of how
    // confident each individual match already was on its own.
    //
    // This escalates RiskScore only, never Confidence: Confidence stays
    // an honest "how sure are we this one match is really this type of
    // PII" probability, computed purely from checksum/shape as before.
    // RiskScore is the separate "how urgently should this be treated"
    // signal, and volume is a legitimate reason to raise it even when no
    // single match's own confidence changed at all.
    //
    // Grouped by (DetectionType, RuleName) rather than DetectionType
    // alone so that two unrelated custom rules that both happen to be
    // "custom_regex" don't get conflated into one shared count -- built-in
    // types always have RuleName == null, so this still groups them
    // correctly too.
    // Public so FileActivityWatcher's reporting layer (which collapses a
    // bulk group of same-type detections into a single queued event
    // instead of one per match) can use the exact same "what counts as
    // bulk" number, rather than a second magic constant that could drift
    // out of sync with this one.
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
    // overlap in the source text. Needed because the built-in patterns
    // aren't mutually exclusive by construction: a CNIC's 13-digit shape
    // (e.g. "42101-1234567-1" with its dashes stripped) also satisfies
    // CardNumberPattern's 13-19-digit shape, and today it's only saved
    // from being reported as *both* a national ID and a card number by
    // Luhn happening not to pass on that particular digit sequence --
    // there's no rule guaranteeing that always holds. Highest-confidence
    // match wins each overlapping cluster; a tie keeps whichever was
    // found first (List.OrderByDescending is stable), rather than
    // picking arbitrarily.
    private static List<DetectionMatch> SuppressOverlappingMatches(List<DetectionMatch> matches)
    {
        if (matches.Count < 2)
        {
            return matches; // nothing to overlap with
        }

        var kept = new List<DetectionMatch>();
        foreach (var candidate in matches.OrderByDescending(m => m.Confidence))
        {
            if (!kept.Any(k => SpansOverlap(k, candidate)))
            {
                kept.Add(candidate);
            }
        }

        // Restore text order (by where each match occurs) rather than
        // leaving them in confidence order -- that's what a caller
        // scanning a document expects a result list to look like.
        return kept.OrderBy(m => m.StartIndex).ToList();
    }

    private static bool SpansOverlap(DetectionMatch a, DetectionMatch b) =>
        a.StartIndex < b.EndIndex && b.StartIndex < a.EndIndex;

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
        var withoutZeroWidth = new string(text.Where(c => Array.IndexOf(ZeroWidthCharacters, c) < 0).ToArray());
        // FormKC ("compatibility composition") is what folds full-width
        // variants (U+FF10-FF19 digits, etc.) down to their ordinary
        // ASCII equivalents -- exactly the case this is here for.
        return withoutZeroWidth.Normalize(NormalizationForm.FormKC);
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