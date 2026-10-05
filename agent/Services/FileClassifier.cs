namespace EndpointDlp.Agent.Services;

// A file's sensitivity level from one PII discovery scan -- derived only from
// what PiiDiscoveryDetector already found, so there is one detection system
// and this is a summary of it, not a second classifier:
//
//   restricted   -- any checksum-validated finding (risk >= RestrictedRiskScore:
//                   PiiDiscoveryDetector gives 0.95 confidence = 95 risk only
//                   to a Luhn-valid card / mod-97-valid IBAN), or bulk
//                   (BulkInstanceThreshold+ instances of one detector/rule)
//   confidential -- any other finding (pattern-only built-ins at 65, custom
//                   regex 60, keywords 50)
//   unmatched    -- no finding: the policy's unmatched_classification,
//                   "public" or "internal" (default "internal" -- nothing
//                   found is not proof that a file is public)
//
// Matches are the detector's raw output (before bulk collapsing for
// reporting), so FindingCount is the real number of instances.
internal static class FileClassifier
{
    public const string Public = "public";
    public const string Internal = "internal";
    public const string Confidential = "confidential";
    public const string Restricted = "restricted";

    public const int RestrictedRiskScore = 90;

    public readonly record struct Result(string Level, int FindingCount, int? MaxRiskScore, bool Bulk);

    public static Result Classify(IReadOnlyList<PiiDiscoveryDetector.DetectionMatch> matches, string? unmatchedClassification)
    {
        if (matches.Count == 0)
        {
            return new Result(NormalizeUnmatched(unmatchedClassification), 0, null, false);
        }

        var maxRisk = matches.Max(m => m.RiskScore);
        var bulk = matches
            .GroupBy(m => (m.DetectionType, m.RuleName))
            .Any(g => g.Count() >= PiiDiscoveryDetector.BulkInstanceThreshold);
        var level = maxRisk >= RestrictedRiskScore || bulk ? Restricted : Confidential;
        return new Result(level, matches.Count, maxRisk, bulk);
    }

    // Only the two non-sensitive levels are configurable; anything else
    // (absent, an older manager, a typo) falls back to the safer default.
    public static string NormalizeUnmatched(string? value) =>
        string.Equals(value, Public, StringComparison.Ordinal) ? Public : Internal;
}
