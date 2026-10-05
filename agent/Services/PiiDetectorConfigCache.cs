using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Turns the enabled pii_discovery policy's discovery_config into the
// DetectorConfig PiiDiscoveryDetector.Scan takes: exactly the built-in
// detectors the policy lists, plus its custom regex/keyword rules -- never
// "all on". Shared by every caller that scans text (file discovery,
// clipboard), so they can't drift apart in what a policy enables.
//
// Compiles custom regex rules once per resolved-policy-hash change rather
// than once per scan -- PolicyPollIntervalSeconds is typically much longer
// than the rate scans happen at, so this avoids redundant Regex compilation.
// A rule with an invalid/unparseable pattern (shouldn't happen given
// routes/policies.js's server-side compile-check, but a stale cached
// policy.json from before that validation existed is a real possibility)
// is logged and skipped rather than aborting the whole scan. One instance
// per caller; thread-safe.
public sealed class PiiDetectorConfigCache
{
    private readonly ILogger _logger;
    private readonly object _lock = new();
    private string? _cachedForHash;
    private string? _cachedPolicyId;
    private PiiDiscoveryDetector.DetectorConfig? _cachedDetectorConfig;

    public PiiDetectorConfigCache(ILogger logger) => _logger = logger;

    public PiiDiscoveryDetector.DetectorConfig Get(string resolvedHash, string policyId, DiscoveryConfig config)
    {
        lock (_lock)
        {
            if (_cachedForHash == resolvedHash && _cachedPolicyId == policyId && _cachedDetectorConfig is not null)
            {
                return _cachedDetectorConfig;
            }

            var customRegexRules = new List<PiiDiscoveryDetector.CustomRegexRule>();
            foreach (var rule in config.CustomRegexRules ?? new List<CustomRegexRuleConfig>())
            {
                try
                {
                    var compiled = new Regex(rule.Pattern, RegexOptions.Compiled, TimeSpan.FromMilliseconds(500));
                    customRegexRules.Add(new PiiDiscoveryDetector.CustomRegexRule(rule.Name, compiled));
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "[PII] Custom regex rule '{Name}' failed to compile -- skipping it for this scan.", rule.Name);
                }
            }

            var customKeywordRules = (config.CustomKeywordRules ?? new List<CustomKeywordRuleConfig>())
                .Select(r => new PiiDiscoveryDetector.CustomKeywordRule(r.Name, r.Keywords))
                .ToList();

            var detectors = config.Detectors ?? new List<string>();
            var detectorConfig = new PiiDiscoveryDetector.DetectorConfig(
                CardNumber: detectors.Contains(PiiDetectionTypes.CardNumber),
                Iban: detectors.Contains(PiiDetectionTypes.Iban),
                NationalId: detectors.Contains(PiiDetectionTypes.NationalId),
                Phone: detectors.Contains(PiiDetectionTypes.Phone),
                PassportNumber: detectors.Contains(PiiDetectionTypes.PassportNumber),
                CustomRegexRules: customRegexRules,
                CustomKeywordRules: customKeywordRules,
                Email: detectors.Contains(PiiDetectionTypes.Email),
                BankAccount: detectors.Contains(PiiDetectionTypes.BankAccount),
                CustomerId: detectors.Contains(PiiDetectionTypes.CustomerId),
                OrderId: detectors.Contains(PiiDetectionTypes.OrderId),
                Address: detectors.Contains(PiiDetectionTypes.Address),
                DateOfBirth: detectors.Contains(PiiDetectionTypes.DateOfBirth),
                MinConfidence: NormalizeMinConfidence(config.MinConfidence));

            _cachedForHash = resolvedHash;
            _cachedPolicyId = policyId;
            _cachedDetectorConfig = detectorConfig;
            return detectorConfig;
        }
    }

    // The manager validates min_confidence to [0, 1]; a stale or hand-edited
    // policy.json is clamped rather than trusted. Absent/NaN = 0 (report
    // everything -- the behavior before the threshold existed).
    internal static double NormalizeMinConfidence(double? value) =>
        value is { } v && !double.IsNaN(v) ? Math.Clamp(v, 0.0, 1.0) : 0.0;
}

public static class PiiMatchReporting
{
    // Collapses a bulk group of same-type detections (see
    // PiiDiscoveryDetector.BulkInstanceThreshold -- these are the same
    // matches PiiDiscoveryDetector already escalated RiskScore for) down
    // to a single reported event instead of one per match. A file with 50
    // leaked card numbers should read as one incident saying "50
    // instances found", not flood the manager's Alert Center with 50
    // near-identical rows.
    //
    // Because incidents/alerts are created by a database trigger keyed off
    // each event INSERT, sending fewer event rows for a bulk case is enough
    // on its own to get fewer incidents/alerts too.
    //
    // The instance count is folded into MaskedValue (a free-text field
    // already sent today) rather than added as a new structured column.
    // scope names where the matches were found ("this file").
    public static IEnumerable<PiiDiscoveryDetector.DetectionMatch> CollapseBulkMatches(
        IReadOnlyList<PiiDiscoveryDetector.DetectionMatch> matches, string scope)
    {
        foreach (var group in matches.GroupBy(m => (m.DetectionType, m.RuleName)))
        {
            var groupList = group.ToList();
            if (groupList.Count < PiiDiscoveryDetector.BulkInstanceThreshold)
            {
                foreach (var match in groupList)
                {
                    yield return match;
                }
                continue;
            }

            var representative = groupList[0];
            var extraCount = groupList.Count - 1;
            yield return representative with
            {
                MaskedValue = $"{representative.MaskedValue} (+{extraCount} more instance" +
                              $"{(extraCount == 1 ? "" : "s")} of {representative.DetectionType} in {scope})",
            };
        }
    }
}
