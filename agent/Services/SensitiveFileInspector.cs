namespace EndpointDlp.Agent.Services;

// One flagged file. FileName is the base name only (never the full path
// -- same "never let more than necessary leave the box" reasoning as
// PiiDetector only ever producing masked values). DetectionType mirrors
// PiiDetector's full vocabulary (card_number/iban/national_id/email/
// phone/passport_number/ip_address/cloud_credential/order_id/
// invoice_number/tracking_number/discount_code/gift_card_code/
// product_barcode/sku/rma_number/wallet_transaction_id/
// loyalty_member_id/db_connection_string/internal_cost_price/
// employee_salary) when the flag came from actually reading file
// content, or "sensitive_file" for a filename/extension heuristic hit
// with no content read. (bulk_pii_export is scan-level, not file-level,
// so it never appears here.)
public record FileSensitivityMatch(string DetectionType, string MaskedValue, double Confidence, int RiskScore, string FileName);

// Two tiers, in order of how much confidence they deserve:
//
//   1. Filename/extension heuristics (cheap, no disk read): flags files
//      whose name suggests sensitive content (e.g. "salary_march.xlsx",
//      "cnic_scan.pdf") or whose extension is commonly sensitive
//      (financial spreadsheets, key/cert files). Low-to-moderate
//      confidence -- a name match is a hint, not proof.
//
//   2. Content scan for text-extractable formats (.txt, .csv, .log):
//      actually reads the file (bounded to MaxContentBytes so a huge log
//      file doesn't stall the clipboard poll loop) and reuses PiiDetector
//      against it. A content hit is strictly more trustworthy than a name
//      hit, so it's reported instead of (not in addition to) a name-based
//      match for the same file.
//
// Deliberately does NOT try to parse .docx/.pdf/.xlsx content -- that
// needs real parsers (OpenXML, a PDF text extractor) which is a
// reasonable future milestone, not a clipboard-monitoring one. Those
// extensions still get the filename/extension heuristic tier.
public static class SensitiveFileInspector
{
    private const int MaxContentBytes = 200 * 1024;

    private static readonly HashSet<string> TextExtractableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".csv", ".log",
    };

    private static readonly HashSet<string> SensitiveExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pfx", ".pem", ".key", ".p12", // key material
        ".xlsx", ".xls", ".pdf", ".docx", ".doc", // common document carriers for the keyword check below
    };

    private static readonly string[] SensitiveNameKeywords =
    {
        "cnic", "passport", "salary", "payroll", "confidential", "contract",
        "statement", "account", "invoice", "tax", "iban", "ssn", "payslip",
        // E-commerce-specific: bulk exports named after what they contain
        // (e.g. "orders_export.csv", "gift_card_codes.xlsx") are exactly
        // the kind of file worth a heuristic hit even before any content
        // scan runs.
        "order", "tracking", "giftcard", "gift_card", "coupon", "voucher",
        "sku", "barcode", "rma", "return", "jazzcash", "easypaisa", "loyalty", "rewards",
        // Insider-threat-relevant: config files carrying real credentials,
        // and internal pricing/HR exports an employee shouldn't be moving
        // off the corporate network.
        "appsettings", "connectionstring", "wholesale", "margin", "cost_price",
    };

    public static IReadOnlyList<FileSensitivityMatch> InspectFiles(IEnumerable<string> filePaths)
    {
        var results = new List<FileSensitivityMatch>();

        foreach (var path in filePaths)
        {
            var fileName = Path.GetFileName(path);
            var extension = Path.GetExtension(path);

            if (TextExtractableExtensions.Contains(extension))
            {
                var contentMatches = TryScanContent(path, fileName);
                if (contentMatches.Count > 0)
                {
                    results.AddRange(contentMatches);
                    continue; // content hit supersedes a name-based guess for this file
                }
            }

            var nameMatch = CheckNameHeuristic(fileName, extension);
            if (nameMatch is not null)
            {
                results.Add(nameMatch);
            }
        }

        return results;
    }

    private static List<FileSensitivityMatch> TryScanContent(string path, string fileName)
    {
        var matches = new List<FileSensitivityMatch>();
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return matches;
            }

            string content;
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var reader = new StreamReader(stream))
            {
                var buffer = new char[MaxContentBytes];
                var read = reader.Read(buffer, 0, buffer.Length);
                content = new string(buffer, 0, read);
            }

            foreach (var piiMatch in PiiDetector.Scan(content))
            {
                matches.Add(new FileSensitivityMatch(
                    piiMatch.DetectionType, piiMatch.MaskedValue, piiMatch.Confidence, piiMatch.RiskScore, fileName));
            }
        }
        catch (IOException)
        {
            // File locked/in use/deleted between the clipboard event and
            // this read -- not worth surfacing as an error, just skip it.
        }
        catch (UnauthorizedAccessException)
        {
            // Same reasoning -- permissions can change or the file can be
            // on a share the agent's service account can't reach.
        }

        return matches;
    }

    private static FileSensitivityMatch? CheckNameHeuristic(string fileName, string extension)
    {
        var nameHasKeyword = SensitiveNameKeywords.Any(
            k => fileName.Contains(k, StringComparison.OrdinalIgnoreCase));
        var extensionIsSensitive = SensitiveExtensions.Contains(extension);

        if (!nameHasKeyword && !extensionIsSensitive)
        {
            return null;
        }

        // Both signals present -> more confident than either alone.
        var confidence = nameHasKeyword && extensionIsSensitive ? 0.6 : 0.4;
        var riskScore = nameHasKeyword && extensionIsSensitive ? 55 : 35;

        return new FileSensitivityMatch("sensitive_file", fileName, confidence, riskScore, fileName);
    }
}
