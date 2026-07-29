using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;
using Microsoft.Extensions.Logging;

namespace EndpointDlp.Agent.Services;

// One flagged match. MaskedValue is the only form of the sensitive text
// that ever leaves this class -- callers (ScreenIntelligenceWorker,
// ClipboardMonitorWorker) never see the raw matched substring, so there's
// no code path that could accidentally forward it to the manager unmasked.
//
// The fields beyond Confidence/RiskScore exist purely for the console's
// "why was this flagged" explainability panel -- none of them carry raw
// matched text (ContextWindow itself never leaves this class, same
// reasoning as the masked value), just the same small set of structural
// signals the classifier and fallback heuristic already computed anyway.
public record DetectionMatch(
    string DetectionType,
    string MaskedValue,
    double Confidence,
    int RiskScore,
    string ScoreSource, // "ml", "heuristic_fallback", or "aggregate_heuristic" (bulk_pii_export only)
    double? MlProbability, // null unless ScoreSource is "ml"
    bool HasChecksum,
    bool ChecksumValid,
    int PositiveKeywordHits,
    int NegativeKeywordHits);

// Detection pipeline: regex/structural candidate generation (unchanged in
// spirit from the original rule-based version) feeding a trained ML.NET
// binary classifier (see PiiClassifierService and
// tools/PiiClassifierTrainer) that decides, per candidate, whether it's a
// genuine match or a false positive, and how confident to be either way.
//
// Why keep the regex stage at all instead of just handing raw text to a
// model: structural pattern matching is still the right tool for "does
// this look like a card number/CNIC/IBAN shape at all" -- it's exact,
// fast, and interpretable. What regex alone can't do well is tell a real
// card number apart from a documentation example, or a real server IP
// from a version string that happens to look like one; that's what the
// classifier stage adds on top, using context (surrounding keywords) that
// a shape-only regex has no way to see.
//
// OCR-tolerant matching: Scan() normalizes common Tesseract misreads
// (dash variants, letter/digit look-alikes in digit-only fields) before
// applying patterns, and the CNIC pattern accepts an optional dash and a
// small set of confusable letters in digit positions. This trades a
// little precision for meaningfully better recall against OCR noise --
// worth stating explicitly as a tradeoff in the project writeup rather
// than treating it as a hidden gap.
//
// Graceful degradation: if no model has been trained/deployed yet (see
// PiiClassifierService.Predict returning null), Scan() falls back to the
// original flat confidence values this project shipped with before this
// milestone -- detection keeps working end to end even on a machine that
// hasn't had the classifier's model file placed next to the agent yet.
public static class PiiDetector
{
    // Set once from Program.cs (or a worker's constructor) so BuildMatch
    // can log why a candidate was suppressed. Left null-safe (all call
    // sites below use ?.) so nothing breaks if it's never assigned -- the
    // suppression logic itself doesn't depend on this being set, only
    // the diagnostics do.
    public static ILogger? Logger { get; set; }

    private static readonly Regex CardNumberPattern =
        new(@"\b(?:\d[ -]?){13,19}\b", RegexOptions.Compiled);

    // Generic IBAN shape: 2 letter country code, 2 check digits, up to 30
    // alphanumeric. Matches Pakistani IBANs (PK + ...) as well as others.
    // Shape alone used to be the only filter; PassesIbanChecksum (mod-97)
    // below now actually validates it, the same way PassesLuhn already
    // did for card numbers -- this was the single biggest false-positive
    // source in the original version, since almost anything matching
    // "2 letters + 2 digits + alphanumeric run" got flagged.
    private static readonly Regex IbanPattern =
        new(@"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b", RegexOptions.Compiled);

    // Pakistani CNIC format: 5 digits - 7 digits - 1 digit, with the dash
    // optional (OCR sometimes drops it) and a small set of OCR-confusable
    // letters tolerated in digit positions (normalized back to digits
    // before masking -- see NormalizeDigitLookalikes). CNIC has no
    // official checksum digit, unlike card numbers/IBANs -- context and
    // the classifier are the only levers available to cut false
    // positives here.
    private static readonly Regex NationalIdPattern =
        new(@"\b[\dOoIlSsBbZzUu]{5}-?[\dOoIlSsBbZzUu]{7}-?[\dOoIlSsBbZzUu]\b", RegexOptions.Compiled);

    private static readonly Regex EmailPattern =
        new(@"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", RegexOptions.Compiled);

    // Pakistani mobile format: +92 or 0, then 3xx, then 7 digits, with
    // optional space/dash separators.
    private static readonly Regex PhonePattern =
        new(@"\b(?:\+92|0)3\d{2}[- ]?\d{7}\b", RegexOptions.Compiled);

    // Pakistani passport format: 2 letters + 7 digits (e.g. AB1234567).
    // No checksum digit exists for this format either -- same situation
    // as CNIC, context/classifier-gated.
    private static readonly Regex PassportPattern =
        new(@"\b[A-Z]{2}\d{7}\b", RegexOptions.Compiled);

    // IPv4 only, each octet bounded 0-255 by the alternation itself --
    // that bound is a real structural constraint, not just a shape guess,
    // which is why ip_address gets HasChecksum=0 rather than double
    // counting the same signal as a separate checksum flag.
    private static readonly Regex IpAddressPattern =
        new(@"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
            RegexOptions.Compiled);

    // AWS Access Key ID and GitHub personal access token (classic)
    // formats. Both are deliberately narrow, provider-specific prefixes --
    // a match against either is already strong structural evidence (there
    // is essentially no legitimate non-credential string shaped exactly
    // like "AKIA" + 16 uppercase-alphanumeric chars), which is why
    // ChecksumValid is set to 1 whenever either matches, same treatment
    // as a passed Luhn/mod-97 check.
    private static readonly Regex AwsAccessKeyPattern =
        new(@"\bAKIA[0-9A-Z]{16}\b", RegexOptions.Compiled);

    // Was "\bghp_[A-Za-z0-9]{36}\b" -- literal underscore, which
    // NormalizeOcrText (see below) silently rewrites to a hyphen before
    // this pattern ever runs, so it could never actually match a real
    // token. Same bug and same fix as payment_gateway_secret_key above:
    // accept either character in the separator position.
    private static readonly Regex GitHubTokenPattern =
        new(@"\bghp[-_][A-Za-z0-9]{36}\b", RegexOptions.Compiled);

    // --- E-commerce-specific detection types -------------------------
    //
    // These ten exist because Aegis DLP targets e-commerce endpoints
    // specifically: an order desk / support agent's screen and clipboard
    // regularly carry order-management data that a generic PII detector
    // (built around cards/CNIC/IBAN/passport) has no notion of at all.
    // None of these are "PII" in the classic sense, but they're the same
    // kind of thing this project already treats as sensitive despite not
    // being PII either (see cloud_credential): a bearer value that's
    // either directly redeemable for money (discount_code,
    // gift_card_code) or a lookup key an attacker can use to social-
    // engineer a real customer (order_id/tracking_number are exactly
    // what "your order #X is delayed, click here" smishing scams need).

    // ORD-2024015 / ORD2024015 style order references. Kept narrow (an
    // explicit ORD prefix) rather than matching bare numbers, since a
    // bare digit run has no way to be told apart from any other number
    // on screen -- the prefix is what makes this structurally
    // order-shaped at all, same reasoning as AWS/GitHub token prefixes.
    private static readonly Regex OrderIdPattern =
        new(@"\bORD-?\d{5,10}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // INV-2024088 style invoice references, same prefix reasoning as
    // order_id above.
    private static readonly Regex InvoiceNumberPattern =
        new(@"\bINV-?\d{5,10}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // UPU S10 international tracking-number shape: 2 letters, 8 digits,
    // 1 check digit, 2 letters (e.g. EE123456785PK). This is a real
    // published postal standard with an actual checksum (see
    // PassesS10Checksum below), so it gets the same
    // HasChecksum/ChecksumValid treatment as card_number/iban --
    // structurally validated, not just shape-matched. Domestic Pakistani
    // courier consignment numbers (TCS, Leopards, etc.) don't follow a
    // single public standard the way international/postal tracking does,
    // so this pattern is deliberately scoped to the one format that can
    // actually be validated; a courier-specific format is a reasonable
    // future addition once one is picked to support.
    private static readonly Regex TrackingNumberPattern =
        new(@"\b[A-Z]{2}\d{9}[A-Z]{2}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Discount/coupon/voucher codes have no distinctive shape of their
    // own (any short alphanumeric string could be one) -- unlike the
    // other types here, structural matching alone would be far too
    // noisy, so the regex itself requires the labelling word ("coupon
    // code", "promo code", etc.) immediately before the value. The code
    // itself is captured in group 1; BuildMatch is called against that
    // group's span, not the full match, so the label text isn't treated
    // as part of the sensitive value.
    private static readonly Regex DiscountCodePattern = new(
        @"\b(?:coupon|promo(?:tional)?|discount|voucher)\s*code\s*[:#-]?\s*([A-Z0-9]{4,12})\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Gift card codes are commonly presented as four dash-separated
    // alphanumeric blocks (e.g. 7X4K-9P2M-QW3E-8LT5). The all-digit
    // version of this exact shape is already claimed by CardNumberPattern
    // (and gated by Luhn), so this pattern only fires when at least one
    // letter is present -- see the has-a-letter check at the call site --
    // which is what keeps the two types from double-flagging the same
    // string.
    private static readonly Regex GiftCardCodePattern =
        new(@"\b[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Product barcode: UPC-A (12 digits) or EAN-13 (13 digits), both with
    // a real, publicly documented weighted checksum (see
    // PassesBarcodeChecksum below) -- same structural-validation
    // treatment as card_number/iban/tracking_number, not shape-only. A
    // catalog/pricing leak (competitor scraping SKUs and their barcodes
    // off an internal screen) is a real e-commerce-specific risk this
    // covers that none of the classic PII types would ever catch.
    // Note: EAN-13's 13-digit length sits inside CardNumberPattern's
    // 13-19 digit range, so the same digit run can in principle match
    // both patterns; in practice a string passing Luhn AND a genuinely
    // different weighted-mod-10 checksum by coincidence is rare enough
    // not to worry about for this milestone.
    private static readonly Regex ProductBarcodePattern =
        new(@"\b\d{12,13}\b", RegexOptions.Compiled);

    // SKU / internal product codes have no fixed shape across
    // businesses, so -- same reasoning as discount_code -- this requires
    // an explicit "SKU" label immediately before the value rather than
    // guessing at a shape.
    private static readonly Regex SkuPattern = new(
        @"\bSKU\s*[:#-]?\s*([A-Z0-9-]{4,15})\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // RMA-2024015 style return/refund/exchange references, same prefix
    // reasoning as order_id/invoice_number.
    private static readonly Regex RmaNumberPattern =
        new(@"\bRMA-?\d{4,10}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Mobile wallet (JazzCash / Easypaisa) transaction IDs -- a big share
    // of Pakistani e-commerce COD/online payment confirmations run
    // through one of these two, and a leaked transaction ID is a
    // legitimate fraud/social-engineering vector the same way
    // tracking_number is. Unlike UPU S10 or UPC/EAN, neither wallet
    // publishes an official public checksum for their transaction IDs,
    // so this is shape-plus-keyword gated only (the wallet name has to
    // appear near the digit run) -- same honest limitation this file
    // already accepts for national_id/passport_number.
    private static readonly Regex WalletTransactionIdPattern = new(
        @"\b(?:jazzcash|easypaisa|jazz\s*cash|easy\s*paisa)\D{0,20}?(\d{9,12})\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // LOY-102345 / MEM-102345 style loyalty/rewards membership numbers.
    private static readonly Regex LoyaltyMemberIdPattern =
        new(@"\b(?:LOY|MEM)-?\d{5,10}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Deliberately NOT attempted: full shipping/billing address
    // detection. A postal address is a free-text span with no reliable
    // regex shape (unlike everything above, which has either a fixed
    // structure or an explicit label to anchor on) -- catching one
    // properly needs NER/sequence labeling, not pattern matching. Adding
    // a weak heuristic here would mostly generate noise and would be
    // hard to defend as a real detector; a genuine address-extraction
    // model is a reasonable future milestone, not a regex one.

    // --- Insider-threat / sensitive-internal-data types ---------------
    //
    // Everything above targets data flowing OUT to a customer or
    // courier. These target data an employee/insider has access to that
    // a customer never would: database credentials, supplier cost
    // prices, payroll figures, payment-gateway secrets, admin-panel
    // logins, vendor payout accounts, and refund-override codes. Same
    // reasoning as cloud_credential/discount_code -- not PII, but exactly
    // the kind of thing an e-commerce DLP should flag when it turns up
    // somewhere it shouldn't (a support agent's screen, a personal email
    // draft, a USB copy).

    // mongodb://user:pass@host/db, postgres://user:pass@host:port/db,
    // mysql://user:pass@host:port/db -- the scheme + embedded
    // "user:pass@" segment is about as unambiguous a credential-leak
    // shape as AWS/GitHub token prefixes, so it gets the same
    // ChecksumValid=1 treatment.
    private static readonly Regex DbConnectionUriPattern = new(
        @"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql):\/\/[^\s:@\/]+:[^\s@\/]+@[^\s\/]+(?:\/[^\s]*)?",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // ADO.NET / SQL Server style key-value connection strings
    // ("Server=...;Database=...;User Id=...;Password=...;"). Real
    // connection strings vary the key order and which keys appear, so
    // rather than parsing the exact key sequence this matches a
    // Server=/Data Source= anchor followed, within a bounded window, by
    // a Password= assignment -- a heuristic window match, not a real
    // key-value parse, which is an honest tradeoff given how many valid
    // orderings exist.
    private static readonly Regex DbConnectionKeyValuePattern = new(
        @"\b(?:Server|Data Source)\s*=.{0,120}?Password\s*=\s*[^;\s]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Internal cost/wholesale price: a real margin figure (what the
    // business actually pays a supplier) is commercially sensitive in a
    // way the customer-facing sale price never is -- leaking it exposes
    // margin to a competitor or a customer trying to negotiate. Needs a
    // labelling keyword immediately before the amount, same reasoning as
    // discount_code (a bare currency amount has no way to be told apart
    // from any other price on screen).
    private static readonly Regex InternalCostPricePattern = new(
        @"\b(?:cost price|wholesale price|supplier cost|procurement cost|landed cost|unit cost)\s*[:\-]?\s*"
        + @"((?:Rs\.?|PKR|₨)\s*[\d,]+(?:\.\d{1,2})?)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Employee salary/payroll figures -- classic HR-data insider-threat
    // target, same label-plus-amount reasoning as internal_cost_price.
    private static readonly Regex EmployeeSalaryPattern = new(
        @"\b(?:salary|payroll|compensation|ctc|take-home|gross pay|net pay)\s*[:\-]?\s*"
        + @"((?:Rs\.?|PKR|₨)\s*[\d,]+(?:\.\d{1,2})?)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Payment-gateway secret key: Stripe (sk_live_/sk_test_) and Razorpay
    // (rzp_live_/rzp_test_) both prefix their server-side secret keys this
    // way -- Pakistani e-commerce backends increasingly integrate one of
    // these alongside JazzCash/Easypaisa for card acceptance. Same
    // reasoning as AWS/GitHub token prefixes: the prefix itself is narrow
    // enough that a match is already strong structural evidence, so it
    // gets ChecksumValid=1 rather than a real checksum (none is
    // published). This is a distinct insider-threat vector from
    // cloud_credential/db_connection_string -- a leaked gateway secret
    // lets someone issue refunds or read transaction history directly
    // against the store's live payment account, not just infrastructure.
    //
    // Uses [-_] rather than a literal underscore in each separator
    // position: NormalizeOcrText (see below) unconditionally rewrites
    // every underscore to a hyphen before any pattern runs, so by the
    // time this regex sees the text, a real "sk_live_..." key has
    // already become "sk-live-...". Matching only a literal underscore
    // here would mean this type could never fire at all -- accepting
    // either character is what actually survives that normalization
    // pass (and still matches the rare case where normalization is
    // bypassed and the underscore comes through untouched).
    private static readonly Regex PaymentGatewaySecretKeyPattern =
        new(@"\b(?:sk|rzp)[-_](?:live|test)[-_][A-Za-z0-9]{16,32}\b", RegexOptions.Compiled);

    // Internal admin-panel credential pair: an explicit admin username/
    // login label followed, within a bounded window, by a password
    // assignment -- same heuristic-window approach as
    // DbConnectionKeyValuePattern above, since real-world admin-panel
    // credential dumps (support runbooks, onboarding notes, config
    // exports) vary in exact key order and wording. Distinct from
    // db_connection_string: this targets the store's own admin/back-
    // office login (Shopify/WooCommerce/custom admin panel), which
    // grants a completely different kind of access -- catalog, pricing,
    // and customer-data edit rights -- than a database credential does.
    //
    // [_\s-]? (not just [_\s]?) for the same NormalizeOcrText reason as
    // payment_gateway_secret_key above: a genuine "admin_username" in the
    // source text arrives here as "admin-username" by the time this
    // regex runs, so the connector class has to include the hyphen or a
    // real underscore-style label would silently never match.
    private static readonly Regex AdminCredentialPairPattern = new(
        @"\badmin(?:[_\s-]?(?:user(?:name)?|login|id))\s*[:=]\s*\S+.{0,80}?pass(?:word)?\s*[:=]\s*\S+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.Singleline);

    // Vendor/supplier payout bank account number: unlike iban above (which
    // only matches the international IBAN shape), a domestic Pakistani
    // bank account number has no distinctive structure of its own -- it's
    // just a 10-16 digit run -- so this is entirely label-gated, same
    // reasoning as discount_code/sku. Distinct risk from a customer's own
    // IBAN leaking: this is the business's outbound payment rail to a
    // supplier, and an altered/leaked payout account is a classic
    // insider-fraud vector (redirecting a real vendor's payment to an
    // account the insider controls).
    private static readonly Regex VendorPayoutAccountPattern = new(
        @"\b(?:vendor|supplier|seller)\s*(?:payout|settlement|bank)?\s*account\s*(?:number|no\.?|#)?\s*[:#-]?\s*(\d{10,16})\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Manager/admin refund-override authorization code: e-commerce
    // support tooling commonly gates refunds above a normal agent's limit
    // behind a supervisor override code. That code leaking (screenshotted,
    // pasted into a personal chat, etc.) is a direct insider-fraud enabler
    // -- it lets whoever has it push through unauthorized refunds without
    // actually needing supervisor approval each time. Kept to two explicit
    // prefixes, same narrow-prefix reasoning as order_id/rma_number, since
    // a bare digit run again has no way to be told apart from anything
    // else on screen.
    private static readonly Regex RefundOverrideCodePattern =
        new(@"\b(?:OVR|MGRAUTH)-?\d{4,10}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // bulk_pii_export has no regex of its own -- see the aggregation
    // step at the end of Scan() below. It's a property of how many
    // customer-identifying matches show up together in one capture, not
    // a shape any single value has.
    private const int BulkExportThreshold = 5; // starting point -- tune against real usage, not a validated cutoff

    private static readonly HashSet<string> CustomerIdentifyingTypes = new()
    {
        "card_number", "iban", "national_id", "email", "phone", "passport_number", "wallet_transaction_id",
    };

    // Keywords that raise confidence a candidate is genuine, per type.
    // Fed into the classifier as a count (PositiveKeywordHits), not used
    // to hard-gate anything by themselves -- the model decides how much
    // weight they deserve, informed by ContextWindow's own featurized
    // text on top of this hand-picked count.
    private static readonly Dictionary<string, string[]> PositiveKeywords = new()
    {
        ["card_number"] = new[] { "card", "visa", "mastercard", "cvv", "expiry", "credit", "debit" },
        ["iban"] = new[] { "iban", "account", "bank", "swift", "beneficiary" },
        ["national_id"] = new[] { "cnic", "identity", "id card", "nadra" },
        ["email"] = new[] { "email", "contact", "reach", "mail" },
        ["phone"] = new[] { "phone", "cell", "mobile", "contact", "call" },
        ["passport_number"] = new[] { "passport", "travel document" },
        ["ip_address"] = new[] { "server", "host", "endpoint", "network", "ip address" },
        ["cloud_credential"] = new[] { "key", "secret", "token", "credential", "api" },
        // E-commerce-specific types (see the pattern block above).
        ["order_id"] = new[] { "order", "purchase", "checkout", "placed", "shipment" },
        ["invoice_number"] = new[] { "invoice", "bill", "receipt", "billing" },
        ["tracking_number"] = new[] { "tracking", "courier", "shipment", "consignment", "awb", "dispatch" },
        ["discount_code"] = new[] { "coupon", "promo", "discount", "voucher", "offer" },
        ["gift_card_code"] = new[] { "gift card", "giftcard", "redeem", "voucher" },
        ["product_barcode"] = new[] { "barcode", "upc", "ean", "scan", "product code" },
        ["sku"] = new[] { "sku", "stock keeping unit", "product code", "item code" },
        ["rma_number"] = new[] { "return", "refund", "exchange", "rma", "replacement" },
        ["wallet_transaction_id"] = new[] { "jazzcash", "easypaisa", "wallet", "mobile account", "transaction" },
        ["loyalty_member_id"] = new[] { "loyalty", "rewards", "membership", "points", "member" },
        // Insider-threat / sensitive-internal-data types.
        ["db_connection_string"] = new[] { "server", "database", "password", "connection string", "credential" },
        ["internal_cost_price"] = new[] { "cost price", "wholesale", "supplier cost", "procurement", "margin", "markup" },
        ["employee_salary"] = new[] { "salary", "payroll", "compensation", "ctc", "take-home" },
        ["payment_gateway_secret_key"] = new[] { "stripe", "razorpay", "gateway", "secret key", "api key", "payment" },
        ["admin_credential_pair"] = new[] { "admin", "backoffice", "back office", "dashboard", "panel", "login" },
        ["vendor_payout_account"] = new[] { "vendor", "supplier", "payout", "settlement", "bank account" },
        ["refund_override_code"] = new[] { "override", "authorization", "refund", "manager", "supervisor", "approval" },
    };

    // Suppressive keywords, shared across all types -- the single
    // strongest signal for the false-positive case this whole milestone
    // was built to catch: a structurally/checksum-valid value that's
    // obviously a documentation or test placeholder rather than real
    // data. (Visa's own public test number, 4111111111111111, is
    // genuinely Luhn-valid -- this is why context has to matter even for
    // checksum-backed types, not just shape-only ones.)
    //
    // Deliberately does NOT include "invoice", "order", "tracking", or
    // "reference" (it used to). Aegis DLP targets e-commerce endpoints,
    // where those words sit next to genuine customer PII constantly -- a
    // real invoice legitimately contains a real card number, a real
    // order confirmation legitimately contains a real phone number.
    // Treating them as universal suppression signals was actively
    // hiding true positives in exactly the domain this product is for.
    // They're meaningful POSITIVE keywords for the new order_id/
    // invoice_number/tracking_number types above instead, where that
    // context is exactly right rather than exactly wrong.
    //
    // Also deliberately does NOT include "staging", "sandbox", "qa", or
    // "uat" -- those name a real non-production *environment*, not a
    // fake value. A staging database credential or a UAT admin login is
    // still a real credential; treating the environment name as a
    // suppression signal would hide genuine leaks instead of filtering
    // noise, which is the opposite of what this list is for.
    private static readonly string[] NegativeKeywords =
    {
        "test", "sample", "dummy", "example", "lorem", "placeholder", "version", "demo",
        "fake", "mock", "fixture", "specimen", "synthetic", "boilerplate", "hypothetical",
        "for illustration", "for demonstration", "redacted", "todo", "tbd",
    };

    // Local-parts/domains that are essentially never a real person's
    // contact address -- a deterministic pre-filter rather than
    // something worth spending classifier capacity on, since these are
    // near-100%-certain non-matches by construction.
    private static readonly HashSet<string> NonSensitiveEmailLocalParts = new(StringComparer.OrdinalIgnoreCase)
    {
        "noreply", "no-reply", "donotreply", "do-not-reply", "postmaster", "webmaster", "mailer-daemon",
    };

    private static readonly HashSet<string> NonSensitiveEmailDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "example.com", "example.org", "example.net", "test.com", "mailinator.com",
    };

    public static IReadOnlyList<DetectionMatch> Scan(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return Array.Empty<DetectionMatch>();
        }

        text = NormalizeOcrText(text);

        var matches = new List<DetectionMatch>();

        foreach (Match m in CardNumberPattern.Matches(text))
        {
            var digitsOnly = Regex.Replace(m.Value, @"[ -]", "");
            if (digitsOnly.Length is < 13 or > 19 || !PassesLuhn(digitsOnly))
            {
                continue; // digit run that isn't actually a valid card number, skip
            }

            var match = BuildMatch("card_number", MaskCardNumber(digitsOnly), text, m.Index, m.Length,
                digitsOnly, hasChecksum: true, checksumValid: true);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in IbanPattern.Matches(text))
        {
            if (!PassesIbanChecksum(m.Value))
            {
                continue; // shape matched but mod-97 failed -- not a real IBAN
            }

            var match = BuildMatch("iban", MaskGeneric(m.Value, keepStart: 4, keepEnd: 2), text, m.Index, m.Length,
                m.Value, hasChecksum: true, checksumValid: true);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in NationalIdPattern.Matches(text))
        {
            var normalized = NormalizeDigitLookalikes(m.Value);
            var match = BuildMatch("national_id", MaskNationalId(normalized), text, m.Index, m.Length,
                normalized, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in EmailPattern.Matches(text))
        {
            if (IsKnownNonSensitiveEmail(m.Value))
            {
                continue; // noreply@..., @example.com, etc. -- never worth flagging
            }

            var match = BuildMatch("email", MaskEmail(m.Value), text, m.Index, m.Length,
                m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in PhonePattern.Matches(text))
        {
            var match = BuildMatch("phone", MaskGeneric(m.Value, keepStart: 3, keepEnd: 2), text, m.Index, m.Length,
                m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in PassportPattern.Matches(text))
        {
            var match = BuildMatch("passport_number", MaskGeneric(m.Value, keepStart: 2, keepEnd: 2), text, m.Index,
                m.Length, m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in IpAddressPattern.Matches(text))
        {
            var match = BuildMatch("ip_address", MaskIpAddress(m.Value), text, m.Index, m.Length,
                m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in AwsAccessKeyPattern.Matches(text))
        {
            var match = BuildMatch("cloud_credential", MaskGeneric(m.Value, keepStart: 4, keepEnd: 4), text, m.Index,
                m.Length, m.Value, hasChecksum: true, checksumValid: true);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in GitHubTokenPattern.Matches(text))
        {
            var match = BuildMatch("cloud_credential", MaskGeneric(m.Value, keepStart: 4, keepEnd: 4), text, m.Index,
                m.Length, m.Value, hasChecksum: true, checksumValid: true);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in OrderIdPattern.Matches(text))
        {
            var match = BuildMatch("order_id", MaskGeneric(m.Value, keepStart: 3, keepEnd: 2), text, m.Index,
                m.Length, m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in InvoiceNumberPattern.Matches(text))
        {
            var match = BuildMatch("invoice_number", MaskGeneric(m.Value, keepStart: 3, keepEnd: 2), text, m.Index,
                m.Length, m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in TrackingNumberPattern.Matches(text))
        {
            if (!PassesS10Checksum(m.Value.ToUpperInvariant()))
            {
                continue; // right shape, wrong check digit -- not a real S10 tracking number
            }

            var match = BuildMatch("tracking_number", MaskGeneric(m.Value, keepStart: 2, keepEnd: 2), text, m.Index,
                m.Length, m.Value, hasChecksum: true, checksumValid: true);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in DiscountCodePattern.Matches(text))
        {
            var code = m.Groups[1];
            var match = BuildMatch("discount_code", MaskGeneric(code.Value, keepStart: 2, keepEnd: 0), text,
                code.Index, code.Length, code.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in GiftCardCodePattern.Matches(text))
        {
            if (!m.Value.Any(char.IsLetter))
            {
                continue; // pure-digit 4x4 groups are already CardNumberPattern's territory (Luhn-gated)
            }

            var match = BuildMatch("gift_card_code", MaskGeneric(m.Value, keepStart: 4, keepEnd: 4), text, m.Index,
                m.Length, m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in ProductBarcodePattern.Matches(text))
        {
            if (!PassesBarcodeChecksum(m.Value))
            {
                continue; // right length, wrong check digit -- not a real UPC-A/EAN-13 barcode
            }

            var match = BuildMatch("product_barcode", MaskGeneric(m.Value, keepStart: 3, keepEnd: 3), text, m.Index,
                m.Length, m.Value, hasChecksum: true, checksumValid: true);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in SkuPattern.Matches(text))
        {
            var code = m.Groups[1];
            var match = BuildMatch("sku", MaskGeneric(code.Value, keepStart: 2, keepEnd: 0), text,
                code.Index, code.Length, code.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in RmaNumberPattern.Matches(text))
        {
            var match = BuildMatch("rma_number", MaskGeneric(m.Value, keepStart: 3, keepEnd: 2), text, m.Index,
                m.Length, m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in WalletTransactionIdPattern.Matches(text))
        {
            var digits = m.Groups[1];
            var match = BuildMatch("wallet_transaction_id", MaskGeneric(digits.Value, keepStart: 2, keepEnd: 2), text,
                digits.Index, digits.Length, digits.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in LoyaltyMemberIdPattern.Matches(text))
        {
            var match = BuildMatch("loyalty_member_id", MaskGeneric(m.Value, keepStart: 3, keepEnd: 2), text,
                m.Index, m.Length, m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in DbConnectionUriPattern.Matches(text))
        {
            var match = BuildMatch("db_connection_string", MaskConnectionString(m.Value), text, m.Index, m.Length,
                m.Value, hasChecksum: true, checksumValid: true);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in DbConnectionKeyValuePattern.Matches(text))
        {
            var match = BuildMatch("db_connection_string", MaskConnectionString(m.Value), text, m.Index, m.Length,
                m.Value, hasChecksum: true, checksumValid: true);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in InternalCostPricePattern.Matches(text))
        {
            var amount = m.Groups[1];
            var match = BuildMatch("internal_cost_price", MaskGeneric(amount.Value, keepStart: 2, keepEnd: 0), text,
                amount.Index, amount.Length, amount.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in EmployeeSalaryPattern.Matches(text))
        {
            var amount = m.Groups[1];
            var match = BuildMatch("employee_salary", MaskGeneric(amount.Value, keepStart: 2, keepEnd: 0), text,
                amount.Index, amount.Length, amount.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in PaymentGatewaySecretKeyPattern.Matches(text))
        {
            var match = BuildMatch("payment_gateway_secret_key", MaskGeneric(m.Value, keepStart: 8, keepEnd: 4),
                text, m.Index, m.Length, m.Value, hasChecksum: true, checksumValid: true);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in AdminCredentialPairPattern.Matches(text))
        {
            var match = BuildMatch("admin_credential_pair", MaskAdminCredentialPair(m.Value), text, m.Index,
                m.Length, m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in VendorPayoutAccountPattern.Matches(text))
        {
            var account = m.Groups[1];
            var match = BuildMatch("vendor_payout_account", MaskGeneric(account.Value, keepStart: 2, keepEnd: 2),
                text, account.Index, account.Length, account.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        foreach (Match m in RefundOverrideCodePattern.Matches(text))
        {
            var match = BuildMatch("refund_override_code", MaskGeneric(m.Value, keepStart: 3, keepEnd: 2), text,
                m.Index, m.Length, m.Value, hasChecksum: false, checksumValid: false);
            if (match is not null) matches.Add(match);
        }

        // Insider-threat signal: bulk PII export. One customer's card
        // number showing up during a support call is routine. Five or
        // more DISTINCT customer-identifying values surfacing in the
        // same screen capture or clipboard paste looks like someone
        // paging through (or has already assembled) a customer list --
        // the shape of a bulk exfiltration attempt, not routine order
        // handling. This is a property of the whole scan, not any single
        // candidate, so there's no PiiClassifierService call here; it's
        // added directly as its own synthetic match with its own scoring
        // path so the explainability panel doesn't misreport it as ML-
        // or fallback-scored.
        var customerPiiCount = matches.Count(m => CustomerIdentifyingTypes.Contains(m.DetectionType));
        if (customerPiiCount >= BulkExportThreshold)
        {
            matches.Add(new DetectionMatch(
                DetectionType: "bulk_pii_export",
                MaskedValue: $"{customerPiiCount} distinct customer PII values in one capture",
                Confidence: 0.95,
                RiskScore: 95,
                ScoreSource: "aggregate_heuristic",
                MlProbability: null,
                HasChecksum: false,
                ChecksumValid: false,
                PositiveKeywordHits: 0,
                NegativeKeywordHits: 0));
        }

        return matches;
    }

    // Builds features for one candidate, asks the trained classifier for
    // a probability, and turns that into a final confidence/risk score --
    // or suppresses the candidate entirely if the classifier is confident
    // it's a false positive. This is the one place every detection type
    // funnels through, so tiering logic only needs to live once.
    private static DetectionMatch? BuildMatch(
        string type, string maskedValue, string fullText, int matchIndex, int matchLength,
        string rawMatchedValue, bool hasChecksum, bool checksumValid)
    {
        var window = ExtractContextWindow(fullText, matchIndex, matchLength);
        var positiveKeywords = PositiveKeywords.TryGetValue(type, out var kws) ? kws : Array.Empty<string>();

        var features = new PiiCandidateFeatures
        {
            DetectionType = type,
            Length = rawMatchedValue.Length,
            DigitRatio = ComputeDigitRatio(rawMatchedValue),
            HasChecksum = hasChecksum ? 1f : 0f,
            ChecksumValid = checksumValid ? 1f : 0f,
            PositiveKeywordHits = CountKeywords(window, positiveKeywords),
            NegativeKeywordHits = CountKeywords(window, NegativeKeywords),
            ContextWindow = window,
        };

        var prediction = PiiClassifierService.Predict(features);

        double confidence;
        string scoreSource;
        double? mlProbability = null;
        if (prediction is null)
        {
            // No model trained/deployed yet -- fall back to this
            // project's original flat-confidence behavior so detection
            // keeps working end to end regardless.
            confidence = checksumValid ? 0.90 : type switch
            {
                "email" => 0.70,
                "phone" => 0.65,
                _ => 0.60,
            };
            scoreSource = "heuristic_fallback";
        }
        else
        {
            confidence = prediction.Probability;
            scoreSource = "ml";
            mlProbability = prediction.Probability;
        }

        // A mathematically valid checksum (Luhn/mod-97/known credential
        // prefix) is strong enough evidence on its own that a shaky ML
        // score should lower its reported confidence, not hide it
        // outright -- so checksum-backed types get a much more lenient
        // suppression floor than shape-only types.
        var suppressThreshold = checksumValid ? 0.15 : 0.5;
        if (confidence < suppressThreshold)
        {
            Logger?.LogInformation(
                "[PII] {Type} candidate suppressed: source={Source}, confidence={Confidence:F2} < threshold={Threshold:F2} " +
                "(checksum={HasChecksum}/{ChecksumValid}, +kw={PosKw}, -kw={NegKw}).",
                type, scoreSource, confidence, suppressThreshold, hasChecksum, checksumValid,
                features.PositiveKeywordHits, features.NegativeKeywordHits);
            return null;
        }

        Logger?.LogInformation(
            "[PII] {Type} candidate accepted: source={Source}, confidence={Confidence:F2} " +
            "(checksum={HasChecksum}/{ChecksumValid}, +kw={PosKw}, -kw={NegKw}).",
            type, scoreSource, confidence, hasChecksum, checksumValid,
            features.PositiveKeywordHits, features.NegativeKeywordHits);

        var riskScore = (int)Math.Round(Math.Clamp(confidence, 0, 1) * 100);
        return new DetectionMatch(
            type,
            maskedValue,
            Math.Round(confidence, 2),
            riskScore,
            scoreSource,
            mlProbability.HasValue ? Math.Round(mlProbability.Value, 2) : null,
            hasChecksum,
            checksumValid,
            (int)features.PositiveKeywordHits,
            (int)features.NegativeKeywordHits);
    }

    private static float ComputeDigitRatio(string value)
    {
        if (value.Length == 0) return 0f;
        var digits = value.Count(char.IsDigit);
        return (float)digits / value.Length;
    }

    // Window of characters around a match, with commas stripped so this
    // can never break CSV parsing if a captured window is ever logged or
    // exported for future training data. Radius of 40 chars each side is
    // wide enough to catch a keyword like "test" a few words away without
    // pulling in unrelated surrounding paragraphs.
    private static string ExtractContextWindow(string text, int matchIndex, int matchLength, int radius = 40)
    {
        var start = Math.Max(0, matchIndex - radius);
        var end = Math.Min(text.Length, matchIndex + matchLength + radius);
        return text[start..end].Replace(',', ' ');
    }

    private static float CountKeywords(string window, string[] keywords)
    {
        if (keywords.Length == 0) return 0f;
        var lower = window.ToLowerInvariant();
        return keywords.Count(lower.Contains);
    }

    private static bool IsKnownNonSensitiveEmail(string email)
    {
        var atIndex = email.IndexOf('@');
        if (atIndex <= 0) return false;

        var localPart = email[..atIndex];
        var domain = email[(atIndex + 1)..];

        return NonSensitiveEmailLocalParts.Contains(localPart) || NonSensitiveEmailDomains.Contains(domain);
    }

    // Fixes OCR's most common dash-like misreads (en-dash, em-dash,
    // underscore) so patterns expecting a literal '-' still match.
    private static string NormalizeOcrText(string text) =>
        text.Replace('\u2013', '-').Replace('\u2014', '-').Replace('_', '-');

    // Maps OCR's common letter/digit look-alikes back to digits. Only
    // applied to already-matched national_id text (not the whole
    // document), so it can't corrupt unrelated content.
    private static string NormalizeDigitLookalikes(string value) =>
        value.Replace('O', '0').Replace('o', '0')
             .Replace('I', '1').Replace('l', '1')
             .Replace('S', '5').Replace('s', '5')
             .Replace('B', '8').Replace('b', '8')
             .Replace('Z', '2').Replace('z', '2')
             .Replace('U', '0').Replace('u', '0');

    // Standard mod-10 Luhn check, same validation real card processors use
    // -- filters out ordinary long digit runs (order numbers, phone
    // sequences, timestamps) that happen to be 13-19 digits but aren't
    // actually valid card numbers.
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

    // Standard IBAN mod-97 validation (ISO 7064 MOD 97-10): move the
    // first 4 characters to the end, convert letters to numbers (A=10 ...
    // Z=35), then the whole thing must be congruent to 1 mod 97. This was
    // completely missing before -- the original IBAN pattern flagged
    // anything of the right shape regardless of whether it was a real
    // IBAN, which was the single biggest false-positive source in the
    // original detector.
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
                return false; // unexpected character for an IBAN
            }
        }

        // mod 97 over a (potentially huge) numeric string, done digit by
        // digit to avoid overflowing a normal integer type.
        var remainder = 0;
        foreach (var digit in numeric.ToString())
        {
            remainder = (remainder * 10 + (digit - '0')) % 97;
        }

        return remainder == 1;
    }

    // UPU S10 check-digit validation for the tracking-number pattern
    // above: 2 letters, 8 data digits, 1 check digit, 2 letters. Weights
    // 8,6,4,2,3,5,9,7 are applied to the 8 data digits; the check digit
    // is 11 minus (weighted sum mod 11), with the standard two special
    // cases (remainder 0 -> check digit 5, remainder 1 -> check digit 0)
    // per the published S10 standard. Implemented in good faith from the
    // public spec -- worth spot-checking against a handful of real
    // tracking numbers during testing rather than treating it as
    // guaranteed bit-for-bit correct, the same honesty this file already
    // applies to the OCR-tolerance tradeoffs above.
    private static readonly int[] S10Weights = { 8, 6, 4, 2, 3, 5, 9, 7 };

    private static bool PassesS10Checksum(string value)
    {
        if (value.Length != 13) return false;

        var digits = value[2..11]; // 8 data digits + 1 check digit, after the 2 leading letters
        if (!digits.All(char.IsDigit)) return false;

        var sum = 0;
        for (var i = 0; i < 8; i++)
        {
            sum += (digits[i] - '0') * S10Weights[i];
        }

        var remainder = sum % 11;
        var expectedCheckDigit = remainder switch
        {
            0 => 5,
            1 => 0,
            _ => 11 - remainder,
        };

        var actualCheckDigit = digits[8] - '0';
        return actualCheckDigit == expectedCheckDigit;
    }

    // UPC-A (12 digit) / EAN-13 (13 digit) weighted mod-10 checksum, per
    // the public GS1 specification. The two standards use the opposite
    // weight assignment (UPC-A: 3x on odd 1-indexed positions; EAN-13:
    // 3x on even 1-indexed positions), which is why they're handled as
    // two separate branches rather than one shared formula. Same
    // "implemented in good faith from the public spec, worth spot-
    // checking against real values" caveat as PassesS10Checksum above.
    private static bool PassesBarcodeChecksum(string digits)
    {
        if (digits.Length == 12) // UPC-A: d1..d11 data, d12 check digit
        {
            var oddSum = 0; // weight 3 -- odd 1-indexed positions (0-indexed i=0,2,4,6,8,10)
            var evenSum = 0; // weight 1 -- even 1-indexed positions (0-indexed i=1,3,5,7,9)
            for (var i = 0; i < 11; i++)
            {
                var d = digits[i] - '0';
                if (i % 2 == 0) oddSum += d; else evenSum += d;
            }

            var check = (10 - (oddSum * 3 + evenSum) % 10) % 10;
            return check == digits[11] - '0';
        }

        if (digits.Length == 13) // EAN-13: d1..d12 data, d13 check digit
        {
            var oddSum = 0; // weight 1 -- odd 1-indexed positions (0-indexed i=0,2,4,6,8,10)
            var evenSum = 0; // weight 3 -- even 1-indexed positions (0-indexed i=1,3,5,7,9,11)
            for (var i = 0; i < 12; i++)
            {
                var d = digits[i] - '0';
                if (i % 2 == 0) oddSum += d; else evenSum += d;
            }

            var check = (10 - (oddSum + evenSum * 3) % 10) % 10;
            return check == digits[12] - '0';
        }

        return false;
    }

    private static string MaskCardNumber(string digits) =>
        $"{digits[..4]} **** **** {digits[^4..]}";

    private static string MaskNationalId(string value)
    {
        // 42101-1234567-1 -> 42101-****567-1
        // Handles both dashed and (rare, OCR-dropped-dash) undashed input
        // by re-splitting on fixed lengths if no dashes are present.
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

    private static string MaskEmail(string value)
    {
        var atIndex = value.IndexOf('@');
        if (atIndex <= 1) return MaskGeneric(value, 1, 0);
        return $"{value[0]}***{value[atIndex..]}";
    }

    // 192.168.1.100 -> 192.168.*.* -- keeps enough to identify the
    // network/subnet in an alert without exposing the full host address.
    private static string MaskIpAddress(string value)
    {
        var parts = value.Split('.');
        return parts.Length != 4 ? MaskGeneric(value, 3, 0) : $"{parts[0]}.{parts[1]}.*.*";
    }

    // Keeps enough of the front to identify the tech (the scheme, e.g.
    // "postgres://", or the "Server=" keyword) without needing to locate
    // the password substring specifically -- masking everything after
    // that recognizable prefix is simpler and strictly safer than trying
    // to parse out just the password.
    private static string MaskConnectionString(string value)
    {
        var schemeEnd = value.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd >= 0)
        {
            var prefixLength = schemeEnd + 3;
            return value[..prefixLength] + new string('*', Math.Max(0, value.Length - prefixLength));
        }

        return MaskGeneric(value, keepStart: 7, keepEnd: 0); // covers "Server=" / "Data So"
    }

    // Keeps just enough of the front to show which label matched (e.g.
    // "admin_user" or "Admin Login") without exposing the username or
    // password values that follow it -- same "mask everything after the
    // recognizable prefix" approach as MaskConnectionString, since the
    // match itself is a variable-length label+value+label+value span
    // rather than a single fixed-shape token.
    private static string MaskAdminCredentialPair(string value) =>
        MaskGeneric(value, keepStart: Math.Min(12, value.Length), keepEnd: 0);

    private static string MaskGeneric(string value, int keepStart, int keepEnd)
    {
        if (value.Length <= keepStart + keepEnd) return new string('*', value.Length);
        var middleLength = value.Length - keepStart - keepEnd;
        return value[..keepStart] + new string('*', middleLength) + value[^keepEnd..];
    }
}