using Microsoft.ML.Data;

namespace EndpointDlp.Agent.Models;

// Input schema for the PII true/false-positive classifier. Column order
// here must exactly match training_data.csv's column order (see
// tools/PiiClassifierTrainer) -- LoadColumn indices are positional, not
// name-matched.
//
// Design note: this schema is intentionally the same shape for every
// detection type (card_number, iban, national_id, email, phone,
// passport_number, ip_address, cloud_credential, order_id,
// invoice_number, tracking_number, discount_code, gift_card_code,
// product_barcode, sku, rma_number, wallet_transaction_id,
// loyalty_member_id, db_connection_string, internal_cost_price,
// employee_salary). bulk_pii_export is the one exception -- it's a
// scan-level aggregate signal built directly in PiiDetector.Scan(),
// never runs through this feature schema or PiiClassifierService, and
// so has no rows in training_data.csv. A few fields are only
// meaningful for some types (e.g. ChecksumValid is always 0 for
// national_id, which has no checksum algorithm at all) -- that's fine,
// it just means the model learns "HasChecksum=0" itself already implies
// ChecksumValid carries no signal for that row, rather than needing a
// different schema per type.
public class PiiCandidateFeatures
{
    [LoadColumn(0)]
    public bool Label; // true = genuine PII, false = false positive. Training only -- ignored at inference time.

    [LoadColumn(1)]
    public string DetectionType = "";

    [LoadColumn(2)]
    public float Length;

    [LoadColumn(3)]
    public float DigitRatio;

    // Whether this TYPE has any checksum/structural-validation mechanism
    // at all (1 for card_number/iban/cloud_credential, 0 for
    // national_id/email/phone/passport_number/ip_address which have none
    // possible). Distinct from ChecksumValid so the model can tell "no
    // checksum exists for this type" apart from "a checksum exists and
    // this specific value failed it" -- the latter case mostly can't
    // reach the classifier at all today, since PiiDetector.Scan() already
    // discards Luhn/mod-97 failures before a candidate is ever built.
    [LoadColumn(4)]
    public float HasChecksum;

    [LoadColumn(5)]
    public float ChecksumValid;

    // Count of type-relevant keywords (e.g. "card"/"visa" for
    // card_number, "cnic"/"identity" for national_id) found within a
    // window around the match. See PiiDetector.PositiveKeywords.
    [LoadColumn(6)]
    public float PositiveKeywordHits;

    // Count of suppressive keywords ("test", "sample", "dummy",
    // "example", "lorem", "placeholder", "version", "demo") found in the
    // same window -- the single strongest signal for the
    // false-positive case this was actually built to catch: a
    // structurally/checksum-valid value that's clearly a documentation or
    // test placeholder, not real customer data (e.g. Visa's own public
    // test number, 4111111111111111, is genuinely Luhn-valid).
    [LoadColumn(7)]
    public float NegativeKeywordHits;

    // Free-text window of characters surrounding the match (see
    // PiiDetector.ExtractContextWindow). Deliberately excludes commas so
    // it never breaks CSV parsing in training_data.csv -- featurized via
    // FeaturizeText in the training pipeline, which is what lets the
    // model pick up on contextual signal beyond the two hand-picked
    // keyword-count features above.
    [LoadColumn(8)]
    public string ContextWindow = "";
}

// Output schema. PredictedLabel/Score are ML.NET's standard binary
// classifier output column names for BinaryClassification.Trainers.*;
// Probability is the calibrated 0-1 score PiiDetector actually uses for
// confidence tiering.
public class PiiPrediction
{
    [ColumnName("PredictedLabel")]
    public bool IsTruePositive;

    public float Probability;

    public float Score;
}