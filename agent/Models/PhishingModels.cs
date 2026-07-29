using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// Wire shape for POST /api/agents/phishing/url-scan (see
// manager/server/src/routes/phishingUrls.js). Deliberately its own request
// type rather than reusing ReportDetectionRequest -- this call is "please
// classify this URL", not "I already scored this myself", and the manager
// only creates a detection row on the server side once the phishing-service
// verdict comes back positive.
public record PhishingScanRequest(
    [property: JsonPropertyName("url")] string Url,
    [property: JsonPropertyName("context")] DetectionContext? Context = null);

// detection_id/deduplicated are only present when is_phishing is true (the
// manager doesn't create a detection row for a benign verdict -- see the
// comment block at the top of phishingUrls.js), so both are nullable here.
public record PhishingScanResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("is_phishing")] bool IsPhishing,
    [property: JsonPropertyName("confidence")] double Confidence,
    [property: JsonPropertyName("detection_id")] string? DetectionId = null,
    [property: JsonPropertyName("deduplicated")] bool? Deduplicated = null);

// Wire shape for POST /api/agents/phishing/email-scan (see
// manager/server/src/routes/phishingEmails.js). Subject/body/sender here
// are a best-effort OCR extraction (see EmailContentExtractor.cs), not a
// clean read from a real email object -- see that class's doc comment
// for why. Same request/response shape convention as the URL scan pair
// above.
public record PhishingEmailScanRequest(
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("body")] string Body,
    [property: JsonPropertyName("sender")] string? Sender = null,
    [property: JsonPropertyName("urls")] int Urls = 0,
    [property: JsonPropertyName("context")] DetectionContext? Context = null);

public record PhishingEmailScanResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("is_phishing")] bool IsPhishing,
    [property: JsonPropertyName("confidence")] double Confidence,
    [property: JsonPropertyName("detection_id")] string? DetectionId = null,
    [property: JsonPropertyName("deduplicated")] bool? Deduplicated = null);