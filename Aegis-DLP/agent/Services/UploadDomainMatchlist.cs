namespace EndpointDlp.Agent.Services;

// Domain suffixes treated as "looks like a cloud-storage / file-transfer
// upload destination" for BrowserUploadDetector's High-confidence
// corroboration signal (see BrowserAddressBarReader and the root README's
// "8. Browser upload detection" section).
//
// Suffix-matched against the host actually observed (from the browser's
// address bar -- see BrowserAddressBarReader.TryExtractHost), not
// exact-matched, so e.g. "content.drive.google.com" or "www.dropbox.com"
// both match their base entry below -- but matched against a dot-boundary,
// so "notdropbox.com" does NOT match "dropbox.com".
//
// Deliberately narrow and hand-reviewed rather than a pulled-in threat-intel
// feed: a false match here silently promotes a Medium event to High, and
// overclaiming certainty is exactly what this whole feature exists to
// avoid (see BrowserUploadConfidence's remarks in Models/BrowserUploadModels.cs).
// Extend this list as new destinations come up in real triage, not
// preemptively -- every entry added here is a place a false "High" can
// come from.
public static class UploadDomainMatchlist
{
    private static readonly string[] Suffixes =
    {
        // Google
        "drive.google.com",
        "docs.google.com",
        "mail.google.com",
        "googleusercontent.com",
        // Google's upload endpoints commonly live on this domain rather
        // than drive.google.com/docs.google.com themselves -- the page
        // you're on isn't necessarily the domain the upload request
        // targets. Added as a likely gap, NOT confirmed against a real
        // capture -- if corroboration is still missing after this, turn on
        // Debug logging (see GetObservedDomains) to see what domain the
        // upload actually queried and add it here.
        "googleapis.com",

        // Microsoft
        "onedrive.live.com",
        "sharepoint.com",
        "outlook.office.com",
        "outlook.office365.com",
        "1drv.ms",

        // Dropbox
        "dropbox.com",
        "dropboxusercontent.com",

        // Box
        "box.com",

        // Other common cloud storage / file-transfer services
        "wetransfer.com",
        "mega.nz",
        "mega.co.nz",
        "send.firefox.com",
        "icloud.com",
        "files.slack.com",

        // Personal webmail / messaging web clients -- narrower than the
        // cloud-storage entries above (e.g. "mail.yahoo.com" specifically,
        // not bare "yahoo.com", to avoid matching unrelated Yahoo
        // properties like sports/news subdomains), added on request.
        "mail.yahoo.com",
        "web.whatsapp.com",
    };

    // queriedDomain is expected to be a host extracted from the browser's
    // address bar (see BrowserAddressBarReader.TryExtractHost) -- may have
    // mixed case, handled here so callers don't each have to remember to
    // normalize first.
    public static bool IsUploadDomain(string queriedDomain)
    {
        if (string.IsNullOrWhiteSpace(queriedDomain))
        {
            return false;
        }

        var normalized = queriedDomain.Trim().TrimEnd('.').ToLowerInvariant();

        foreach (var suffix in Suffixes)
        {
            if (normalized.Equals(suffix, StringComparison.Ordinal) ||
                normalized.EndsWith("." + suffix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}