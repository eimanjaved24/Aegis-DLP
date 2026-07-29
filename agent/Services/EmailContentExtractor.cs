using System.Linq;
using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

// Best-effort extraction of email-like fields (subject/sender/body) from
// raw OCR text. The agent has no real mail-client integration today (no
// Outlook/IMAP read access) -- this is an interim source for
// phishing-service's /predict/email until the team's separate EmailDLP
// module (reading actual email objects directly) is ready to feed that
// same endpoint instead. Quality is inherently lower than a real mail
// read: OCR can't reliably tell "this is the subject line" from "this is
// a sentence that happens to be short", so this only extracts what it
// can find with reasonable confidence and leaves the rest in the body
// blob for the classifier's TF-IDF text signal to pick up regardless.
public static class EmailContentExtractor
{
    // Gate: only treat OCR text as an email candidate if it contains a
    // recognizable email address at all. Cheapest, strongest available
    // signal that something email-shaped is actually on screen -- same
    // "gate on a strong signal" reasoning as PhishingUrlExtractor gating
    // on http(s):// / www. Without this gate, every screen showing any
    // contact info at all (a signature block, a contacts app, a business
    // card) would trigger a classifier call.
    private static readonly Regex EmailAddressPattern = new(
        @"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
        RegexOptions.Compiled);

    // "Name <email@domain>" -- if OCR happened to capture a fully
    // expanded header (common in webmail "show details" views, or a
    // printed/forwarded email), this gives predict_email's
    // sender_brand_mismatch feature real signal instead of just a bare
    // address with no display name to compare against.
    private static readonly Regex NamedSenderPattern = new(
        @"([A-Za-z0-9 ""'.\-]{1,80})\s*<([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})>",
        RegexOptions.Compiled);

    private static readonly Regex SubjectLinePattern = new(
        @"(?im)^\s*subject\s*:\s*(.+)$",
        RegexOptions.Compiled);

    // Used only by the no-"Subject:"-label fallback below, to reject
    // lines that are clearly not a subject even though they're
    // technically non-empty text: a file name/extension (window titles,
    // e.g. "testing.txt"), or a line that's mostly OCR noise/symbols
    // ("=]", "---", stray punctuation) rather than words.
    private static readonly Regex LooksLikeFileNamePattern = new(
        @"\.(txt|docx?|xlsx?|pptx?|pdf|png|jpe?g|gif|zip|rar|exe|csv|log|json|xml|ini)\s*$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // Below this length, OCR text is too thin to be worth a classifier
    // call at all -- e.g. a single email address glimpsed in a contacts
    // list, not an actual email being read on screen.
    private const int MinimumTextLength = 40;

    // Minimum length for a *fallback-guessed* subject line specifically
    // (stricter than the old ">3 chars" check) -- a real subject is
    // rarely this short, so this alone filters out most stray fragments
    // and file-name-only lines before the other checks even run.
    private const int MinimumFallbackSubjectLength = 8;

    // Heuristic filter for the no-"Subject:"-label fallback above: is
    // this OCR'd line plausible as an email subject, rather than noise?
    // Three cheap checks, all needed:
    //   1. Long enough (MinimumFallbackSubjectLength) -- real subjects
    //      are rarely a couple of characters.
    //   2. Not a file name/window-title artifact (e.g. "testing.txt")
    //      -- these are common OCR captures from a taskbar/title bar
    //      that happen to sit above genuine email content on screen.
    //   3. Mostly letters, not symbols -- OCR misreads of icons/borders
    //      often come out as short runs of punctuation ("=]", "---");
    //      requiring at least half the non-space characters to be
    //      letters/digits filters those out without needing a real
    //      dictionary check.
    private static bool LooksLikeSubjectLine(string line)
    {
        if (line.Length < MinimumFallbackSubjectLength)
        {
            return false;
        }

        if (LooksLikeFileNamePattern.IsMatch(line))
        {
            return false;
        }

        var nonSpaceChars = line.Where(c => !char.IsWhiteSpace(c)).ToList();
        if (nonSpaceChars.Count == 0)
        {
            return false;
        }

        var alphanumericCount = nonSpaceChars.Count(char.IsLetterOrDigit);
        var alphanumericRatio = (double)alphanumericCount / nonSpaceChars.Count;
        return alphanumericRatio >= 0.5;
    }

    public static EmailCandidate? TryExtract(string ocrText)
    {
        if (string.IsNullOrWhiteSpace(ocrText) || ocrText.Length < MinimumTextLength)
        {
            return null;
        }

        if (!EmailAddressPattern.IsMatch(ocrText))
        {
            return null;
        }

        string sender;
        var namedMatch = NamedSenderPattern.Match(ocrText);
        if (namedMatch.Success)
        {
            var displayName = namedMatch.Groups[1].Value.Trim().Trim('"');
            sender = $"{displayName} <{namedMatch.Groups[2].Value}>";
        }
        else
        {
            var bareMatch = EmailAddressPattern.Match(ocrText);
            sender = bareMatch.Success ? bareMatch.Value : "";
        }

        string subject;
        var subjectMatch = SubjectLinePattern.Match(ocrText);
        if (subjectMatch.Success)
        {
            subject = subjectMatch.Groups[1].Value.Trim();
        }
        else
        {
            // No literal "Subject:" line found -- fall back to the first
            // line that actually looks like a subject (see
            // LooksLikeSubjectLine), rather than just the first line over
            // 3 characters -- that old check happily grabbed window-title
            // artifacts like a file name, or pure OCR noise ("=]"), and
            // reported that to the classifier as if it were the subject.
            // Imperfect either way, but this filters out the most common
            // false leads instead of taking whatever line comes first.
            subject = ocrText
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .FirstOrDefault(LooksLikeSubjectLine) ?? "";
        }

        return new EmailCandidate(
            Subject: subject,
            Body: ocrText,
            Sender: sender,
            UrlCount: PhishingUrlExtractor.Extract(ocrText).Count);
    }
}

public record EmailCandidate(string Subject, string Body, string Sender, int UrlCount);