using System.Net.Mail;
using System.Text;
using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

// A defensive RFC 5322 / MIME parser for phishing analysis of email messages
// (.eml). It only READS: nothing here executes script, renders HTML, fetches
// a remote resource, opens/decompresses an attachment or follows a link.
// Attachments are reduced to metadata (name, extension, size, MIME type).
//
// Hard limits (exceeding one never throws -- it truncates and records a
// warning): message size, header block size and count, MIME nesting depth,
// part count, decoded body length, attachment count. Malformed MIME,
// malformed/encoded headers and unknown charsets degrade to best-effort
// text instead of failing the whole message.

public sealed record EmailAddressInfo(string? DisplayName, string Address)
{
    public string Domain => Address.Contains('@') ? Address[(Address.LastIndexOf('@') + 1)..].TrimEnd('.').ToLowerInvariant() : "";
}

public sealed record EmailAttachmentInfo(string FileName, string Extension, long Size, string MimeType, bool Inline);

public sealed record EmailLink(string Href, string? VisibleText);

public sealed record ParsedEmail(
    EmailAddressInfo? From,
    IReadOnlyList<EmailAddressInfo> To,
    int CcCount,
    EmailAddressInfo? ReplyTo,
    EmailAddressInfo? ReturnPath,
    string Subject,
    string? Date,
    string? MessageId,
    string PlainText,
    string Html,
    string HtmlText,
    IReadOnlyList<EmailLink> HtmlLinks,
    int HiddenHtmlChars,
    int HtmlForms,
    int HtmlScripts,
    IReadOnlyList<EmailAttachmentInfo> Attachments,
    IReadOnlyList<string> Warnings,
    bool Truncated)
{
    // The body as text: the plain-text part, else the text of the HTML part.
    public string BodyText => PlainText.Length > 0 ? PlainText : HtmlText;
}

public static class EmailMessageParser
{
    public const int MaxMessageBytes = 10 * 1024 * 1024;
    public const int MaxHeaderBytes = 256 * 1024;
    public const int MaxHeaders = 500;
    public const int MaxHeaderValueChars = 16 * 1024;
    public const int MaxMimeDepth = 8;
    public const int MaxParts = 100;
    public const int MaxBodyChars = 1_000_000;
    public const int MaxAttachments = 50;
    public const int MaxRecipients = 1000;

    static EmailMessageParser()
    {
        // windows-1252, iso-8859-x, koi8-r, shift_jis ... (part of .NET).
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    private sealed class State
    {
        public readonly List<string> Warnings = new();
        public readonly StringBuilder Plain = new();
        public readonly StringBuilder Html = new();
        public readonly List<EmailAttachmentInfo> Attachments = new();
        public int Parts;
        public bool Truncated;

        public void Warn(string w)
        {
            if (Warnings.Count < 50 && !Warnings.Contains(w)) Warnings.Add(w);
        }
    }

    public static ParsedEmail Parse(byte[] raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        var state = new State();
        if (raw.Length > MaxMessageBytes)
        {
            raw = raw[..MaxMessageBytes];
            state.Truncated = true;
            state.Warn("message larger than the size limit; parsed a prefix");
        }

        // Headers and MIME structure are ASCII by spec; Latin-1 maps every
        // byte to one char, so body bytes survive until their part's real
        // charset is applied.
        var text = Encoding.Latin1.GetString(raw);
        var (headers, body) = SplitHeaders(text, state);

        ParsePart(headers, body, depth: 0, state);

        var html = state.Html.ToString();
        var htmlText = EmailHtml.Extract(html, out var links, out var hidden, out var forms, out var scripts);

        return new ParsedEmail(
            From: ParseAddresses(Get(headers, "from"), state).FirstOrDefault(),
            To: ParseAddresses(Get(headers, "to"), state).Take(MaxRecipients).ToList(),
            CcCount: ParseAddresses(Get(headers, "cc"), state).Count,
            ReplyTo: ParseAddresses(Get(headers, "reply-to"), state).FirstOrDefault(),
            ReturnPath: ParseAddresses(Get(headers, "return-path"), state).FirstOrDefault(),
            Subject: DecodeHeader(Get(headers, "subject") ?? ""),
            Date: Get(headers, "date"),
            MessageId: Get(headers, "message-id")?.Trim(),
            PlainText: Cap(state.Plain.ToString(), state),
            Html: Cap(html, state),
            HtmlText: Cap(htmlText, state),
            HtmlLinks: links,
            HiddenHtmlChars: hidden,
            HtmlForms: forms,
            HtmlScripts: scripts,
            Attachments: state.Attachments,
            Warnings: state.Warnings,
            Truncated: state.Truncated);
    }

    private static string Cap(string s, State state)
    {
        if (s.Length <= MaxBodyChars) return s;
        state.Truncated = true;
        state.Warn("body longer than the size limit; truncated");
        return s[..MaxBodyChars];
    }

    // --- headers ----------------------------------------------------------------

    private static (List<KeyValuePair<string, string>> Headers, string Body) SplitHeaders(string text, State state)
    {
        var end = IndexOfBlankLine(text, out var sepLength);
        var headerBlock = end < 0 ? text : text[..end];
        var body = end < 0 ? "" : text[(end + sepLength)..];
        if (headerBlock.Length > MaxHeaderBytes)
        {
            headerBlock = headerBlock[..MaxHeaderBytes];
            state.Truncated = true;
            state.Warn("header block larger than the limit; truncated");
        }

        var headers = new List<KeyValuePair<string, string>>();
        string? name = null;
        var value = new StringBuilder();
        void Flush()
        {
            if (name is null) return;
            if (headers.Count >= MaxHeaders)
            {
                state.Warn("too many headers; extra ignored");
                return;
            }
            var v = value.ToString().Trim();
            headers.Add(new(name.ToLowerInvariant(), v.Length > MaxHeaderValueChars ? v[..MaxHeaderValueChars] : v));
        }

        foreach (var rawLine in headerBlock.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            if (line.Length > 0 && (line[0] == ' ' || line[0] == '\t'))
            {
                if (name is not null && value.Length < MaxHeaderValueChars) value.Append(' ').Append(line.Trim());
                continue; // folded continuation
            }
            Flush();
            name = null;
            value.Clear();
            var colon = line.IndexOf(':');
            if (colon <= 0 || line[..colon].Any(c => c is ' ' or '\t' || c < 33 || c > 126))
            {
                if (line.Length > 0) state.Warn("malformed header line ignored");
                continue;
            }
            name = line[..colon];
            value.Append(line[(colon + 1)..]);
        }
        Flush();
        return (headers, body);
    }

    private static int IndexOfBlankLine(string text, out int sepLength)
    {
        var crlf = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        var lf = text.IndexOf("\n\n", StringComparison.Ordinal);
        if (crlf >= 0 && (lf < 0 || crlf <= lf))
        {
            sepLength = 4;
            return crlf;
        }
        sepLength = 2;
        return lf;
    }

    private static string? Get(List<KeyValuePair<string, string>> headers, string name) =>
        headers.FirstOrDefault(h => h.Key == name).Value;

    // RFC 2047 encoded words: =?charset?B|Q?text?=  (adjacent encoded words
    // separated only by whitespace are joined, per the RFC).
    private static readonly Regex EncodedWord = new(@"=\?([^?\s]{1,40})\?([bBqQ])\?([^?\s]{0,2000})\?=",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));

    public static string DecodeHeader(string value)
    {
        try
        {
            var joined = Regex.Replace(value, @"(\?=)\s+(=\?)", "$1$2", RegexOptions.None, TimeSpan.FromMilliseconds(200));
            var decoded = EncodedWord.Replace(joined, m =>
            {
                var enc = ResolveEncoding(m.Groups[1].Value);
                var payload = m.Groups[3].Value;
                try
                {
                    var bytes = m.Groups[2].Value is "b" or "B"
                        ? Convert.FromBase64String(PadBase64(payload))
                        : DecodeQuotedPrintable(payload.Replace('_', ' '), header: true);
                    return enc.GetString(bytes);
                }
                catch (FormatException)
                {
                    return m.Value;
                }
            });
            // Raw 8-bit header bytes (not RFC-compliant, common in spam): try UTF-8.
            return ReinterpretLatin1AsUtf8(decoded).Trim();
        }
        catch (RegexMatchTimeoutException)
        {
            return value;
        }
    }

    private static string PadBase64(string s)
    {
        s = s.Trim();
        return s.Length % 4 == 0 ? s : s + new string('=', 4 - s.Length % 4);
    }

    private static string ReinterpretLatin1AsUtf8(string s)
    {
        if (s.All(c => c < 0x80)) return s;
        if (s.Any(c => c > 0xFF)) return s; // already real Unicode from decoding
        var bytes = Encoding.Latin1.GetBytes(s);
        var utf8 = new UTF8Encoding(false, throwOnInvalidBytes: true);
        try { return utf8.GetString(bytes); }
        catch (DecoderFallbackException) { return s; }
    }

    private static Encoding ResolveEncoding(string? charset)
    {
        if (string.IsNullOrWhiteSpace(charset)) return Encoding.UTF8;
        try
        {
            return Encoding.GetEncoding(charset.Trim().Trim('"').ToLowerInvariant() switch
            {
                "utf8" => "utf-8",
                "us-ascii" or "ascii" => "us-ascii",
                var c => c,
            });
        }
        catch (ArgumentException)
        {
            return Encoding.UTF8;
        }
    }

    public static List<EmailAddressInfo> ParseAddresses(string? value) => ParseAddresses(value, (Action<string>?)null);

    private static List<EmailAddressInfo> ParseAddresses(string? value, State state) => ParseAddresses(value, (Action<string>)state.Warn);

    private static List<EmailAddressInfo> ParseAddresses(string? value, Action<string>? warn)
    {
        var result = new List<EmailAddressInfo>();
        if (string.IsNullOrWhiteSpace(value)) return result;
        var decoded = DecodeHeader(value);
        foreach (var piece in SplitAddressList(decoded).Take(MaxRecipients))
        {
            var p = piece.Trim();
            if (p.Length == 0) continue;
            try
            {
                var a = new MailAddress(p);
                result.Add(new EmailAddressInfo(string.IsNullOrWhiteSpace(a.DisplayName) ? null : a.DisplayName, a.Address.ToLowerInvariant()));
            }
            catch (FormatException)
            {
                // "Name <addr>" that MailAddress rejects (odd chars): pull the <...> part.
                var m = Regex.Match(p, @"<([^<>\s]{1,320}@[^<>\s]{1,253})>", RegexOptions.None, TimeSpan.FromMilliseconds(100));
                if (m.Success)
                {
                    var display = p[..p.IndexOf('<')].Trim().Trim('"');
                    result.Add(new EmailAddressInfo(display.Length == 0 ? null : display, m.Groups[1].Value.ToLowerInvariant()));
                }
                else
                {
                    warn?.Invoke("unparseable address ignored");
                }
            }
        }
        return result;
    }

    // Splits on commas that are outside quotes and angle brackets.
    private static IEnumerable<string> SplitAddressList(string s)
    {
        var sb = new StringBuilder();
        bool quoted = false, angle = false;
        foreach (var c in s)
        {
            if (c == '"') quoted = !quoted;
            else if (c == '<' && !quoted) angle = true;
            else if (c == '>' && !quoted) angle = false;
            if (c == ',' && !quoted && !angle)
            {
                yield return sb.ToString();
                sb.Clear();
                continue;
            }
            sb.Append(c);
        }
        yield return sb.ToString();
    }

    // --- MIME -----------------------------------------------------------------------

    private static string? Param(string? headerValue, string name)
    {
        if (headerValue is null) return null;
        var m = Regex.Match(headerValue, $@"(?:^|;)\s*{Regex.Escape(name)}\*?\s*=\s*(?:""([^""]*)""|([^;\s]*))",
            RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
        if (!m.Success) return null;
        var v = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
        // RFC 2231 (filename*=utf-8''name%20x.pdf)
        var rfc2231 = Regex.Match(v, @"^([A-Za-z0-9_\-]+)'[^']*'(.*)$", RegexOptions.None, TimeSpan.FromMilliseconds(100));
        if (rfc2231.Success)
        {
            try { return Uri.UnescapeDataString(rfc2231.Groups[2].Value); }
            catch (UriFormatException) { return rfc2231.Groups[2].Value; }
        }
        return DecodeHeader(v);
    }

    private static void ParsePart(List<KeyValuePair<string, string>> headers, string body, int depth, State state)
    {
        if (++state.Parts > MaxParts)
        {
            state.Truncated = true;
            state.Warn("too many MIME parts; extra ignored");
            return;
        }

        var contentType = Get(headers, "content-type") ?? "text/plain";
        var mediaType = contentType.Split(';')[0].Trim().ToLowerInvariant();
        var disposition = Get(headers, "content-disposition");
        var dispositionType = disposition?.Split(';')[0].Trim().ToLowerInvariant();
        var transferEncoding = (Get(headers, "content-transfer-encoding") ?? "7bit").Trim().ToLowerInvariant();

        if (mediaType.StartsWith("multipart/", StringComparison.Ordinal))
        {
            if (depth >= MaxMimeDepth)
            {
                state.Truncated = true;
                state.Warn("MIME nesting deeper than the limit; inner parts ignored");
                return;
            }
            var boundary = Param(contentType, "boundary");
            if (string.IsNullOrEmpty(boundary) || boundary.Length > 200)
            {
                state.Warn("multipart without a usable boundary; treated as text");
                AddText("text/plain", body, null, transferEncoding, state);
                return;
            }
            foreach (var part in SplitMultipart(body, boundary, state))
            {
                var (h, b) = SplitHeaders(part, state);
                ParsePart(h, b, depth + 1, state);
                if (state.Parts > MaxParts) break;
            }
            return;
        }

        var fileName = Param(disposition, "filename") ?? Param(contentType, "name");
        var isAttachment = dispositionType == "attachment"
                           || (fileName is not null && dispositionType != "inline")
                           || !(mediaType.StartsWith("text/", StringComparison.Ordinal) || mediaType == "message/rfc822");
        if (mediaType == "message/rfc822" && dispositionType != "attachment")
        {
            if (depth >= MaxMimeDepth) return;
            var (h, b) = SplitHeaders(DecodeBodyBytes(body, transferEncoding, Encoding.Latin1, state), state);
            ParsePart(h, b, depth + 1, state); // forwarded message: its text counts
            return;
        }

        if (isAttachment)
        {
            if (state.Attachments.Count >= MaxAttachments)
            {
                state.Warn("too many attachments; extra ignored");
                return;
            }
            var name = SanitizeFileName(fileName ?? "(unnamed)");
            var size = EstimateDecodedSize(body, transferEncoding);
            state.Attachments.Add(new EmailAttachmentInfo(name, ExtensionOf(name), size, mediaType, dispositionType == "inline"));
            return; // never decoded, opened or decompressed
        }

        AddText(mediaType, body, Param(contentType, "charset"), transferEncoding, state);
    }

    private static void AddText(string mediaType, string body, string? charset, string transferEncoding, State state)
    {
        var text = DecodeBodyBytes(body, transferEncoding, ResolveEncoding(charset), state);
        var target = mediaType == "text/html" ? state.Html : state.Plain;
        if (target.Length + text.Length > MaxBodyChars)
        {
            text = text[..Math.Max(0, MaxBodyChars - target.Length)];
            state.Truncated = true;
            state.Warn("body longer than the size limit; truncated");
        }
        if (target.Length > 0 && text.Length > 0) target.Append('\n');
        target.Append(text);
    }

    private static IEnumerable<string> SplitMultipart(string body, string boundary, State state)
    {
        var delimiter = "--" + boundary;
        var parts = new List<string>();
        var lines = body.Split('\n');
        StringBuilder? current = null;
        var closed = false;
        foreach (var rawLine in lines)
        {
            var line = rawLine.TrimEnd('\r');
            if (line.StartsWith(delimiter, StringComparison.Ordinal))
            {
                var rest = line[delimiter.Length..].Trim();
                if (current is not null) parts.Add(current.ToString());
                if (rest.StartsWith("--", StringComparison.Ordinal))
                {
                    closed = true;
                    current = null;
                    break;
                }
                current = new StringBuilder();
                continue;
            }
            current?.Append(rawLine).Append('\n');
        }
        if (current is not null) parts.Add(current.ToString());
        if (!closed) state.Warn("multipart without a closing boundary");
        if (parts.Count == 0) state.Warn("multipart with no parts");
        return parts;
    }

    private static string DecodeBodyBytes(string latin1Body, string transferEncoding, Encoding charset, State state)
    {
        byte[] bytes;
        try
        {
            bytes = transferEncoding switch
            {
                "base64" => Convert.FromBase64String(new string(latin1Body.Where(c => !char.IsWhiteSpace(c)).ToArray()) is var b64 ? PadBase64(TrimBase64(b64)) : ""),
                "quoted-printable" => DecodeQuotedPrintable(latin1Body, header: false),
                _ => Encoding.Latin1.GetBytes(latin1Body),
            };
        }
        catch (FormatException)
        {
            state.Warn($"invalid {transferEncoding} body; read as raw text");
            bytes = Encoding.Latin1.GetBytes(latin1Body);
        }
        try
        {
            return charset.GetString(bytes);
        }
        catch (Exception ex) when (ex is DecoderFallbackException or ArgumentException)
        {
            state.Warn("body not valid in its declared charset; read as UTF-8");
            return Encoding.UTF8.GetString(bytes);
        }
    }

    private static string TrimBase64(string s)
    {
        var end = s.IndexOf('=');
        var core = end < 0 ? s : s[..end];
        // drop anything that isn't base64 (garbage tails in broken mail)
        return new string(core.Where(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '/').ToArray());
    }

    public static byte[] DecodeQuotedPrintable(string s, bool header)
    {
        var output = new List<byte>(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (c == '=' && i + 2 < s.Length + (header ? 0 : 0))
            {
                if (i + 1 < s.Length && s[i + 1] == '\n') { i += 1; continue; }                       // soft break
                if (i + 2 < s.Length && s[i + 1] == '\r' && s[i + 2] == '\n') { i += 2; continue; }     // soft break
                if (i + 2 < s.Length && IsHex(s[i + 1]) && IsHex(s[i + 2]))
                {
                    output.Add(Convert.ToByte(s.Substring(i + 1, 2), 16));
                    i += 2;
                    continue;
                }
            }
            output.Add(c <= 0xFF ? (byte)c : (byte)'?');
        }
        return output.ToArray();
    }

    private static bool IsHex(char c) => char.IsAsciiHexDigit(c);

    private static long EstimateDecodedSize(string body, string transferEncoding) =>
        transferEncoding == "base64" ? body.Count(c => !char.IsWhiteSpace(c)) * 3L / 4 : body.Length;

    private static string SanitizeFileName(string name)
    {
        // Base name only, control/path characters removed, bounded.
        var baseName = name.Replace('\\', '/').Split('/').Last();
        var clean = new string(baseName.Where(c => !char.IsControl(c) && c is not ('<' or '>' or ':' or '"' or '|' or '?' or '*')).ToArray()).Trim();
        if (clean.Length == 0) clean = "(unnamed)";
        return clean.Length > 100 ? clean[..100] : clean;
    }

    private static string ExtensionOf(string fileName)
    {
        var dot = fileName.LastIndexOf('.');
        return dot <= 0 || dot == fileName.Length - 1 ? "" : fileName[(dot + 1)..].ToLowerInvariant();
    }
}

// Static, non-rendering HTML reading: visible text, links (href + the text
// shown for them), and counts of things that are suspicious in an email
// (forms, scripts, text hidden with CSS). No DOM, no script, no CSS engine,
// no network -- a tolerant tag scanner over a bounded string.
public static class EmailHtml
{
    public const int MaxLinks = 200;

    private static readonly Regex TagPattern = new(@"<\s*(/?)\s*([a-zA-Z0-9]{1,20})([^<>]{0,4000})>",
        RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex HrefPattern = new(@"href\s*=\s*(?:""([^""]{0,4096})""|'([^']{0,4096})'|([^\s>]{1,4096}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));
    private static readonly Regex HiddenStyle = new(@"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?\b|opacity\s*:\s*0(?:\.0+)?\b|max-height\s*:\s*0",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));

    private static readonly HashSet<string> BlockTags = new(StringComparer.OrdinalIgnoreCase)
        { "p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "td", "section", "article" };

    public static string Extract(string html, out IReadOnlyList<EmailLink> links, out int hiddenChars, out int forms, out int scripts)
    {
        var linkList = new List<EmailLink>();
        hiddenChars = 0;
        forms = 0;
        scripts = 0;
        if (string.IsNullOrEmpty(html))
        {
            links = linkList;
            return "";
        }

        var text = new StringBuilder();
        string? openHref = null;
        var anchorText = new StringBuilder();
        var skipDepth = 0;     // inside <script>/<style>/<head>
        var hiddenDepth = 0;   // inside an element styled hidden
        var hiddenStack = new Stack<(string Tag, bool Hidden)>();
        var pos = 0;
        try
        {
            foreach (Match m in TagPattern.Matches(html))
            {
                var between = WebUtility_HtmlDecode(html[pos..m.Index]);
                pos = m.Index + m.Length;
                if (skipDepth == 0)
                {
                    if (hiddenDepth > 0) hiddenChars += between.Count(c => !char.IsWhiteSpace(c));
                    else text.Append(between);
                    if (openHref is not null) anchorText.Append(between);
                }

                var closing = m.Groups[1].Value == "/";
                var tag = m.Groups[2].Value.ToLowerInvariant();
                var attrs = m.Groups[3].Value;

                if (tag is "script" or "style" or "head" or "title")
                {
                    if (tag == "script" && !closing) scripts++;
                    skipDepth = Math.Max(0, skipDepth + (closing ? -1 : 1));
                    continue;
                }
                if (tag == "form" && !closing) forms++;
                if (BlockTags.Contains(tag)) text.Append('\n');

                if (!closing && !attrs.TrimEnd().EndsWith('/') && tag is not ("br" or "img" or "meta" or "link" or "input" or "hr"))
                {
                    var hidden = HiddenStyle.IsMatch(attrs) || Regex.IsMatch(attrs, @"\bhidden\b", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
                    hiddenStack.Push((tag, hidden));
                    if (hidden) hiddenDepth++;
                }
                else if (closing)
                {
                    // pop to the matching open tag (tolerant of unclosed tags)
                    if (hiddenStack.Any(t => t.Tag == tag))
                    {
                        while (hiddenStack.Count > 0)
                        {
                            var (t, h) = hiddenStack.Pop();
                            if (h) hiddenDepth--;
                            if (t == tag) break;
                        }
                    }
                }

                if (tag == "a" && !closing)
                {
                    FinishLink(linkList, ref openHref, anchorText);
                    var href = HrefPattern.Match(attrs);
                    if (href.Success)
                    {
                        openHref = WebUtility_HtmlDecode(href.Groups[1].Success ? href.Groups[1].Value
                            : href.Groups[2].Success ? href.Groups[2].Value : href.Groups[3].Value).Trim();
                    }
                }
                else if (tag == "a" && closing)
                {
                    FinishLink(linkList, ref openHref, anchorText);
                }
            }
            var tail = WebUtility_HtmlDecode(html[pos..]);
            if (skipDepth == 0) text.Append(tail);
        }
        catch (RegexMatchTimeoutException)
        {
            text.Append(' ');
        }
        FinishLink(linkList, ref openHref, anchorText);
        links = linkList;
        return Regex.Replace(text.ToString(), @"[ \t]+", " ", RegexOptions.None, TimeSpan.FromSeconds(1)).Trim();
    }

    private static void FinishLink(List<EmailLink> links, ref string? href, StringBuilder anchorText)
    {
        if (href is not null && links.Count < MaxLinks)
        {
            var visible = anchorText.ToString().Trim();
            links.Add(new EmailLink(href, visible.Length == 0 ? null : (visible.Length > 300 ? visible[..300] : visible)));
        }
        href = null;
        anchorText.Clear();
    }

    private static string WebUtility_HtmlDecode(string s) => System.Net.WebUtility.HtmlDecode(s);
}
