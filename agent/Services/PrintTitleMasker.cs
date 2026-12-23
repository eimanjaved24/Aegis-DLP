using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

// A document title can hold the document's own text: Notepad names an unsaved
// document after its first line. Card numbers (13 to 19 digits, Luhn-valid,
// published test numbers included) keep only their last four digits. The
// server masks the same way (lib/printTitle.js) for older agents.
public static class PrintTitleMasker
{
    private static readonly Regex Candidate = new(@"(?<![0-9])[0-9](?:[ -]?[0-9]){12,18}(?![0-9])", RegexOptions.CultureInvariant);

    public static string? Mask(string? title) => title is null ? null : Candidate.Replace(title, m =>
    {
        var digits = m.Value.Replace(" ", "").Replace("-", "");
        return Luhn(digits) ? "**** " + digits[^4..] : m.Value;
    });

    private static bool Luhn(string digits)
    {
        var sum = 0;
        for (var i = 0; i < digits.Length; i++)
        {
            var d = digits[digits.Length - 1 - i] - '0';
            if (i % 2 == 1 && (d *= 2) > 9) d -= 9;
            sum += d;
        }
        return sum % 10 == 0;
    }
}
