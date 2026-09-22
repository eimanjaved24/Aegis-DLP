using System.Text;
using EndpointDlp.Agent.Security;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Exercises DpapiEncryptionService directly -- no file I/O involved, just
// the Protect/Unprotect(String) round trip. Runs against the real Windows
// DPAPI (CurrentUser scope, as this class's own header documents), not a
// fake/mock, so a pass here is proof the actual OS primitive works as
// expected in this environment, not just that the code compiles.
public class DpapiEncryptionServiceTests
{
    private readonly DpapiEncryptionService _sut = new();

    // --- basic round trip -------------------------------------------

    [Theory]
    [InlineData("hello world")]
    [InlineData("edlp_0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab")] // shape of a real API token
    public void ProtectString_ThenUnprotectString_ReturnsOriginal(string plaintext)
    {
        var ciphertext = _sut.ProtectString(plaintext);
        var roundTripped = _sut.UnprotectString(ciphertext);

        Assert.Equal(plaintext, roundTripped);
    }

    [Fact]
    public void Protect_ThenUnprotect_BytesRoundTrip()
    {
        var plaintext = new byte[] { 0, 1, 2, 3, 250, 251, 252, 253, 254, 255 };

        var ciphertext = _sut.Protect(plaintext);
        var roundTripped = _sut.Unprotect(ciphertext);

        Assert.Equal(plaintext, roundTripped);
    }

    // --- wrong/corrupted ciphertext must fail safely, never silently ---

    [Fact]
    public void Unprotect_CorruptedCiphertext_ThrowsSecureStorageException()
    {
        var ciphertext = _sut.Protect(Encoding.UTF8.GetBytes("some real secret"));

        // Flip a byte in the middle of the DPAPI blob -- this must never
        // be treated as valid data, and must never come back as garbage
        // bytes silently handed to the caller as if they were the
        // original plaintext.
        ciphertext[ciphertext.Length / 2] ^= 0xFF;

        Assert.Throws<SecureStorageException>(() => _sut.Unprotect(ciphertext));
    }

    [Fact]
    public void Unprotect_RandomGarbageBytes_ThrowsSecureStorageException()
    {
        var garbage = new byte[64];
        new Random(42).NextBytes(garbage);

        Assert.Throws<SecureStorageException>(() => _sut.Unprotect(garbage));
    }

    [Fact]
    public void UnprotectString_NotValidBase64_ThrowsSecureStorageException()
    {
        Assert.Throws<SecureStorageException>(() => _sut.UnprotectString("not valid base64 !!!"));
    }

    // --- empty data ----------------------------------------------------

    [Fact]
    public void Protect_EmptyByteArray_RoundTripsToEmpty()
    {
        var ciphertext = _sut.Protect(Array.Empty<byte>());
        var roundTripped = _sut.Unprotect(ciphertext);

        Assert.Empty(roundTripped);
    }

    [Fact]
    public void ProtectString_EmptyString_RoundTripsToEmpty()
    {
        var ciphertext = _sut.ProtectString(string.Empty);
        var roundTripped = _sut.UnprotectString(ciphertext);

        Assert.Equal(string.Empty, roundTripped);
    }

    // --- unicode ---------------------------------------------------------

    [Theory]
    [InlineData("Urdu: \u0645\u06CC\u0631\u06D2 \u067E\u06CC\u0627\u0631\u06D2 \u062F\u0648\u0633\u062A")]
    [InlineData("Arabic: \u0645\u0631\u062D\u0628\u0627 \u0628\u0627\u0644\u0639\u0627\u0644\u0645")]
    [InlineData("Emoji: \U0001F510\U0001F6E1\uFE0F\U0001F511")]
    [InlineData("Mixed: caf\u00e9 \u2014 na\u00efve \u2014 \U0001F600")]
    public void ProtectString_UnicodeContent_RoundTripsExactly(string plaintext)
    {
        var ciphertext = _sut.ProtectString(plaintext);
        var roundTripped = _sut.UnprotectString(ciphertext);

        Assert.Equal(plaintext, roundTripped);
    }

    // --- large payload ---------------------------------------------------

    [Fact]
    public void Protect_RealisticEventBatchPayload_RoundTripsExactly()
    {
        // Roughly the shape/size of a real batch flush -- FileActivityWatcher's
        // default FileActivityBatchSize is 200 file_events, each a small
        // JSON object; this approximates 200 such rows concatenated.
        var sb = new StringBuilder();
        for (var i = 0; i < 200; i++)
        {
            sb.Append(
                $"{{\"endpoint_id\":\"11111111-1111-1111-1111-111111111111\",\"event_type\":\"create\"," +
                $"\"file_path\":\"C:\\\\Users\\\\test\\\\Desktop\\\\report_{i}.csv\",\"file_name\":\"report_{i}.csv\"," +
                $"\"location_type\":\"desktop\",\"file_size_bytes\":{1000 + i},\"occurred_at\":\"2026-01-01T00:00:00Z\"}}\n");
        }

        var plaintext = sb.ToString();

        var ciphertext = _sut.ProtectString(plaintext);
        var roundTripped = _sut.UnprotectString(ciphertext);

        Assert.Equal(plaintext, roundTripped);
    }

    // --- security: ciphertext must not contain the original plaintext ---

    [Fact]
    public void ProtectString_CiphertextDoesNotContainPlaintextSecret()
    {
        const string secret = "API_TOKEN_SECRET_123";

        var ciphertext = _sut.ProtectString(secret);

        // Not just "isn't equal" -- the raw secret substring must not
        // appear anywhere in the ciphertext string itself, nor inside
        // the underlying protected bytes. Checking only the base64
        // string would miss a leak that only shows up in the decoded
        // bytes (or vice versa), so both are checked.
        Assert.DoesNotContain(secret, ciphertext, StringComparison.Ordinal);

        var rawCiphertextBytes = Convert.FromBase64String(ciphertext);
        var secretBytes = Encoding.UTF8.GetBytes(secret);
        Assert.False(ContainsSubsequence(rawCiphertextBytes, secretBytes), "Ciphertext bytes must not contain the plaintext secret.");
    }

    [Fact]
    public void Protect_CiphertextBytesDoNotContainPlaintextSecret()
    {
        const string secret = "another-real-looking-bearer-token-9f8e7d6c";
        var plaintextBytes = Encoding.UTF8.GetBytes(secret);

        var ciphertextBytes = _sut.Protect(plaintextBytes);

        Assert.False(ContainsSubsequence(ciphertextBytes, plaintextBytes), "Ciphertext bytes must not contain the plaintext secret.");
    }

    private static bool ContainsSubsequence(byte[] haystack, byte[] needle)
    {
        if (needle.Length == 0 || needle.Length > haystack.Length)
        {
            return false;
        }

        for (var i = 0; i <= haystack.Length - needle.Length; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j])
                {
                    match = false;
                    break;
                }
            }

            if (match)
            {
                return true;
            }
        }

        return false;
    }
}
