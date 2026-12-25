using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using EndpointDlp.Agent.Security;

namespace EndpointDlp.Agent.Platform;

// At-rest encryption on Linux, where there is no DPAPI: AES-256-GCM with a
// key kept OUTSIDE the data directory. Under systemd the key file
// (/etc/aegis-dlp/agent.key, root only) is handed to the service through
// LoadCredential=, so the service account cannot open the original.
//
// What it protects: queued events, the cached policy and the API token
// against another local account, a copied data directory or a backup. What
// it does not: root on the machine, or code running as the service itself.
//
// Blob: version(1) | key id(4) | nonce(12) | tag(16) | ciphertext, with
// version and key id authenticated. The file may hold several keys, one
// base64 line each: the first encrypts, all can decrypt (rotation).
public sealed class LinuxAesGcmEncryptionService : IEncryptionService
{
    private const byte Version = 1;
    private const int HeaderLength = 5, NonceLength = 12, TagLength = 16;
    private readonly List<(uint Id, byte[] Key)> _keys;

    public LinuxAesGcmEncryptionService(IEnumerable<byte[]> keys)
    {
        _keys = keys.Select(k => k.Length == 32 ? (Id(k), k) : throw new SecureStorageException("An agent key must be 32 bytes.")).ToList();
        if (_keys.Count == 0) throw new SecureStorageException("The agent key file holds no key.");
    }

    // Throws with an actionable message; the agent never starts without a key.
    public static LinuxAesGcmEncryptionService Load(LinuxAgentOptions options)
    {
        var credentials = Environment.GetEnvironmentVariable("CREDENTIALS_DIRECTORY");
        var fromSystemd = string.IsNullOrEmpty(credentials) ? null : Path.Combine(credentials, "agent-key");
        var path = fromSystemd is not null && File.Exists(fromSystemd) ? fromSystemd : options.KeyFile;
        if (!File.Exists(path)) throw new SecureStorageException($"Agent key not found at {path}. The installer creates it.");
        if (path != fromSystemd && !OperatingSystem.IsWindows())
        {
            const UnixFileMode others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite;
            if ((File.GetUnixFileMode(path) & others) != 0)
                throw new SecureStorageException($"Refusing agent key {path}: it must be readable by its owner only (chmod 0400).");
        }
        try
        {
            return new LinuxAesGcmEncryptionService(File.ReadAllLines(path).Select(l => l.Trim())
                .Where(l => l.Length > 0 && !l.StartsWith('#')).Select(Convert.FromBase64String).ToList());
        }
        catch (FormatException)
        {
            throw new SecureStorageException($"Agent key {path} is not valid base64.");
        }
    }

    private static uint Id(byte[] key) => BinaryPrimitives.ReadUInt32LittleEndian(SHA256.HashData(key));

    public byte[] Protect(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        if (plaintext.Length == 0) return Array.Empty<byte>();
        var (id, key) = _keys[0];
        var blob = new byte[HeaderLength + NonceLength + TagLength + plaintext.Length];
        var span = blob.AsSpan();
        span[0] = Version;
        BinaryPrimitives.WriteUInt32LittleEndian(span[1..], id);
        var nonce = span.Slice(HeaderLength, NonceLength);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(key, TagLength);
        aes.Encrypt(nonce, plaintext, span[(HeaderLength + NonceLength + TagLength)..], span.Slice(HeaderLength + NonceLength, TagLength), span[..HeaderLength]);
        return blob;
    }

    public byte[] Unprotect(byte[] ciphertext)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        if (ciphertext.Length == 0) return Array.Empty<byte>();
        var span = ciphertext.AsSpan();
        if (span.Length < HeaderLength + NonceLength + TagLength || span[0] != Version) throw Failed();
        var id = BinaryPrimitives.ReadUInt32LittleEndian(span[1..]);
        foreach (var (keyId, key) in _keys)
        {
            if (keyId != id) continue;
            var plain = new byte[span.Length - HeaderLength - NonceLength - TagLength];
            try
            {
                using var aes = new AesGcm(key, TagLength);
                aes.Decrypt(span.Slice(HeaderLength, NonceLength), span[(HeaderLength + NonceLength + TagLength)..],
                    span.Slice(HeaderLength + NonceLength, TagLength), plain, span[..HeaderLength]);
                return plain;
            }
            catch (CryptographicException)
            {
                throw Failed();
            }
        }
        throw Failed();
    }

    public string ProtectString(string plaintext) =>
        plaintext.Length == 0 ? "" : Convert.ToBase64String(Protect(Encoding.UTF8.GetBytes(plaintext)));

    public string UnprotectString(string ciphertext)
    {
        if (ciphertext.Length == 0) return "";
        try
        {
            return Encoding.UTF8.GetString(Unprotect(Convert.FromBase64String(ciphertext)));
        }
        catch (FormatException)
        {
            throw Failed();
        }
    }

    private static SecureStorageException Failed() => new("Failed to decrypt protected local storage.");
}
