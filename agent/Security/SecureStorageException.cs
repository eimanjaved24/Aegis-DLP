namespace EndpointDlp.Agent.Security;

// Thrown by IEncryptionService/ISecureFileStore on any encrypt/decrypt
// failure -- deliberately generic (never carries plaintext, ciphertext,
// or file contents in its Message) so it is always safe to log as-is.
//
// Callers must never catch this and fall back to reading/writing
// plaintext -- there is no "fail open" path anywhere in this feature
// (see IEncryptionService's header). What "fail safely" means is
// decided at each call site instead: ConfigStore.Save refuses to
// persist an unencrypted token and lets the exception propagate;
// ConfigStore.Load/PolicyStore.Load/the event queues treat an
// undecryptable file the same way they already treated a corrupt one
// before this feature existed (return null / skip the bad line), just
// now with a log entry instead of a silent swallow.
public class SecureStorageException : Exception
{
    public SecureStorageException(string message) : base(message)
    {
    }

    public SecureStorageException(string message, Exception innerException) : base(message, innerException)
    {
    }
}
