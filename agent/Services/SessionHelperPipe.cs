using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

// Creating the service's end of a session helper pipe, and checking who is
// on the other end of one.
//
// Access control, in layers:
//   1. Name: "AegisDlp.SessionHelper.<session>.<128 random bits>", created
//      fresh for every helper launch, so another process can't predict it
//      to squat on it or connect ahead of time.
//   2. First instance, single instance: creation fails if the name already
//      exists, so nobody can pre-create it and pose as the service.
//   3. ACL: SYSTEM full control; the session's own user may read/write but
//      NOT create instances; NETWORK logons explicitly denied (named pipes
//      are otherwise reachable over SMB). No other principal has any entry.
//   4. Peer identity: the service accepts only a client whose process id
//      is the helper it just launched (it holds that process's handle, so
//      the id can't be recycled meanwhile) and whose session is the
//      expected one. The helper accepts only a server in Session 0 --
//      services only; no interactive user can start a process there.
// Any failure means the connection is dropped, not "trusted anyway".
[SupportedOSPlatform("windows")]
public static class SessionHelperPipe
{
    public const string NamePrefix = "AegisDlp.SessionHelper.";

    private static readonly Regex NamePattern = new(@"^AegisDlp\.SessionHelper\.\d{1,10}\.[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    public static string NewPipeName(int sessionId) =>
        $"{NamePrefix}{sessionId}.{Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()}";

    public static bool IsValidPipeName(string? name) => name is not null && NamePattern.IsMatch(name);

    public static PipeSecurity BuildSecurity(SecurityIdentifier sessionUser)
    {
        ArgumentNullException.ThrowIfNull(sessionUser);
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            sessionUser, PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
        return security;
    }

    // maxNumberOfServerInstances: 1 -> FILE_FLAG_FIRST_PIPE_INSTANCE: throws
    // if a pipe with this name already exists.
    public static NamedPipeServerStream CreateServer(string pipeName, SecurityIdentifier sessionUser)
    {
        if (!IsValidPipeName(pipeName))
        {
            throw new ArgumentException("Invalid session helper pipe name.", nameof(pipeName));
        }
        return NamedPipeServerStreamAcl.Create(
            pipeName,
            PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.WriteThrough,
            inBufferSize: 64 * 1024,
            outBufferSize: 64 * 1024,
            BuildSecurity(sessionUser));
    }

    public static bool TryGetClientIdentity(NamedPipeServerStream pipe, out int processId, out int sessionId)
    {
        processId = sessionId = -1;
        var handle = pipe.SafePipeHandle;
        if (!GetNamedPipeClientProcessId(handle, out var pid) || !GetNamedPipeClientSessionId(handle, out var sid))
        {
            return false;
        }
        processId = (int)pid;
        sessionId = (int)sid;
        return true;
    }

    public static bool TryGetServerIdentity(NamedPipeClientStream pipe, out int processId, out int sessionId)
    {
        processId = sessionId = -1;
        var handle = pipe.SafePipeHandle;
        if (!GetNamedPipeServerProcessId(handle, out var pid) || !GetNamedPipeServerSessionId(handle, out var sid))
        {
            return false;
        }
        processId = (int)pid;
        sessionId = (int)sid;
        return true;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientSessionId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint clientSessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerSessionId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverSessionId);
}
