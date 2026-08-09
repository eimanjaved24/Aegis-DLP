namespace EndpointDlp.Agent.Services;

// Abstraction for the block_file_copy enforcement channel -- same
// Block()/Unblock()/IsCurrentlyBlocked() shape as IUsbEnforcer (Block()/
// Unblock() must be idempotent, same contract), but read this before
// wiring anything to it:
//
// THIS IS NOT PREVENTION. IUsbEnforcer disables the USB mass-storage
// driver itself -- preventive, enforced by Windows before a device even
// works. This interface is reactive: an implementation watches for a
// newly-created file matching a blocked extension on an already-mounted
// removable drive (via FileSystemWatcher) and deletes it as fast as it can
// react. There is a real window between the file landing on disk and this
// deleting it -- a very fast or very small copy can complete before
// removal. True prevention would require a kernel-mode filesystem
// minifilter driver (code-signing/WHQL requirements, materially higher
// complexity and stability risk), which is explicitly out of scope for
// this milestone. See the root README's "block_file_copy" section for the
// full explanation -- never describe this as guaranteed prevention
// anywhere it's surfaced (logs, console, docs).
public interface IFileCopyEnforcer
{
    FileCopyEnforcementResult Block(IReadOnlyList<string> extensions);
    FileCopyEnforcementResult Unblock();
    bool IsCurrentlyBlocked();
}

// Same Success/Changed/Detail shape as UsbEnforcementResult (see
// IUsbEnforcer.cs), kept as its own record rather than reused since this
// channel's Success/Changed semantics are its own: Success=false here
// means "couldn't even set up watching" (e.g. no accessible drives to
// attach to at Block() time is still Success=true -- watching just starts
// empty and picks up drives as they mount), not "a file slipped through" --
// a missed file is logged at Error but doesn't flip Success to false,
// since the watcher itself is still correctly running.
public record FileCopyEnforcementResult(bool Success, bool Changed, string Detail);
