using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// "What removable drives are currently mounted" -- built during the file-
// activity-monitoring milestone for FileActivityWatcher, factored out here
// so the file-copy-blocking milestone's WindowsFileCopyEnforcer reuses the
// exact same detection instead of a second copy, per that milestone's
// brief. Polling-based (DriveInfo.GetDrives(), not WM_DEVICECHANGE): a
// Worker Service has no native message pump to receive Windows device-
// change notifications without standing up a dedicated one, so both
// callers instead poll on their own interval and accept up to one poll
// interval of attach/detach detection latency.
[SupportedOSPlatform("windows")]
public static class RemovableDriveDetector
{
    public static HashSet<string> GetMountedRoots()
    {
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var drive in DriveInfo.GetDrives())
        {
            if (drive.DriveType == DriveType.Removable && drive.IsReady)
            {
                roots.Add(drive.RootDirectory.FullName);
            }
        }
        return roots;
    }
}
