using System.Management;
using System.Runtime.Versioning;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Collects point-in-time health metrics (CPU%, RAM%, disk% on the system
// drive, agent uptime) for inclusion in the heartbeat payload. Uses WMI
// (System.Management) rather than System.Diagnostics.PerformanceCounter:
// PerformanceCounter's CPU% requires two samples ~1s apart to produce a
// non-zero value (awkward for a single heartbeat call, easy to silently
// report 0% if mishandled), whereas WMI's
// Win32_PerfFormattedData_PerfOS_Processor already returns a computed
// percentage in one query. WMI is also broadly reliable running as
// LocalSystem, which PerformanceCounter's counter-category access
// sometimes is not, depending on machine configuration.
//
// Every metric here is best-effort: a WMI query failing (unusual, but not
// impossible -- WMI repository corruption happens on some machines) logs
// a warning and returns null for that one metric rather than throwing and
// failing the whole heartbeat. A heartbeat with partial/missing health
// data is far better than no heartbeat at all.
[SupportedOSPlatform("windows")]
public class AgentHealthCollector
{
    private readonly ILogger<AgentHealthCollector> _logger;
    private readonly DateTime _startedAt = DateTime.UtcNow;

    public AgentHealthCollector(ILogger<AgentHealthCollector> logger)
    {
        _logger = logger;
    }

    public AgentHealthMetrics Collect()
    {
        return new AgentHealthMetrics(
            CpuUsagePercent: TryGetCpuUsagePercent(),
            RamUsagePercent: TryGetRamUsagePercent(),
            DiskUsagePercent: TryGetSystemDriveUsagePercent(),
            UptimeSeconds: (long)(DateTime.UtcNow - _startedAt).TotalSeconds);
    }

    private double? TryGetCpuUsagePercent()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "select PercentProcessorTime from Win32_PerfFormattedData_PerfOS_Processor where Name = '_Total'");
            foreach (ManagementObject obj in searcher.Get())
            {
                return Convert.ToDouble(obj["PercentProcessorTime"]);
            }
            _logger.LogWarning("WMI query for CPU usage returned no rows.");
            return null;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to read CPU usage via WMI.");
            return null;
        }
    }

    private double? TryGetRamUsagePercent()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "select TotalVisibleMemorySize, FreePhysicalMemory from Win32_OperatingSystem");
            foreach (ManagementObject obj in searcher.Get())
            {
                var totalKb = Convert.ToDouble(obj["TotalVisibleMemorySize"]);
                var freeKb = Convert.ToDouble(obj["FreePhysicalMemory"]);
                if (totalKb <= 0)
                {
                    return null;
                }
                var usedKb = totalKb - freeKb;
                return Math.Round(usedKb / totalKb * 100.0, 1);
            }
            _logger.LogWarning("WMI query for RAM usage returned no rows.");
            return null;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to read RAM usage via WMI.");
            return null;
        }
    }

    // System drive only (wherever Windows itself is installed), per the
    // task scope -- not every fixed/removable drive on the machine.
    private double? TryGetSystemDriveUsagePercent()
    {
        try
        {
            var systemDrive = Path.GetPathRoot(Environment.SystemDirectory);
            if (string.IsNullOrEmpty(systemDrive))
            {
                _logger.LogWarning("Could not resolve the system drive letter.");
                return null;
            }

            var driveId = systemDrive.TrimEnd('\\');
            using var searcher = new ManagementObjectSearcher(
                $"select Size, FreeSpace from Win32_LogicalDisk where DeviceID = '{driveId}'");
            foreach (ManagementObject obj in searcher.Get())
            {
                var totalBytes = Convert.ToDouble(obj["Size"]);
                var freeBytes = Convert.ToDouble(obj["FreeSpace"]);
                if (totalBytes <= 0)
                {
                    return null;
                }
                var usedBytes = totalBytes - freeBytes;
                return Math.Round(usedBytes / totalBytes * 100.0, 1);
            }
            _logger.LogWarning("WMI query for disk usage on {Drive} returned no rows.", systemDrive);
            return null;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to read system drive usage via WMI.");
            return null;
        }
    }
}