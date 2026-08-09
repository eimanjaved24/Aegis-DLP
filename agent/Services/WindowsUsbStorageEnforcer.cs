using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace EndpointDlp.Agent.Services;

// Blocks/unblocks USB mass storage by toggling the USBSTOR driver's Start
// value in the registry, the same mechanism documented in Microsoft's own
// guidance for disabling USB storage (e.g. KB823732) and used by most
// endpoint-security tools that predate Group Policy's device-installation-
// restriction feature. Chosen over the alternative (device-installation-
// restriction policy / active device-class management) for this first
// enforcement milestone because it's simpler, far better documented, and
// lower-risk to get subtly wrong than scoping device-class/ID deny lists.
//
// Two layers, with different guarantees:
//   1. Registry write (authoritative): HKLM\SYSTEM\CurrentControlSet\
//      Services\USBSTOR\Start = 4 (disabled) or 3 (demand-start, Windows'
//      own out-of-box default). This is what Block()/Unblock() succeed or
//      fail on. It's read by the OS at every device arrival AND at boot,
//      so it survives reboot on its own -- no agent action needed to
//      "re-apply" a block across a restart, though PolicyWorker still
//      reconciles on startup as defense-in-depth against drift.
//      LIMITATION: this alone only affects *future* device arrivals --
//      the driver only (re)consults its Start value when a device is
//      (re)enumerated, so a mass-storage device already attached and
//      already working keeps working until unplugged and replugged.
//   2. Best-effort live device-instance disable (layer 2, not
//      authoritative): CM_Disable_DevNode/CM_Enable_DevNode -- the same
//      Win32 APIs Device Manager's "Disable device" button calls -- run
//      against every currently-connected device instance enumerated under
//      "USBSTOR", to close the above gap for devices already plugged in
//      at the moment a block is applied. If this layer fails for any
//      reason (a stale SetupAPI handle, a permissions edge case), Block()
//      still reports success as long as the registry write succeeded --
//      the driver-level block is what's actually enforced going forward;
//      this layer only ever improves on "eventually, on replug".
[SupportedOSPlatform("windows")]
public class WindowsUsbStorageEnforcer : IUsbEnforcer
{
    private const string UsbStorRegistryPath = @"SYSTEM\CurrentControlSet\Services\USBSTOR";
    private const string StartValueName = "Start";
    private const int StartDisabled = 4;
    private const int StartDemand = 3;

    private readonly ILogger<WindowsUsbStorageEnforcer> _logger;

    public WindowsUsbStorageEnforcer(ILogger<WindowsUsbStorageEnforcer> logger)
    {
        _logger = logger;
    }

    public bool IsCurrentlyBlocked()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(UsbStorRegistryPath, writable: false);
            return key?.GetValue(StartValueName) is int start && start == StartDisabled;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to read USBSTOR driver state from the registry; assuming unblocked.");
            return false;
        }
    }

    public UsbEnforcementResult Block() => SetDriverState(StartDisabled, blocking: true);

    public UsbEnforcementResult Unblock() => SetDriverState(StartDemand, blocking: false);

    private UsbEnforcementResult SetDriverState(int desiredStart, bool blocking)
    {
        object? previousStart;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(UsbStorRegistryPath, writable: true);
            if (key is null)
            {
                return new UsbEnforcementResult(
                    false,
                    false,
                    $@"Registry key HKLM\{UsbStorRegistryPath} not found -- is the USB mass storage driver present on this machine?");
            }

            previousStart = key.GetValue(StartValueName);
            if (previousStart is int currentStart && currentStart == desiredStart)
            {
                // Already in the desired state -- still worth attempting the
                // live device-instance step below in case a device was
                // plugged in after a prior (already-applied) block, e.g. the
                // driver refused to load for it but the instance itself was
                // never explicitly disabled.
                return FinishApplying(blocking, changed: false, $"USBSTOR driver Start already {desiredStart}.");
            }

            key.SetValue(StartValueName, desiredStart, RegistryValueKind.DWord);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new UsbEnforcementResult(
                false,
                false,
                $@"Permission denied writing HKLM\{UsbStorRegistryPath}\Start -- the service account needs local administrator/SYSTEM rights. {ex.Message}");
        }
        catch (Exception ex)
        {
            return new UsbEnforcementResult(false, false, $"Failed to write USBSTOR driver Start value: {ex.Message}");
        }

        return FinishApplying(blocking, changed: true, $"USBSTOR driver Start value {previousStart ?? "unset"} -> {desiredStart}.");
    }

    private UsbEnforcementResult FinishApplying(bool blocking, bool changed, string registryDetail)
    {
        var liveResult = blocking ? TryDisableConnectedDevices() : TryEnableConnectedDevices();
        return new UsbEnforcementResult(true, changed, $"{registryDetail} {liveResult}");
    }

    private string TryDisableConnectedDevices() =>
        ForEachConnectedUsbStorDevice(devInst => CM_Disable_DevNode(devInst, 0) == CrSuccess, "disable");

    private string TryEnableConnectedDevices() =>
        ForEachConnectedUsbStorDevice(devInst => CM_Enable_DevNode(devInst, 0) == CrSuccess, "enable");

    // Enumerates every currently-present device instance under the
    // "USBSTOR" enumerator (DIGCF_ALLCLASSES because the function driver
    // node and the disk node it exposes can sit under different device
    // setup classes; DIGCF_PRESENT so we only ever touch devices that are
    // actually plugged in right now) and applies `action` to each. Never
    // throws -- any failure here is logged as part of the returned detail
    // string and does not affect the caller's overall Success, since this
    // whole method is the best-effort layer described in the class-level
    // comment.
    private static string ForEachConnectedUsbStorDevice(Func<uint, bool> action, string actionVerb)
    {
        var deviceInfoSet = IntPtr.Zero;
        try
        {
            deviceInfoSet = SetupDiGetClassDevs(IntPtr.Zero, "USBSTOR", IntPtr.Zero, DigcfPresent | DigcfAllClasses);
            if (deviceInfoSet == IntPtr.Zero || deviceInfoSet == InvalidHandleValue)
            {
                return $"No currently-connected USB mass-storage devices to {actionVerb} " +
                       $"(SetupDiGetClassDevs returned no handle; Win32 error {Marshal.GetLastWin32Error()}).";
            }

            var total = 0;
            var succeeded = 0;
            var index = 0u;
            var devInfo = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };

            while (SetupDiEnumDeviceInfo(deviceInfoSet, index, ref devInfo))
            {
                total++;
                if (action(devInfo.DevInst))
                {
                    succeeded++;
                }
                index++;
                devInfo.cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>();
            }

            return total == 0
                ? $"No USB mass-storage devices currently connected (nothing to {actionVerb})."
                : $"{succeeded}/{total} currently-connected USB mass-storage device instance(s) {actionVerb}d live.";
        }
        catch (Exception ex)
        {
            return $"Best-effort live {actionVerb} of already-connected devices failed " +
                   $"(the driver-level block/unblock above still applies to future insertions): {ex.Message}";
        }
        finally
        {
            if (deviceInfoSet != IntPtr.Zero && deviceInfoSet != InvalidHandleValue)
            {
                SetupDiDestroyDeviceInfoList(deviceInfoSet);
            }
        }
    }

    // ---------------------------------------------------------------
    // Win32 interop: SetupAPI (device enumeration) + CfgMgr32 (device
    // enable/disable -- the same underlying calls Device Manager's
    // "Disable device" context menu item uses).
    // ---------------------------------------------------------------

    private const uint DigcfPresent = 0x00000002;
    private const uint DigcfAllClasses = 0x00000004;
    private const uint CrSuccess = 0;
    private static readonly IntPtr InvalidHandleValue = new(-1);

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVINFO_DATA
    {
        public uint cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr SetupDiGetClassDevs(IntPtr classGuid, string enumerator, IntPtr hwndParent, uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInfo(IntPtr deviceInfoSet, uint memberIndex, ref SP_DEVINFO_DATA deviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Disable_DevNode(uint dnDevInst, uint ulFlags);

    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Enable_DevNode(uint dnDevInst, uint ulFlags);
}
