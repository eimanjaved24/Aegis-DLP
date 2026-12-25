# Windows and Linux endpoints on one manager

## Tested on 2026-12-22/23

The manager ran on Ubuntu 22.04 behind Nginx with TLS. Connected to it:

- the Linux agent on Ubuntu 22.04 and 24.04, installed from the package;
- the Windows agent's own API client (`ManagerApiClient`) running on Windows 10, once with the new platform fields and once
  without them, like an agent that has not been upgraded. **The complete Windows service was not run against it**, and the
  installed agent on that machine was not touched.

| Check | Linux | Windows, new | Windows, old |
|---|---|---|---|
| Register with an enrollment code | Passed | Passed | Passed |
| Heartbeat | Passed | Passed | Passed |
| Platform stored | `linux` | `windows` | empty; the console reads "Windows" from the OS text |
| Fetch and acknowledge policy | Passed | Passed | Passed |
| File event stored | Passed | Passed | Passed |
| Policy the platform cannot carry out | *Unsupported*, endpoint *Partly unsupported* | not applicable | not applicable |
| Commands offered in the console | Force Scan, Refresh Policy | all seven | all seven |

The console was the real production build in headless Edge with sign-in and second factor simulated. It showed the Linux
and Windows endpoints in one list, the module table with reasons, only *Supported* in green, and no script errors.

## Repeat the automated part

```bash
cd manager/server && npm ci
node --test test/linuxEndpoints.test.js
dotnet test ../../agent-linux.Tests        # on Ubuntu, with dotnet-sdk-8.0
```

## Before production

1. Apply migration 0091 to the hosted database. Without it, Linux USB, Bluetooth and session events are refused.
2. Deploy the manager and console from this version.
3. Enrol one upgraded Windows endpoint and one physical Ubuntu machine, and check both in the console.
4. Plug a real USB stick into the Ubuntu machine with a `monitor_usb_devices` policy. Try blocking on a test machine only.
