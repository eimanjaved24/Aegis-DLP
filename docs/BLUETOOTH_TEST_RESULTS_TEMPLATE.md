# Bluetooth Security — Real-Device Test Results

Copy this file per test run, e.g. `BLUETOOTH_TEST_RESULTS_2026-12-xx.md`. Procedures and expected results are in
`BLUETOOTH_REAL_DEVICE_TEST_PLAN.md`.

## Run information

| Field | Value |
|---|---|
| Date / tester | |
| Agent commit / build | |
| Manager environment (non-prod / hosted) and URL | |
| Hosted writes approved (W1 / W2)? By whom? | |
| Test machine (model, Windows version and build) | |
| Bluetooth adapter (model, driver version, built-in or USB) | |
| Agent service account (must be LocalSystem except T-ENF-D1) | |
| Test endpoint id / test group | |
| Restore point / image taken (name, time) | |
| Wired keyboard + mouse connected (yes/no) | |

## Test devices

| Role | Make / model | Transport (Classic / LE / dual) | Address suffix (…:EE:FF) | Device key (admin view) | Device ID (VID/PID) present? |
|---|---|---|---|---|---|
| Spare Classic audio | | | | | |
| Spare BLE device | | | | | |
| Spare BT keyboard/mouse (protected) | | | | | |
| Optional: test phone | | | | | |
| Optional: other | | | | | |

## Baseline (before any test)

- [ ] `Get-PnpDevice -PresentOnly | Where-Object InstanceId -like 'BTH*'` output saved as `baseline-pnp.txt`
- [ ] Screenshot of the Settings → Bluetooth & devices list saved
- [ ] Current policies for the test group recorded
- [ ] Agent log location noted

## Results

Result values:

| Value | Meaning |
|---|---|
| **PASS** | Matched the expected result |
| **FAIL** | Did not match; describe what happened |
| **PARTIAL** | Partly matched |
| **BLOCKED** | Could not run; give the reason |
| **NOT RUN** | Not executed; e.g. no hardware for an optional category |
| **OBSERVED** | For [unverified] items: record what happened |

| Test ID | Result | Time (local) | Observed agent result (event type, decision, enforcement, risk) | Observed backend (row / incident / severity) | Observed dashboard | Evidence file(s) | Notes / deviations |
|---|---|---|---|---|---|---|---|
| T-DISC-01 | | | | | | | |
| T-DISC-02 | | | | | | | |
| T-DISC-03 | | | | | | | |
| T-DISC-04 | | | | | | | delay: |
| T-DISC-05 | | | | | | | |
| T-DISC-06 | | | | | | | |
| T-DISC-07 | | | | | | | |
| T-DISC-08 | | | | | | | |
| T-DISC-09 | | | | | | | |
| T-DISC-10 | | | | | | | |
| T-ID-01 | | | | | | | computed key: |
| T-ID-02 | | | | | | | places searched: |
| T-ID-03 | | | | | | | |
| T-ID-04 | | | | | | | |
| T-ID-05 | | | | | | | |
| T-ID-06 | | | | | | | |
| T-ID-07 | | | | | | | |
| T-PAIR-01 | | | | | | | |
| T-PAIR-02 | | | | | | | |
| T-PAIR-03 | | | | | | | connect delay: |
| T-PAIR-04 | | | | | | | |
| T-PAIR-05 | | | | | | | |
| T-PAIR-06 | | | | | | | |
| T-PAIR-07 | | | | | | | |
| T-REQ-01 | | | | | | | |
| T-REQ-02 | | | | | | | |
| T-REQ-03 | | | | | | | |
| T-CLS-01 | | | | | | | categories / evidence: |
| T-CLS-02 | | | | | | | |
| T-CLS-03 | | | | | | | |
| T-CLS-04 | | | | | | | |
| T-CLS-05 | | | | | | | |
| T-CLS-06 | | | | | | | |
| T-CLS-07 | | | | | | | |
| T-CLS-08 | | | | | | | |
| T-CLS-09 | | | | | | | |
| T-CLS-10 | | | | | | | which categories: |
| T-ALW-01 | | | | | | | |
| T-ALW-02 | | | | | | | |
| T-ALW-03 | | | | | | | |
| T-ALW-04 | | | | | | | |
| T-ALW-05 | | | | | | | |
| T-ALW-06 | | | | | | | |
| T-ALW-07 | | | | | | | new hash: |
| T-ALW-08 | | | | | | | |
| T-BLK-01 | | | | | | | |
| T-BLK-02 | | | | | | | |
| T-BLK-03 | | | | | | | |
| T-BLK-04 | | | | | | | |
| T-BLK-05 | | | | | | | |
| T-BLK-06 | | | | | | | |
| T-BLK-07 | | | | | | | keyboard still usable? |
| T-BLK-08 | | | | | | | mouse still usable? |
| T-ENF-A | | | | | | | |
| T-ENF-B1 | | | | | | | PnP status/problem code: |
| T-ENF-B2 | | | | | | | |
| T-ENF-B3 | | | | | | | |
| T-ENF-C1 | | | | | | | |
| T-ENF-C2 | | | | | | | risk: |
| T-ENF-D1 | | | | | | | service account restored? |
| T-ENF-E1 | | | | | | | |
| T-ENF-F1 | | | | | | | |
| T-ENF-F2 | | | | | | | events uploaded? |
| T-ENF-F3 | | | | | | | |
| T-ENF-F4 | | | | | | | |
| T-LOG-01..08 | | | | | | | |
| T-LOG-09 | | | | | | | rows per event_id: |
| T-LOG-10 | | | | | | | queue size during outage: |
| T-LOG-11 | | | | | | | non-prod only |
| T-LOG-12 | | | | | | | |
| T-LOG-13 | | | | | | | |
| T-LOG-14 | | | | | | | |
| T-LOG-15 | | | | | | | |
| T-LOG-16 | | | | | | | |
| T-RISK-01..14 | | | | | | | list scores: |
| T-EDGE-01 | | | | | | | |
| T-EDGE-02 | | | | | | | |
| T-EDGE-03 | | | | | | | **R1: did all devices show as removed?** |
| T-EDGE-04 | | | | | | | |
| T-EDGE-05 | | | | | | | |
| T-EDGE-06 | | | | | | | |

## Hosted read-only checks (H1–H10)

| Check | Result | Output / notes |
|---|---|---|
| H1 tables/columns | | |
| H2 policy column | | |
| H3 constraints | | |
| H4 triggers | | |
| H5 RLS | | |
| H6 anon access | | |
| H7 routes | | |
| H8 role access | | |
| H9 policy retrieval | | |
| H10 existing data | | |

## Risks R1–R8 (from the plan)

| # | Observed? | What happened |
|---|---|---|
| R1 adapter off → removals | | |
| R2 rejected batch blocks queue | | |
| R3 silent restore on policy removal | | |
| R4 LE connection / Classic delay | | |
| R5 remembered unpaired devices | | |
| R6 protected restore result | | |
| R7 repeated removal | | |
| R8 LE address stability | | |

## Evidence checklist (per enforcement test)

- [ ] `Get-PnpDevice` before and after
- [ ] Settings paired-list screenshot before and after
- [ ] Agent log excerpt (`[BT]`, `[POLICY]`) with timestamps
- [ ] Dashboard event row and expanded details
- [ ] Incident and alert (severity, action_taken)
- [ ] API response for the event (as admin; check that no address appears)
- [ ] Device restored and verified working

## Cleanup confirmation

- [ ] All test policies deleted or disabled (list them)
- [ ] No `BTHENUM\DEV_*` / `BTHLE\DEV_*` node left disabled (compare with baseline)
- [ ] Removed devices re-paired (if wanted)
- [ ] Agent service account back to LocalSystem
- [ ] Firewall rules from T-LOG-10 removed
- [ ] Hosted test rows / incidents handled as agreed (not deleted without approval)

## Summary

| Module | Result | Defects found | Notes |
|---|---|---|---|
| 1 Discovery | | | |
| 2 Identification | | | |
| 3 Pairing detection | | | |
| 4 Pairing request | n/a (unsupported) | | |
| 5 Classification | | | |
| 6 Allowlist | | | |
| 7 Blocklist | | | |
| 8 Allow/block enforcement | | | |
| 9 Event logging | | | |
| 10 Risk scoring | | | |

Sign-off:
