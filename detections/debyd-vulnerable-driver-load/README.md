# DEBYD - Vulnerable Driver Load via sc.exe (BYOVD)

## Hypothesis

Bring Your Own Vulnerable Driver (BYOVD) attacks use sc.exe to register a kernel driver from a user-writable directory. Legitimate driver installs go through Windows Update or vendor installers that place drivers in `System32\drivers`. A kernel service created from `\Users\`, `\Temp\`, `\Downloads\`, or `\AppData\` is anomalous.

## MITRE ATT&CK

| Field | Value |
|-------|-------|
| Tactic | Privilege Escalation, Defense Evasion |
| Technique | T1068 (Exploitation for Privilege Escalation) |
| Technique | T1562.001 (Impair Defenses: Disable or Modify Tools) |

## Tables

- `DeviceProcessEvents` (Microsoft Defender XDR)
- Sigma: `process_creation` (Windows)

## Detection Logic

Matches `sc.exe create` commands that specify `type= kernel` with a `binPath` pointing to a non-standard directory. The non-standard paths list covers user-writable locations where drivers should not normally reside.

## False Positives

- IT teams deploying drivers via SCCM or custom scripts that stage to `ProgramData`
- Security tool installations that extract drivers to temp before moving to `System32\drivers`

## Tuning Notes

- Extend `NonStandardPaths` if your environment uses additional staging directories
- Consider pairing with a LOLDrivers hash lookup for the driver binary
- In gaming environments (relevant to Rockstar), anti-cheat software may legitimately load kernel drivers from non-standard paths; whitelist known anti-cheat binaries

## Validation

| Level | Status | Date | Method |
|-------|--------|------|--------|
| L1 | Pending | - | ADX free cluster with synthetic `DeviceProcessEvents` rows |
| L2 | Pending | - | Lab VM with `sc.exe create` targeting a test .sys in `\Temp\` |

### L1 Test Plan

Use the `testdata/l1_harness.kql` file to validate on an ADX free cluster.

### L2 Test Plan

1. Obtain a benign test driver (e.g., the LOLDrivers sample set)
2. Place it in `C:\Users\testuser\Downloads\test.sys`
3. Run `sc.exe create TestDrv type= kernel binPath= C:\Users\testuser\Downloads\test.sys`
4. Confirm detection fires
5. Run `sc.exe create LegitDrv type= kernel binPath= C:\Windows\System32\drivers\legit.sys`
6. Confirm detection does NOT fire
7. Clean up: `sc.exe delete TestDrv` and `sc.exe delete LegitDrv`
