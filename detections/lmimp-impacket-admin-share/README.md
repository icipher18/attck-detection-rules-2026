# LMIMP - Impacket Loopback ADMIN$ Output

## Hypothesis

Impacket's remote execution suite (wmiexec, smbexec, atexec) writes command output to `\\127.0.0.1\ADMIN$\__<timestamp>` by default. This loopback write to ADMIN$ with the double-underscore prefix is distinctive and not produced by legitimate Windows tooling.

## MITRE ATT&CK

| Field | Value |
|-------|-------|
| Tactic | Execution, Lateral Movement |
| Technique | T1047 (Windows Management Instrumentation) |
| Technique | T1021.002 (SMB/Windows Admin Shares) |

## Tables

- `DeviceProcessEvents` (Microsoft Defender XDR)
- Sigma: `process_creation` (Windows)

## Detection Logic

Regex match on `ProcessCommandLine` for the pattern `\\127.0.0.1\ADMIN$\__` (case-insensitive). The regex also covers alternate drive letter shares (e.g., `\C$\__`).

## False Positives

- Authorised penetration testing using Impacket
- Custom admin scripts writing to loopback ADMIN$ (very unlikely in production)

## Tuning Notes

- This rule catches **only the default Impacket output naming convention**. An attacker who changes the output directory or filename pattern will evade detection.
- Consider pairing with Sysmon Event ID 1 (Process Creation) for environments not running Defender XDR.
- If pen testing is scheduled, suppress by source host during the engagement window.

## Validation

| Level | Status | Date | Method |
|-------|--------|------|--------|
| L1 | Pending | - | ADX free cluster with synthetic `DeviceProcessEvents` rows |
| L2 | Pending | - | Impacket `wmiexec.py` between two lab VMs with Sysmon |

### L1 Test Plan

Use the `testdata/l1_harness.kql` file to validate on an ADX free cluster. The harness creates synthetic matching and non-matching rows and runs the detection logic.

### L2 Test Plan

1. Set up two Windows VMs with Sysmon installed
2. Run `wmiexec.py` from VM-A targeting VM-B
3. Confirm process creation event with the loopback ADMIN$ path appears
4. Add a negative case: run a normal `cmd /c dir` and confirm it does not fire
