# IVCDT - Noisy Custom Detection Concentrated on Single Device

## Hypothesis

When a custom detection rule generates an abnormally high number of alerts concentrated on a single device, it may indicate an attacker deliberately probing detection boundaries. The goal of detection-boundary probing is to map which actions trigger alerts and which don't, allowing the attacker to operate within detection gaps.

The key signal is **concentration**, not volume. A rule that fires 20 alerts across 20 devices is simply noisy. A rule that fires 20 alerts on 1 device within an hour suggests deliberate testing.

## MITRE ATT&CK

| Field | Value |
|-------|-------|
| Tactic | Privilege Escalation, Defense Evasion |
| Technique | T1068 (Exploitation for Privilege Escalation) |

Note: T1068 is used as the closest mapping. The actual behavior (probing detection coverage) doesn't have a precise MITRE technique, but it aligns with attacker reconnaissance of defensive controls during post-compromise activity.

## Tables

- `AlertInfo` (Microsoft Defender XDR)
- `AlertEvidence` (Microsoft Defender XDR)

## Detection Logic

1. Filters to `CustomDetection` alerts only (excludes built-in Microsoft detections)
2. Joins `AlertInfo` to `AlertEvidence` to associate alerts with devices
3. Aggregates total alerts per rule and counts unique devices
4. Calculates a concentration ratio: (alerts on top device / total alerts)
5. Flags rules where total alerts exceed threshold AND concentration ratio exceeds 70%

## Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `LookbackWindow` | 1h | Time window to evaluate |
| `AlertThreshold` | 10 | Minimum alerts from one rule to evaluate |
| `ConcentrationRatio` | 0.7 | Percentage of alerts on one device to flag |

## False Positives

- Legitimate software testing or deployment on a single device
- Security tool scans running sequentially on one endpoint
- Misconfigured custom detection rules that fire on expected administrative activity
- Patch deployment or configuration management triggering file-change rules

## Tuning Notes

- Adjust `AlertThreshold` based on environment alert volume
- Lower `ConcentrationRatio` to 0.5 for stricter detection
- Exclude known test/lab devices by DeviceId
- For game studios: build/compile servers and test rigs may legitimately trigger many file and process alerts. Baseline those DeviceIds

## Validation

| Level | Status | Date | Method |
|-------|--------|------|--------|
| L1 | Pending | - | ADX free cluster with synthetic AlertInfo + AlertEvidence rows |
| L2 | Pending | - | Trial tenant: create a custom detection rule, trigger it repeatedly on one device |

### L1 Test Plan

Use the `testdata/l1_harness.kql` file to validate on an ADX free cluster.

### L2 Test Plan

1. In a trial M365 Defender tenant, create a custom detection rule (e.g., process creation matching a specific test binary)
2. Run the matching binary 15+ times on a single test device within 1 hour
3. Run the same binary 2-3 times on 3 other devices
4. Wait for alerts to populate AlertInfo/AlertEvidence
5. Run the detection query and confirm it flags the rule with the concentrated device
6. Confirm rules with even distribution across devices do NOT fire
