# CT-MFA - CloudTrail Console Login Without MFA

## Hypothesis

Successful AWS Console sign-ins without MFA indicate either policy gaps or credential compromise. When combined with a new source IP, the signal strengthens: a compromised password used from an attacker-controlled IP without MFA bypass is a classic credential-stuffing or phishing outcome.

## MITRE ATT&CK

| Field | Value |
|-------|-------|
| Tactic | Initial Access |
| Technique | T1078.004 (Valid Accounts: Cloud Accounts) |

## Log Source

- AWS CloudTrail (`signin.amazonaws.com` / `ConsoleLogin`)

## Detection Logic

1. Filters to successful `ConsoleLogin` events
2. Excludes events where `additionalEventData.MFAUsed` is `Yes`
3. Remaining events are successful console logins without MFA

### New IP Enrichment

The Sigma rule catches all no-MFA console logins. For the new-IP dimension, use `cloudtrail_enrich.py` which checks the source IP against:
- AWS-owned IP ranges (via `ip-ranges.json`)
- Private/RFC1918 ranges
- Optional AbuseIPDB reputation lookup

## False Positives

- Root account break-glass access (should still flag for review)
- Federated SSO where MFA is enforced by the identity provider but not reflected in the CloudTrail `MFAUsed` field
- Accounts in the process of being configured with MFA
- Automated tooling using console sign-in URLs

## Tuning Notes

- Correlate with IAM policy to identify accounts that SHOULD have MFA enforced
- Federated/SSO logins: check `userIdentity.type` for `FederatedUser` or `AssumedRole` and consider excluding if your IdP enforces MFA
- Prioritise by: root account > IAM admin > standard user
- Cross-reference with `iam:ListMFADevices` to identify accounts without MFA devices

## Validation

| Level | Status | Date | Method |
|-------|--------|------|--------|
| L1 | Pending | - | Sample CloudTrail JSON in `tools/sample_events/` |

### Test Plan

1. Use sample CloudTrail events in `tools/sample_events/ct_console_login.json`
2. Run `cloudtrail_enrich.py` against the sample data
3. Confirm no-MFA logins are flagged
4. Confirm MFA-authenticated logins are NOT flagged
5. Review IP enrichment output for source IP classification
