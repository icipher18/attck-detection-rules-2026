# IASPI - Service Principal Sign-In from Unseen IP

## Hypothesis

Production service principals authenticate from a predictable, stable set of IP addresses (the servers running the application, CI/CD runners, or cloud NAT gateways). After establishing a 7-day baseline, a sign-in from a new IP indicates potential credential theft: a leaked client secret, exported certificate, or compromised CI pipeline token.

## MITRE ATT&CK

| Field | Value |
|-------|-------|
| Tactic | Initial Access, Credential Access |
| Technique | T1078.004 (Valid Accounts: Cloud Accounts) |
| Technique | T1528 (Steal Application Access Token) |

## Tables

- `EntraIdSpnSignInEvents` (Microsoft Defender XDR)

## Detection Logic

1. Builds a baseline of known IPs per service principal over the past 7 days
2. Checks the last hour's sign-in events against that baseline
3. Flags any service principal authenticating from an IP not in its baseline
4. Also flags brand-new service principals (no baseline at all) with `IsNewPrincipal`

## False Positives

- Infrastructure scaling events that add new NAT gateway IPs
- Cloud provider IP range rotations
- Legitimate migration of workloads to new infrastructure
- CI/CD runners on dynamic IPs (GitHub Actions, GitLab shared runners)

## Tuning Notes

- Extend `BaselineWindow` to 14d or 30d for more stable environments
- Add a known-infrastructure IP list as an exclusion
- Filter out `ErrorCode != 0` to focus on successful authentications only
- For game studios: CI/CD build systems often use service principals; ensure build runner IP ranges are baselined

## Validation

| Level | Status | Date | Method |
|-------|--------|------|--------|
| L1 | Pending | - | ADX free cluster with synthetic `EntraIdSpnSignInEvents` rows |
| L2 | Pending | - | Trial Entra tenant: register app, build baseline, auth from new IP |

### L1 Test Plan

Use the `testdata/l1_harness.kql` file to validate on an ADX free cluster.

### L2 Test Plan

**Prerequisite: Start the baseline 7+ days before testing.**

1. Register a test application in a trial Entra tenant
2. Create a client secret
3. Authenticate daily from a fixed IP for 7 days (use `curl` with client_credentials grant)
4. On day 8, authenticate from a different IP (different network/VPN)
5. Run the detection query and confirm it fires for the new IP
6. Confirm the daily IP does NOT appear in results
7. Clean up: delete the test application registration
