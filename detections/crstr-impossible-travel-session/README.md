# CRSTR - Cross-Country Session Reuse (Impossible Travel)

## Hypothesis

AiTM phishing kits and session-token-stealing malware export browser cookies that let an attacker replay a victim's authenticated session from another location. When the same `SessionId` appears from two or more countries AND two or more client fingerprints (UserAgent + OS) within one hour, it is far more likely to be token theft than a VPN hop.

The dual-gate (geography + fingerprint) is what separates this from noisy impossible-travel alerts. A user on a split-tunnel VPN changes country but keeps the same browser. An attacker importing a cookie into their own browser changes both.

## MITRE ATT&CK

| Field | Value |
|-------|-------|
| Tactic | Defense Evasion, Credential Access |
| Technique | T1550.004 (Use Alternate Authentication Material: Web Session Cookie) |
| Technique | T1539 (Steal Web Session Cookie) |

## Tables

- `EntraIdSignInEvents` (Microsoft Defender XDR)

## Detection Logic

1. Groups sign-in events by `SessionId` and `AccountUpn` over a 1-hour window
2. Builds sets of countries and client fingerprints (UserAgent + OS)
3. Fires when both sets have 2+ distinct members
4. Outputs the session, account, all countries/fingerprints/IPs, and time span

## False Positives

- Users who simultaneously connect via a corporate VPN (which changes country) AND switch devices mid-session (unlikely but possible)
- Mobile users who roam across border regions while also switching between mobile browser and desktop

## Tuning Notes

- Adjust the time window (`ago(1h)`) based on your environment's false positive rate
- Consider excluding known VPN exit-node IPs if you maintain a list
- For gaming environments: monitor for session reuse targeting admin/GM accounts specifically
- If `SessionId` is sparse in your tenant, consider falling back to `CorrelationId`

## Validation

| Level | Status | Date | Method |
|-------|--------|------|--------|
| L1 | Pending | - | ADX free cluster with synthetic `EntraIdSignInEvents` rows |
| L2 | Pending | - | Trial Entra tenant with two machines in different regions |

### L1 Test Plan

Use the `testdata/l1_harness.kql` file to validate on an ADX free cluster.

### L2 Test Plan

1. Sign in to a trial Entra tenant from Machine A (e.g., London VPN)
2. Export the session cookie with a browser extension
3. Import the cookie into Machine B's browser (e.g., US VPN, different OS/browser)
4. Access an Entra-integrated app from Machine B
5. Wait for sign-in event ingestion and confirm the detection fires
6. Negative test: sign in from same machine via two different VPN countries (same browser) and confirm it does NOT fire (fingerprint unchanged)
