# CT-AK - CloudTrail Access Key Created for Different User

## Hypothesis

Legitimate IAM access key creation is typically self-service (a user creates their own key) or performed by automation roles with predictable patterns. When a human IAM user creates an access key for a *different* IAM user, it may indicate credential planting for persistent access after initial compromise.

## MITRE ATT&CK

| Field | Value |
|-------|-------|
| Tactic | Persistence |
| Technique | T1098.001 (Account Manipulation: Additional Cloud Credentials) |

## Log Source

- AWS CloudTrail (`iam.amazonaws.com` / `CreateAccessKey`)

## Detection Logic

1. Sigma rule pre-filters to `CreateAccessKey` events from IAM
2. Post-processing (in SIEM or enrichment script) compares:
   - `requestParameters.userName` (target user receiving the key)
   - Username extracted from `userIdentity.arn` (caller)
3. Flags when these two values differ (cross-user key creation)

### Sigma Limitation

Sigma cannot natively express field-to-field comparisons within a single event. The `.yml` rule serves as a pre-filter. The cross-user check must be implemented in your SIEM's native query language or via the `cloudtrail_enrich.py` script in `tools/`.

## False Positives

- Automated provisioning/onboarding creating service account keys
- Administrators rotating keys for team members
- CI/CD pipelines managing deployment credentials
- AWS Organizations delegated admin roles

## Tuning Notes

- Exclude known automation role ARNs (e.g., `arn:aws:iam::*:role/provisioning-*`)
- Whitelist specific IAM users who legitimately manage keys for others
- Correlate with `ConsoleLogin` events to identify if the caller was interactive vs. programmatic
- Cross-reference with `DeleteAccessKey` events: create-then-delete patterns may indicate key rotation vs. planting

## Validation

| Level | Status | Date | Method |
|-------|--------|------|--------|
| L1 | Pending | - | Sample CloudTrail JSON in `tools/sample_events/` |

### Test Plan

1. Use the sample CloudTrail events in `tools/sample_events/ct_create_accesskey.json`
2. Run `cloudtrail_enrich.py` against the sample data
3. Confirm the cross-user key creation is flagged
4. Confirm self-service key creation is NOT flagged
