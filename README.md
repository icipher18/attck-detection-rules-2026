# XDR Detection Lab

A collection of detection rules and response tooling for Microsoft Defender XDR, Microsoft Entra ID, Microsoft 365, and AWS CloudTrail. Each rule targets a specific adversary technique mapped to MITRE ATT&CK, with synthetic test data and validation notes.

## What This Is

- **8 detection rules** covering identity abuse, lateral movement, driver-based defence evasion, email forwarding abuse, and cloud credential misuse
- **1 Python response script** for CloudTrail finding enrichment and safe containment
- **CI pipeline** running Sigma validation, linting, secret scanning, and unit tests

## Repo Layout

```
detections/
  lmimp-impacket-admin-share/     T1047/T1021.002 - Impacket loopback ADMIN$ output
  debyd-vulnerable-driver-load/   T1068/T1562.001 - Kernel driver from non-standard path
  cofwd-mailbox-external-forward/ T1114.003       - Mailbox forwarding to external domain
  crstr-impossible-travel-session/ T1539/T1550.004 - Session token reuse across geolocations
  iaspi-service-principal-new-ip/ T1078.004       - Stable service principal, new source IP
  ivcdt-noisy-custom-detection/   (Operational)   - Alert fatigue from noisy custom detections
  ct-accesskey-another-user/      T1098.001       - IAM access key created for another user
  ct-console-no-mfa-new-ip/       T1078.004       - Console login without MFA from new IP
tools/
  cloudtrail_enrich.py            CloudTrail/GuardDuty enrichment + safe containment
.github/workflows/
  ci.yml                          Sigma check, ruff, pytest, gitleaks
```

Each detection folder contains:

| File | Purpose |
|------|---------|
| `rule.kql` | Defender XDR Advanced Hunting query (KQL rules) |
| `rule.yml` | Sigma rule (where single-event logic permits conversion) |
| `README.md` | Hypothesis, ATT&CK mapping, tables used, false positives, tuning, validation status |
| `testdata/` | Synthetic events for L1 validation on Azure Data Explorer free cluster |

## Validation Levels

| Level | Meaning | Method |
|-------|---------|--------|
| L1 | Logic proved on synthetic data | ADX free cluster with `datatable()` test harness |
| L2 | Fires on real telemetry in a lab | Trial tenant, test VMs, or app registrations |
| L3 | Tuned against production | Cannot be claimed from a personal repo |

## Detection Summary

| ID | Technique | ATT&CK | Format | Status |
|----|-----------|--------|--------|--------|
| LMIMP | Impacket ADMIN$ loopback output | T1047, T1021.002 | KQL + Sigma | L1 |
| DEBYD | Kernel driver load from non-standard path | T1068, T1562.001 | KQL + Sigma | L1 |
| COFWD | Mailbox external forwarding without local copy | T1114.003 | KQL | L1 |
| CRSTR | Impossible travel with session reuse | T1539, T1550.004 | KQL | L1 |
| IASPI | Service principal login from new IP | T1078.004 | KQL | L1 |
| IVCDT | Noisy custom detection concentration | Operational | KQL | L1 |
| CT-AK | IAM CreateAccessKey for another user | T1098.001 | Sigma | L1 |
| CT-MFA | Console login without MFA, new IP | T1078.004 | Sigma | L1 |

## Tools

### cloudtrail_enrich.py

Parses a CloudTrail event or GuardDuty finding JSON, enriches it offline (ATT&CK mapping, AWS IP range check, risk scoring), and optionally contains a compromised access key.

```bash
# Enrich a CloudTrail event (read-only, default)
python tools/cloudtrail_enrich.py --input sample_events/create_access_key.json

# Dry-run containment (prints the boto3 call, does not execute)
python tools/cloudtrail_enrich.py --input sample_events/create_access_key.json --contain --dry-run

# Execute containment (requires explicit confirmation)
python tools/cloudtrail_enrich.py --input sample_events/create_access_key.json --contain --execute
```

## Running Locally

```bash
# Install dev dependencies
pip install -r requirements-dev.txt

# Run tests
pytest tools/tests/ -v

# Lint
ruff check .

# Validate Sigma rules
sigma check detections/*/rule.yml detections/ct-*/rule.yml
```

## Disclosure

Initial rule drafts were AI-assisted. All detection logic was independently validated by the author against synthetic test data and/or lab telemetry. No employer material, tenant IDs, or production data was used.

## Author

Ishaan Srivastava - [ishaansrv.com](https://ishaansrv.com)

## License

MIT
