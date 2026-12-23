# COFWD - Mailbox External Forwarding Without Local Copy

## Hypothesis

After an AiTM phishing or BEC compromise, attackers often set up mail forwarding to an external address with `DeliverToMailboxAndForward` set to `false`. This silently exfiltrates email without the victim noticing, because no copy remains in their inbox.

## MITRE ATT&CK

| Field | Value |
|-------|-------|
| Tactic | Collection |
| Technique | T1114.003 (Email Collection: Email Forwarding Rule) |

## Tables

- `CloudAppEvents` (Microsoft Defender XDR / Exchange Online)

## Detection Logic

1. Filters `CloudAppEvents` for `Set-Mailbox`, `New-InboxRule`, or `Set-InboxRule` actions
2. Extracts the forwarding target from `RawEventData` (covers `ForwardTo`, `ForwardingSmtpAddress`, `RedirectTo`)
3. Checks the target domain against an internal domain allowlist
4. Flags rules where `DeliverToMailboxAndForward` is false or unset (no local copy)

## Configuration Required

Replace the `InternalDomains` list with your organisation's actual domains before deployment. The sample uses RFC 2606 reserved domains (`example.com`, `example.org`).

## False Positives

- Legitimate external forwarding set up by users (e.g., forwarding to a personal Gmail during transition)
- Service accounts that forward alerts to external ticketing systems
- Shared mailboxes with external distribution

## Tuning Notes

- Add your organisation's domains to `InternalDomains`
- Consider adding a lookup table of approved external forwarding destinations
- For gaming companies, monitor for forwarding to disposable email providers specifically
- Pair with sign-in anomaly detections (like CRSTR) to catch the initial compromise

## Validation

| Level | Status | Date | Method |
|-------|--------|------|--------|
| L1 | Pending | - | ADX free cluster with synthetic `CloudAppEvents` rows |
| L2 | Pending | - | Trial M365 tenant: set forwarding rule and verify detection |

### L1 Test Plan

Use the `testdata/l1_harness.kql` file to validate on an ADX free cluster.

### L2 Test Plan

1. In a trial M365 tenant, create a test mailbox
2. Use PowerShell: `Set-Mailbox -Identity test@yourtenant.onmicrosoft.com -ForwardingSmtpAddress smtp:external@example.net -DeliverToMailboxAndForward $false`
3. Wait for CloudAppEvents ingestion (usually 5-15 minutes)
4. Run the detection query and confirm it fires
5. Repeat with `DeliverToMailboxAndForward $true` and confirm it does NOT fire
6. Clean up: `Set-Mailbox -Identity test@yourtenant.onmicrosoft.com -ForwardingSmtpAddress $null`
