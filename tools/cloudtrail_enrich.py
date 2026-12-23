#!/usr/bin/env python3
"""
cloudtrail_enrich.py - Offline CloudTrail / GuardDuty event enrichment and triage.

Parses CloudTrail or GuardDuty JSON events, enriches with:
  - MITRE ATT&CK technique mapping
  - AWS IP range classification (via ip-ranges.json)
  - Private/RFC1918 range check
  - Risk scoring (0-100)
  - Optional AbuseIPDB reputation (via ABUSEIPDB_API_KEY env var)

Containment action:
  - --dry-run (default): prints what WOULD happen
  - --execute: disables IAM access keys with typed confirmation

Usage:
  python3 cloudtrail_enrich.py events.json
  python3 cloudtrail_enrich.py events.json --output json
  python3 cloudtrail_enrich.py events.json --execute

Author: Ishaan Srivastava
License: MIT
"""

import argparse
import ipaddress
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# MITRE ATT&CK mapping table
# ---------------------------------------------------------------------------
ATTACK_MAP: dict[str, dict[str, str]] = {
    "CreateAccessKey": {
        "technique": "T1098.001",
        "tactic": "Persistence",
        "name": "Account Manipulation: Additional Cloud Credentials",
    },
    "ConsoleLogin": {
        "technique": "T1078.004",
        "tactic": "Initial Access",
        "name": "Valid Accounts: Cloud Accounts",
    },
    "CreateUser": {
        "technique": "T1136.003",
        "tactic": "Persistence",
        "name": "Create Account: Cloud Account",
    },
    "AttachUserPolicy": {
        "technique": "T1098",
        "tactic": "Persistence",
        "name": "Account Manipulation",
    },
    "PutBucketPolicy": {
        "technique": "T1537",
        "tactic": "Exfiltration",
        "name": "Transfer Data to Cloud Account",
    },
    "StopLogging": {
        "technique": "T1562.008",
        "tactic": "Defense Evasion",
        "name": "Impair Defenses: Disable or Modify Cloud Logs",
    },
    "DeleteTrail": {
        "technique": "T1562.008",
        "tactic": "Defense Evasion",
        "name": "Impair Defenses: Disable or Modify Cloud Logs",
    },
    "AuthorizeSecurityGroupIngress": {
        "technique": "T1562.007",
        "tactic": "Defense Evasion",
        "name": "Impair Defenses: Disable or Modify Cloud Firewall",
    },
    "RunInstances": {
        "technique": "T1578.002",
        "tactic": "Defense Evasion",
        "name": "Modify Cloud Compute Infrastructure: Create Cloud Instance",
    },
    "GetSecretValue": {
        "technique": "T1528",
        "tactic": "Credential Access",
        "name": "Steal Application Access Token",
    },
}

# ---------------------------------------------------------------------------
# Risk scoring weights
# ---------------------------------------------------------------------------
RISK_WEIGHTS: dict[str, int] = {
    "has_attack_mapping": 20,
    "cross_user_key_creation": 30,
    "no_mfa_console": 25,
    "external_ip": 10,
    "abuseipdb_flagged": 15,
    "sensitive_event": 15,
}

SENSITIVE_EVENTS = {
    "StopLogging",
    "DeleteTrail",
    "CreateAccessKey",
    "PutBucketPolicy",
    "AuthorizeSecurityGroupIngress",
    "AttachUserPolicy",
    "CreateUser",
}


# ---------------------------------------------------------------------------
# IP classification helpers
# ---------------------------------------------------------------------------
def is_private_ip(ip_str: str) -> bool:
    """Check if IP is in RFC1918 / RFC6598 / loopback range.

    RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24) are treated as external/public because this tool
    uses them as sanitised stand-ins for real public addresses.
    """
    if ip_str == "AWS Internal":
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # Exclude RFC 5737 documentation nets from "private" classification
    _DOC_NETS = (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    )
    for net in _DOC_NETS:
        if addr in net:
            return False
    return addr.is_private


def load_aws_ip_ranges(path: Path | None = None) -> list[ipaddress.IPv4Network]:
    """Load AWS IP ranges from ip-ranges.json (downloaded from AWS).

    If not present locally, returns empty list (enrichment degrades gracefully).
    """
    if path and path.exists():
        with open(path) as fh:
            data = json.load(fh)
        return [
            ipaddress.ip_network(prefix["ip_prefix"])
            for prefix in data.get("prefixes", [])
        ]
    return []


def classify_ip(
    ip_str: str, aws_ranges: list[ipaddress.IPv4Network]
) -> dict[str, Any]:
    """Classify an IP as private, AWS-owned, or external."""
    result: dict[str, Any] = {
        "ip": ip_str,
        "is_private": False,
        "is_aws": False,
        "is_external": True,
    }
    if is_private_ip(ip_str):
        result["is_private"] = True
        result["is_external"] = False
        return result

    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return result

    for net in aws_ranges:
        if addr in net:
            result["is_aws"] = True
            result["is_external"] = False
            break

    return result


# ---------------------------------------------------------------------------
# AbuseIPDB (optional)
# ---------------------------------------------------------------------------
def check_abuseipdb(ip_str: str, api_key: str) -> dict[str, Any] | None:
    """Query AbuseIPDB v2 for IP reputation. Returns None on failure."""
    try:
        import urllib.error
        import urllib.request

        req = urllib.request.Request(
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip_str}&maxAgeInDays=90",
            headers={"Key": api_key, "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read().decode())
        data = body.get("data", {})
        return {
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country_code": data.get("countryCode", ""),
            "isp": data.get("isp", ""),
        }
    except (urllib.error.URLError, json.JSONDecodeError, KeyError, OSError):
        return None


# ---------------------------------------------------------------------------
# Event enrichment
# ---------------------------------------------------------------------------
def extract_username_from_arn(arn: str) -> str:
    """Extract the username portion from an IAM ARN."""
    # arn:aws:iam::123456789012:user/admin-user -> admin-user
    if ":user/" in arn:
        return arn.split(":user/")[-1]
    if ":assumed-role/" in arn:
        parts = arn.split(":assumed-role/")[-1]
        return parts.split("/")[0]
    return arn


def enrich_event(
    event: dict[str, Any],
    aws_ranges: list[ipaddress.IPv4Network],
    abuseipdb_key: str | None = None,
) -> dict[str, Any]:
    """Enrich a single CloudTrail event with ATT&CK mapping, IP intel, and risk score."""
    enriched: dict[str, Any] = {
        "timestamp": event.get("eventTime", ""),
        "event_name": event.get("eventName", ""),
        "event_source": event.get("eventSource", ""),
        "region": event.get("awsRegion", ""),
        "source_ip": event.get("sourceIPAddress", ""),
        "user_identity": {},
        "attack_mapping": None,
        "ip_classification": {},
        "abuseipdb": None,
        "flags": [],
        "risk_score": 0,
    }

    # User identity
    uid = event.get("userIdentity", {})
    enriched["user_identity"] = {
        "type": uid.get("type", ""),
        "arn": uid.get("arn", ""),
        "account_id": uid.get("accountId", ""),
    }

    # ATT&CK mapping
    event_name = event.get("eventName", "")
    if event_name in ATTACK_MAP:
        enriched["attack_mapping"] = ATTACK_MAP[event_name]

    # IP classification
    src_ip = event.get("sourceIPAddress", "")
    if src_ip and src_ip != "AWS Internal":
        enriched["ip_classification"] = classify_ip(src_ip, aws_ranges)

        if abuseipdb_key and enriched["ip_classification"].get("is_external"):
            enriched["abuseipdb"] = check_abuseipdb(src_ip, abuseipdb_key)

    # --- Risk scoring ---
    score = 0

    # ATT&CK mapped event
    if enriched["attack_mapping"]:
        score += RISK_WEIGHTS["has_attack_mapping"]
        enriched["flags"].append("MITRE ATT&CK mapped event")

    # Cross-user access key creation
    if event_name == "CreateAccessKey":
        req_user = event.get("requestParameters", {}).get("userName", "")
        caller_arn = uid.get("arn", "")
        caller_user = extract_username_from_arn(caller_arn)
        if req_user and caller_user and req_user != caller_user:
            score += RISK_WEIGHTS["cross_user_key_creation"]
            enriched["flags"].append(
                f"Access key created for different user: {req_user} (by {caller_user})"
            )

    # Console login without MFA
    if event_name == "ConsoleLogin":
        additional = event.get("additionalEventData", {})
        response = event.get("responseElements", {})
        if (
            additional.get("MFAUsed") != "Yes"
            and response.get("ConsoleLogin") == "Success"
        ):
            score += RISK_WEIGHTS["no_mfa_console"]
            enriched["flags"].append("Console login without MFA")

    # External IP
    if enriched["ip_classification"].get("is_external"):
        score += RISK_WEIGHTS["external_ip"]
        enriched["flags"].append("External source IP")

    # AbuseIPDB flagged
    if enriched.get("abuseipdb") and enriched["abuseipdb"].get(
        "abuse_confidence_score", 0
    ) > 25:
        score += RISK_WEIGHTS["abuseipdb_flagged"]
        enriched["flags"].append(
            f"AbuseIPDB confidence: {enriched['abuseipdb']['abuse_confidence_score']}%"
        )

    # Sensitive event type
    if event_name in SENSITIVE_EVENTS:
        score += RISK_WEIGHTS["sensitive_event"]
        enriched["flags"].append("Sensitive API call")

    enriched["risk_score"] = min(score, 100)
    return enriched


# ---------------------------------------------------------------------------
# Containment action
# ---------------------------------------------------------------------------
def disable_access_key(
    access_key_id: str, username: str, dry_run: bool = True
) -> str:
    """Disable an IAM access key. Requires boto3 and valid AWS credentials."""
    if dry_run:
        return (
            f"[DRY RUN] Would disable access key {access_key_id} "
            f"for user {username}"
        )

    try:
        import boto3
        import botocore.exceptions
    except ImportError as exc:
        return f"[ERROR] Failed to disable key {access_key_id}: {exc}"

    try:
        client = boto3.client("iam")
        client.update_access_key(
            UserName=username,
            AccessKeyId=access_key_id,
            Status="Inactive",
        )
        return f"[EXECUTED] Disabled access key {access_key_id} for user {username}"
    except (botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError) as exc:
        return f"[ERROR] Failed to disable key {access_key_id}: {exc}"


# ---------------------------------------------------------------------------
# Output formatters
# ---------------------------------------------------------------------------
def format_markdown(enriched_events: list[dict[str, Any]]) -> str:
    """Render enrichment results as a Markdown triage summary."""
    lines = [
        "# CloudTrail Enrichment Report",
        f"\nGenerated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"Events analysed: {len(enriched_events)}",
        "",
    ]

    # Sort by risk score descending
    sorted_events = sorted(enriched_events, key=lambda e: e["risk_score"], reverse=True)

    high_risk = [e for e in sorted_events if e["risk_score"] >= 50]
    if high_risk:
        lines.append(f"## High-Risk Events ({len(high_risk)})\n")
    else:
        lines.append("## No high-risk events detected\n")

    for evt in sorted_events:
        risk_label = "HIGH" if evt["risk_score"] >= 50 else (
            "MEDIUM" if evt["risk_score"] >= 25 else "LOW"
        )
        lines.append(f"### [{risk_label}] {evt['event_name']} (score: {evt['risk_score']})")
        lines.append(f"- **Time:** {evt['timestamp']}")
        lines.append(f"- **Source:** {evt['event_source']}")
        lines.append(f"- **Region:** {evt['region']}")
        lines.append(f"- **Source IP:** {evt['source_ip']}")
        lines.append(f"- **Caller:** {evt['user_identity'].get('arn', 'N/A')}")

        if evt["attack_mapping"]:
            m = evt["attack_mapping"]
            lines.append(f"- **MITRE:** {m['technique']} - {m['name']} ({m['tactic']})")

        ip_cls = evt.get("ip_classification", {})
        if ip_cls:
            tags = []
            if ip_cls.get("is_private"):
                tags.append("Private/RFC1918")
            if ip_cls.get("is_aws"):
                tags.append("AWS-owned")
            if ip_cls.get("is_external"):
                tags.append("External")
            lines.append(f"- **IP Class:** {', '.join(tags)}")

        abuse = evt.get("abuseipdb")
        if abuse:
            lines.append(
                f"- **AbuseIPDB:** confidence={abuse['abuse_confidence_score']}%, "
                f"reports={abuse['total_reports']}, "
                f"country={abuse['country_code']}, isp={abuse['isp']}"
            )

        if evt["flags"]:
            lines.append("- **Flags:**")
            for flag in evt["flags"]:
                lines.append(f"  - {flag}")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Enrich CloudTrail/GuardDuty events offline."
    )
    parser.add_argument("input", help="Path to JSON file with CloudTrail events (array)")
    parser.add_argument(
        "--output",
        choices=["json", "markdown"],
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--aws-ranges",
        type=Path,
        default=None,
        help="Path to AWS ip-ranges.json (optional, downloaded from https://ip-ranges.amazonaws.com/ip-ranges.json)",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Execute containment (disable access keys). Without this flag, runs in dry-run mode.",
    )
    args = parser.parse_args()

    # Load events
    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Error: file not found: {input_path}", file=sys.stderr)
        sys.exit(1)

    with open(input_path) as fh:
        events = json.load(fh)

    if not isinstance(events, list):
        events = [events]

    # Load AWS ranges
    aws_ranges = load_aws_ip_ranges(args.aws_ranges)

    # AbuseIPDB key
    abuseipdb_key = os.environ.get("ABUSEIPDB_API_KEY")

    # Enrich
    enriched = []
    for event in events:
        # Skip comment-only entries
        if set(event.keys()) == {"_comment"}:
            continue
        enriched.append(enrich_event(event, aws_ranges, abuseipdb_key))

    # Output
    if args.output == "json":
        print(json.dumps(enriched, indent=2, default=str))
    else:
        print(format_markdown(enriched))

    # Containment actions (for CreateAccessKey events flagged as cross-user)
    containment_targets = []
    for evt in enriched:
        if "Access key created for different user" in " ".join(evt.get("flags", [])):
            containment_targets.append(evt)

    if containment_targets:
        print("\n## Containment Actions\n")
        for target in containment_targets:
            # Find the original event to get the access key ID
            for original in events:
                if original.get("eventName") == "CreateAccessKey" and original.get(
                    "eventTime"
                ) == target.get("timestamp"):
                    resp = original.get("responseElements", {})
                    ak = resp.get("accessKey", {})
                    key_id = ak.get("accessKeyId", "UNKNOWN")
                    username = ak.get("userName", "UNKNOWN")

                    if args.execute:
                        confirm = input(
                            f"Type 'DISABLE {key_id}' to confirm disabling this key: "
                        )
                        if confirm.strip() == f"DISABLE {key_id}":
                            result = disable_access_key(key_id, username, dry_run=False)
                        else:
                            result = f"[SKIPPED] Confirmation not matched for {key_id}"
                    else:
                        result = disable_access_key(key_id, username, dry_run=True)

                    print(result)
                    break


if __name__ == "__main__":
    main()
