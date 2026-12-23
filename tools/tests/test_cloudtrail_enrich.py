"""Tests for cloudtrail_enrich.py enrichment logic."""

import json
import sys
from pathlib import Path

import pytest

# Add tools/ to path so we can import the module
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cloudtrail_enrich import (
    classify_ip,
    enrich_event,
    extract_username_from_arn,
    format_markdown,
    is_private_ip,
)


# ---------------------------------------------------------------------------
# IP classification tests
# ---------------------------------------------------------------------------
class TestIsPrivateIp:
    def test_rfc1918_class_a(self):
        assert is_private_ip("10.0.0.1") is True

    def test_rfc1918_class_b(self):
        assert is_private_ip("172.16.0.1") is True

    def test_rfc1918_class_c(self):
        assert is_private_ip("192.168.1.1") is True

    def test_loopback(self):
        assert is_private_ip("127.0.0.1") is True

    def test_public_ip(self):
        assert is_private_ip("203.0.113.50") is False

    def test_invalid_ip(self):
        assert is_private_ip("not-an-ip") is False

    def test_aws_internal_string(self):
        # "AWS Internal" means the call originated within AWS infrastructure
        assert is_private_ip("AWS Internal") is True


class TestClassifyIp:
    def test_private_ip(self):
        result = classify_ip("10.0.0.1", [])
        assert result["is_private"] is True
        assert result["is_external"] is False

    def test_external_ip_no_ranges(self):
        result = classify_ip("203.0.113.50", [])
        assert result["is_private"] is False
        assert result["is_aws"] is False
        assert result["is_external"] is True

    def test_invalid_ip(self):
        result = classify_ip("not-an-ip", [])
        assert result["is_external"] is True


# ---------------------------------------------------------------------------
# ARN parsing tests
# ---------------------------------------------------------------------------
class TestExtractUsernameFromArn:
    def test_iam_user(self):
        arn = "arn:aws:iam::123456789012:user/admin-user"
        assert extract_username_from_arn(arn) == "admin-user"

    def test_assumed_role(self):
        arn = "arn:aws:sts::123456789012:assumed-role/provisioning-role/session-1"
        assert extract_username_from_arn(arn) == "provisioning-role"

    def test_no_match(self):
        arn = "arn:aws:iam::123456789012:root"
        assert extract_username_from_arn(arn) == arn


# ---------------------------------------------------------------------------
# Event enrichment tests
# ---------------------------------------------------------------------------
def _make_event(event_name, **overrides):
    """Factory for minimal CloudTrail event dicts."""
    base = {
        "eventTime": "2024-12-08T10:00:00Z",
        "eventName": event_name,
        "eventSource": "iam.amazonaws.com",
        "awsRegion": "eu-west-2",
        "sourceIPAddress": "203.0.113.50",
        "userIdentity": {
            "type": "IAMUser",
            "arn": "arn:aws:iam::123456789012:user/test-user",
            "accountId": "123456789012",
        },
    }
    base.update(overrides)
    return base


class TestEnrichEvent:
    def test_attack_mapping_present(self):
        event = _make_event("CreateAccessKey")
        result = enrich_event(event, [])
        assert result["attack_mapping"] is not None
        assert result["attack_mapping"]["technique"] == "T1098.001"

    def test_attack_mapping_absent(self):
        event = _make_event("DescribeInstances")
        result = enrich_event(event, [])
        assert result["attack_mapping"] is None

    def test_cross_user_key_creation_flagged(self):
        event = _make_event(
            "CreateAccessKey",
            requestParameters={"userName": "backdoor-svc"},
        )
        result = enrich_event(event, [])
        assert result["risk_score"] >= 50
        flags_text = " ".join(result["flags"])
        assert "different user" in flags_text

    def test_self_service_key_not_flagged(self):
        event = _make_event(
            "CreateAccessKey",
            requestParameters={"userName": "test-user"},
        )
        result = enrich_event(event, [])
        flags_text = " ".join(result["flags"])
        assert "different user" not in flags_text

    def test_console_no_mfa_flagged(self):
        event = _make_event(
            "ConsoleLogin",
            eventSource="signin.amazonaws.com",
            responseElements={"ConsoleLogin": "Success"},
            additionalEventData={"MFAUsed": "No"},
        )
        result = enrich_event(event, [])
        assert "Console login without MFA" in result["flags"]

    def test_console_with_mfa_not_flagged(self):
        event = _make_event(
            "ConsoleLogin",
            eventSource="signin.amazonaws.com",
            responseElements={"ConsoleLogin": "Success"},
            additionalEventData={"MFAUsed": "Yes"},
        )
        result = enrich_event(event, [])
        assert "Console login without MFA" not in result["flags"]

    def test_failed_login_not_flagged_no_mfa(self):
        event = _make_event(
            "ConsoleLogin",
            eventSource="signin.amazonaws.com",
            responseElements={"ConsoleLogin": "Failure"},
            additionalEventData={"MFAUsed": "No"},
        )
        result = enrich_event(event, [])
        assert "Console login without MFA" not in result["flags"]

    def test_external_ip_flagged(self):
        event = _make_event("CreateUser")
        result = enrich_event(event, [])
        assert "External source IP" in result["flags"]

    def test_private_ip_not_flagged_external(self):
        event = _make_event("CreateUser", sourceIPAddress="10.0.0.5")
        result = enrich_event(event, [])
        assert "External source IP" not in result["flags"]

    def test_sensitive_event_flagged(self):
        event = _make_event("StopLogging")
        result = enrich_event(event, [])
        assert "Sensitive API call" in result["flags"]

    def test_risk_score_capped_at_100(self):
        # Stack every possible flag
        event = _make_event(
            "CreateAccessKey",
            requestParameters={"userName": "backdoor-svc"},
        )
        result = enrich_event(event, [])
        assert result["risk_score"] <= 100


# ---------------------------------------------------------------------------
# Markdown output tests
# ---------------------------------------------------------------------------
class TestFormatMarkdown:
    def test_header_present(self):
        events = [enrich_event(_make_event("ConsoleLogin"), [])]
        md = format_markdown(events)
        assert "# CloudTrail Enrichment Report" in md

    def test_event_count(self):
        events = [
            enrich_event(_make_event("ConsoleLogin"), []),
            enrich_event(_make_event("CreateUser"), []),
        ]
        md = format_markdown(events)
        assert "Events analysed: 2" in md

    def test_sorted_by_risk(self):
        low = enrich_event(_make_event("DescribeInstances"), [])
        high = enrich_event(
            _make_event(
                "CreateAccessKey",
                requestParameters={"userName": "backdoor-svc"},
            ),
            [],
        )
        md = format_markdown([low, high])
        # High risk event should appear first in output
        create_pos = md.find("CreateAccessKey")
        describe_pos = md.find("DescribeInstances")
        assert create_pos < describe_pos


# ---------------------------------------------------------------------------
# Integration test with sample events
# ---------------------------------------------------------------------------
class TestSampleEvents:
    @pytest.fixture
    def sample_dir(self):
        return Path(__file__).resolve().parent.parent / "sample_events"

    def test_create_accesskey_samples(self, sample_dir):
        path = sample_dir / "ct_create_accesskey.json"
        if not path.exists():
            pytest.skip("Sample events not found")
        with open(path) as fh:
            events = json.load(fh)
        enriched = [enrich_event(e, []) for e in events if "_comment" not in e or len(e) > 1]
        # Filter out comment-only entries
        enriched = [e for e in enriched if e["event_name"]]
        assert len(enriched) >= 2

        # First event should be cross-user (TP)
        tp = enriched[0]
        assert tp["risk_score"] >= 50

    def test_console_login_samples(self, sample_dir):
        path = sample_dir / "ct_console_login.json"
        if not path.exists():
            pytest.skip("Sample events not found")
        with open(path) as fh:
            events = json.load(fh)
        enriched = [enrich_event(e, []) for e in events if "_comment" not in e or len(e) > 1]
        enriched = [e for e in enriched if e["event_name"]]

        # Find the no-MFA successful login
        no_mfa = [e for e in enriched if "Console login without MFA" in e["flags"]]
        assert len(no_mfa) == 1
        assert no_mfa[0]["source_ip"] == "203.0.113.99"
