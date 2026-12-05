from unittest.mock import patch, AsyncMock, MagicMock
import pathlib
import json

import pendulum
import pytest
import aiohttp
import aiosmtplib
import asyncio
from jinja2 import Environment, FileSystemLoader, select_autoescape

from includes.notifiers import (
    BaseNotifier,
    EmailNotifier,
    WebhookNotifier,
    SlackNotifier,
)
from includes.tasks.automations import get_report_period_window
from utils import TestRepo


@pytest.mark.parametrize(
    "metrics,expected",
    [
        (
            {
                "cvssV3_1": {"data": {"score": 8.8}, "provider": "mitre"},
                "cvssV4_0": {"data": {"score": 7.1}, "provider": "mitre"},
                "epss": {"data": {"score": 0.00223}, "provider": "first"},
            },
            {"cvss31": 8.8, "cvss40": 7.1, "epss": 0.00223},
        ),
        # A score of 0 is not the same as a missing score
        (
            {
                "cvssV3_1": {"data": {}, "provider": None},
                "cvssV4_0": {"data": {"score": 0.0}, "provider": "mitre"},
                "epss": {"data": {"score": 0.0}, "provider": "first"},
            },
            {"cvss31": None, "cvss40": 0.0, "epss": 0.0},
        ),
        (
            {
                "cvssV3_1": {"data": {"score": 8.8}, "provider": "mitre"},
                "cvssV4_0": {"data": {}, "provider": None},
                "epss": {"data": None, "provider": None},
            },
            {"cvss31": 8.8, "cvss40": None, "epss": None},
        ),
        # Metrics missing from the KB file
        ({}, {"cvss31": None, "cvss40": None, "epss": None}),
    ],
)
def test_prepare_payload_cve_scores(tmp_path, metrics, expected):
    kb_file = tmp_path / "CVE-2024-0001.json"
    kb_file.write_text(
        json.dumps(
            {
                "opencve": {
                    "description": {"data": "foobar"},
                    "metrics": metrics,
                    "changes": [],
                }
            }
        )
    )

    notif = BaseNotifier(
        semaphore=None,
        session=None,
        notification={
            "organization_name": "orga1",
            "project_name": "project1",
            "notification_name": "notification1",
            "project_subscriptions": ["foo"],
            "notification_conf": {},
        },
        changes=["change1"],
        changes_details={
            "change1": {
                "change_id": "change1",
                "change_path": kb_file.name,
                "cve_vendors": ["foo"],
                "cve_id": "CVE-2024-0001",
            }
        },
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", tmp_path):
        cve = notif.prepare_payload()["changes"][0]["cve"]

    assert {key: cve[key] for key in expected} == expected


def test_prepare_payload(tests_path, tmp_path_factory):
    notification = {
        "project_id": "0439aa01-62b3-465c-ba7b-bd07c961c778",
        "project_name": "orga1-project1",
        "organization_name": "orga1",
        "notification_name": "notification1",
        "notification_type": "webhook",
        "project_subscriptions": ["foo", "foo$PRODUCT$bar"],
        "notification_conf": {
            "types": ["references"],
            "extras": {
                "url": "https://localhost:5000",
                "headers": {"foo": "bar"},
            },
            "metrics": {"cvss31": "4"},
        },
    }

    change_details = {
        "114e2218-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "114e2218-49c5-43fe-bcd7-18a1adc17a25",
            "change_types": [
                "description",
                "title",
                "weaknesses",
                "references",
                "metrics",
            ],
            "change_path": "0001/CVE-2024-6962.v1.json",
            "cve_vendors": ["foo", "foo$PRODUCT$bar"],
            "cve_id": "CVE-2024-6962",
            "cve_metrics": {
                "kev": {"data": {}, "provider": None},
                "ssvc": {"data": {}, "provider": None},
                "cvssV2_0": {
                    "data": {"score": 9, "vector": "AV:N/AC:L/Au:S/C:C/I:C/A:C"},
                    "provider": "mitre",
                },
                "cvssV3_0": {
                    "data": {
                        "score": 8.8,
                        "vector": "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                    },
                    "provider": "mitre",
                },
                "cvssV3_1": {
                    "data": {
                        "score": 8.8,
                        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                    },
                    "provider": "mitre",
                },
                "cvssV4_0": {"data": {}, "provider": None},
                "threat_severity": {"data": None, "provider": None},
            },
        }
    }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    notif = BaseNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=["114e2218-49c5-43fe-bcd7-18a1adc17a25"],
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path):
        assert notif.prepare_payload() == {
            "organization": "orga1",
            "project": "orga1-project1",
            "notification": "notification1",
            "matched_subscriptions": {
                "human": [
                    "Bar",
                    "Foo",
                ],
                "raw": ["foo", "foo$PRODUCT$bar"],
            },
            "subscriptions": {
                "human": ["Bar", "Foo"],
                "raw": ["foo", "foo$PRODUCT$bar"],
            },
            "title": "1 change on Bar, Foo",
            "period": {
                "start": "2024-01-01T01:00:00+00:00",
                "end": "2024-01-01T01:59:59+00:00",
            },
            "changes": [
                {
                    "cve": {
                        "cve_id": "CVE-2024-6962",
                        "description": "A vulnerability classified as critical was found in Tenda O3 1.0.0.10. This vulnerability affects the function formQosSet. The manipulation of the argument remark/ipRange/upSpeed/downSpeed/enable leads to stack-based buffer overflow. The attack can be initiated remotely. The exploit has been disclosed to the public and may be used. The identifier of this vulnerability is VDB-272116. NOTE: The vendor was contacted early about this disclosure but did not respond in any way.",
                        "cvss31": 8.8,
                        "cvss40": None,
                        "epss": None,
                        "best_score": 8.8,
                        "best_label": "CVSS v3.1",
                        "subscriptions": {
                            "human": ["Bar", "Foo"],
                            "raw": ["foo", "foo$PRODUCT$bar"],
                        },
                    },
                    "events": [
                        {
                            "details": {
                                "new": "A vulnerability classified as critical was found in Tenda O3 1.0.0.10. This vulnerability affects the function formQosSet. The manipulation of the argument remark/ipRange/upSpeed/downSpeed/enable leads to stack-based buffer overflow. The attack can be initiated remotely. The exploit has been disclosed to the public and may be used. The identifier of this vulnerability is VDB-272116. NOTE: The vendor was contacted early about this disclosure but did not respond in any way.",
                                "old": None,
                            },
                            "type": "description",
                        },
                        {
                            "details": {
                                "new": "Tenda O3 formQosSet stack-based overflow",
                                "old": None,
                            },
                            "type": "title",
                        },
                        {
                            "details": {"added": ["CWE-121"], "removed": []},
                            "type": "weaknesses",
                        },
                        {
                            "details": {
                                "added": [
                                    "https://github.com/abcdefg-png/IoT-vulnerable/blob/main/Tenda/O3V2.0/formQosSet.md",
                                    "https://vuldb.com/?ctiid.272116",
                                    "https://vuldb.com/?id.272116",
                                    "https://vuldb.com/?submit.374583",
                                ],
                                "removed": [],
                            },
                            "type": "references",
                        },
                        {
                            "details": {
                                "added": {
                                    "cvssV2_0": {
                                        "score": 9,
                                        "vector": "AV:N/AC:L/Au:S/C:C/I:C/A:C",
                                    },
                                    "cvssV3_0": {
                                        "score": 8.8,
                                        "vector": "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                    },
                                    "cvssV3_1": {
                                        "score": 8.8,
                                        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                    },
                                },
                                "removed": {},
                                "updated": {},
                            },
                            "type": "metrics",
                        },
                    ],
                }
            ],
        }


def test_prepare_report_content_payload_uses_report_timezone():
    """Report notification period is formatted in period_timezone, not UTC."""

    report_content = {
        "report_id": "a786bd70-f3e0-4700-acbc-59bbcf4cbc2e",
        "report_day": "2026-05-13",
        "period_type": "daily",
        "period_timezone": "Europe/Paris",
        "cve_count": 1,
    }
    period_window = get_report_period_window(
        {
            "period_day": "2026-05-13",
            "period_type": "daily",
            "period_timezone": "Europe/Paris",
        }
    )
    notif = BaseNotifier(
        semaphore=None,
        session=None,
        notification={
            "organization_name": "milka",
            "project_name": "my-automations",
            "notification_name": "Webhook sur localhost5000",
            "notification_conf": {"extras": {}},
        },
        changes=[],
        changes_details={},
        period=period_window,
        report_content=report_content,
    )
    payload = notif.prepare_report_content_payload()
    assert payload["period"]["timezone"] == "Europe/Paris"
    assert payload["period"]["start"] == "2026-05-13T00:00:00+02:00"
    assert payload["period"]["end"] == "2026-05-13T23:59:59.999999+02:00"


def test_format_report_period_range_on_base_notifier():
    """Report period boundaries are formatted for all notifier types via BaseNotifier."""

    report = {
        "report_day": "2026-05-13",
        "period_type": "daily",
        "period_timezone": "Europe/Paris",
    }
    start, end, tz = BaseNotifier._format_report_period_range(report)
    assert tz == "Europe/Paris"
    assert start == "May 13, 2026 00:00:00"
    assert end == "May 13, 2026 23:59:59"


def test_slack_notifier_format_slack_blocks_report():
    """Report Slack messages must format period range without AttributeError."""
    report_content = {
        "report_id": "a786bd70-f3e0-4700-acbc-59bbcf4cbc2e",
        "report_day": "2026-05-13",
        "period_type": "daily",
        "period_timezone": "Europe/Paris",
        "cve_count": 3,
        "report_url": "https://app.opencve.io/cve/report/abc",
    }
    period_window = get_report_period_window(
        {
            "period_day": "2026-05-13",
            "period_type": "daily",
            "period_timezone": "Europe/Paris",
        }
    )
    notifier = SlackNotifier(
        semaphore=None,
        session=None,
        notification={
            "organization_name": "lido",
            "project_name": "security",
            "notification_name": "slack-reports",
            "notification_conf": {
                "extras": {"webhook_url": "https://hooks.slack.com/services/test"}
            },
        },
        changes=[],
        changes_details={},
        period=period_window,
        report_content=report_content,
    )

    messages = notifier.format_slack_blocks()

    assert len(messages) == 1
    section_blocks = [b for b in messages[0]["blocks"] if b["type"] == "section"]
    report_text = section_blocks[-1]["text"]["text"]
    assert (
        "*Covers:* May 13, 2026 00:00:00 → May 13, 2026 23:59:59 (Europe/Paris)"
        in report_text
    )
    assert "*Total CVEs:* 3" in report_text
    assert "<https://app.opencve.io/cve/report/abc|Open report>" in report_text


def test_email_notifier_get_report_template_context_period_range():
    """Email report templates receive formatted period start, end, and timezone."""

    report_content = {
        "report_day": "2026-05-13",
        "period_type": "daily",
        "period_timezone": "UTC",
        "cve_count": 1,
        "report_url": "https://app.opencve.io/cve/report/xyz",
    }
    period_window = get_report_period_window(
        {
            "period_day": "2026-05-13",
            "period_type": "daily",
            "period_timezone": "UTC",
        }
    )
    notifier = EmailNotifier(
        semaphore=None,
        session=None,
        notification={
            "organization_name": "org",
            "project_name": "proj",
            "notification_name": "email-reports",
            "notification_conf": {"extras": {"email": "user@example.com"}},
        },
        changes=[],
        changes_details={},
        period=period_window,
        report_content=report_content,
    )

    context = notifier.get_report_template_context()

    assert context["period_start"] == "May 13, 2026 00:00:00"
    assert context["period_end"] == "May 13, 2026 23:59:59"
    assert context["period_timezone"] == "UTC"
    assert context["cve_count"] == 1


def test_generate_email_previews(tests_path, tmp_path_factory):
    """
    This test generates email previews in HTML and TXT formats.
    It's not meant to assert anything, but to provide a visual representation
    of the email notification with different vulnerability severities.
    """
    notification = {
        "project_id": "0439aa01-62b3-465c-ba7b-bd07c961c778",
        "project_name": "orga1-project1",
        "organization_name": "orga1",
        "notification_name": "notification1",
        "notification_type": "email",
        "project_subscriptions": ["foo", "foo$PRODUCT$bar"],
        "notification_conf": {
            "types": ["references", "description"],
            "extras": {
                "email": "foo@bar.com",
            },
            "metrics": {"cvss31": "0"},  # accept all scores
        },
    }

    change_details = {
        # Critical
        "11111111-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "11111111-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "previews/CVE-CRITICAL.json",
            "change_types": ["description"],
            "cve_vendors": ["foo"],
            "cve_id": "CVE-CRITICAL",
            "cve_metrics": {},
        },
        "11111111-49c5-43fe-bcd7-18a1adc17a26": {
            "change_id": "11111111-49c5-43fe-bcd7-18a1adc17a26",
            "change_path": "previews/CVE-CRITICAL-2.json",
            "change_types": ["description"],
            "cve_vendors": ["foo"],
            "cve_id": "CVE-CRITICAL-2",
            "cve_metrics": {},
        },
        # High
        "22222222-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "22222222-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "previews/CVE-HIGH.json",
            "change_types": ["description"],
            "cve_vendors": ["foo"],
            "cve_id": "CVE-HIGH",
            "cve_metrics": {},
        },
        # Medium
        "33333333-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "33333333-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "previews/CVE-MEDIUM.json",
            "change_types": ["description"],
            "cve_vendors": ["foo"],
            "cve_id": "CVE-MEDIUM",
            "cve_metrics": {},
        },
        # Low
        "44444444-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "44444444-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "previews/CVE-LOW.json",
            "change_types": ["description"],
            "cve_vendors": ["foo"],
            "cve_id": "CVE-LOW",
            "cve_metrics": {},
        },
        # None
        "55555555-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "55555555-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "previews/CVE-NONE.json",
            "change_types": ["description"],
            "cve_vendors": ["foo"],
            "cve_id": "CVE-NONE",
            "cve_metrics": {},
        },
    }

    notif = EmailNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=list(change_details.keys()),
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    kb_path = pathlib.Path(__file__).parent / "data"
    with patch("includes.notifiers.KB_LOCAL_REPO", kb_path):
        context = notif.get_template_context()

    # Render templates
    env = Environment(
        loader=FileSystemLoader(
            pathlib.Path(__file__).parent.parent / "dags/templates"
        ),
        autoescape=select_autoescape(),
    )
    html_template = env.get_template("email_notification.html")
    html_content = html_template.render(context)

    txt_template = env.get_template("email_notification.txt")
    txt_content = txt_template.render(context)

    assert txt_content.count("Manage notification settings:") == 1
    assert txt_content.count("&copy;") == 1

    # Save previews
    previews_dir = pathlib.Path(__file__).parent / "previews"
    previews_dir.mkdir(exist_ok=True)

    html_file = previews_dir / "email_test.html"
    html_file.write_text(html_content)

    txt_file = previews_dir / "email_test.txt"
    txt_file.write_text(txt_content)

    print(f"\nEmail previews generated in: {previews_dir.resolve()}")


def test_email_notifier_template_context_created_by_and_unsubscribe_url(
    tests_path, tmp_path_factory
):
    """EmailNotifier get_template_context includes created_by_email and unsubscribe_url from extras."""
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "notification_type": "email",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "types": ["created"],
            "extras": {
                "email": "target@example.com",
                "created_by_email": "creator@example.com",
                "unsubscribe_token": "my-unsubscribe-token",
            },
            "metrics": {"cvss31": "0"},
        },
    }

    change_details = {
        "114e2218-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "114e2218-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "0001/CVE-2024-6962.v1.json",
            "change_types": ["created"],
            "cve_vendors": ["foo"],
            "cve_id": "CVE-2024-6962",
            "cve_metrics": {
                "cvssV3_1": {
                    "data": {"score": 8.8},
                    "provider": "mitre",
                }
            },
        }
    }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    notif = EmailNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=list(change_details.keys()),
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with (
        patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path),
        patch("includes.notifiers.conf") as mock_conf,
    ):
        mock_conf.get.return_value = "https://opencve.example.com"
        context = notif.get_template_context()

    assert context["created_by_email"] == "creator@example.com"
    assert context["unsubscribe_url"] == (
        "https://opencve.example.com/notifications/unsubscribe/my-unsubscribe-token"
    )

    env = Environment(
        loader=FileSystemLoader(
            pathlib.Path(__file__).parent.parent / "dags/templates"
        ),
        autoescape=select_autoescape(),
    )
    txt_content = env.get_template("email_notification.txt").render(context)
    assert txt_content.count("Manage notification settings:") == 1
    assert txt_content.count("Unsubscribe from this notification:") == 1
    assert "creator@example.com" in txt_content


# Tests for BaseNotifier utility methods


def test_humanize_subscription():
    assert BaseNotifier.humanize_subscription("foo") == "Foo"
    assert BaseNotifier.humanize_subscription("foo_bar") == "Foo Bar"
    assert BaseNotifier.humanize_subscription("foo$PRODUCT$bar") == "Bar"
    assert BaseNotifier.humanize_subscription("FOO_BAR") == "Foo Bar"
    assert BaseNotifier.humanize_subscription("foo_bar_baz") == "Foo Bar Baz"


def test_humanize_subscriptions():
    subscriptions = ["foo", "bar_baz", "test$PRODUCT$value"]
    result = BaseNotifier.humanize_subscriptions(subscriptions)
    assert result == ["Foo", "Bar Baz", "Value"]


def test_get_title():
    payload1 = {
        "changes": [{"cve": {"cve_id": "CVE-2024-0001"}}],
        "matched_subscriptions": {"human": ["Foo"]},
    }
    assert BaseNotifier.get_title(payload1) == "1 change on Foo"

    payload2 = {
        "changes": [
            {"cve": {"cve_id": "CVE-2024-0001"}},
            {"cve": {"cve_id": "CVE-2024-0002"}},
        ],
        "matched_subscriptions": {"human": ["Bar", "Foo"]},
    }
    assert BaseNotifier.get_title(payload2) == "2 changes on Bar, Foo"


def test_get_severity_str():
    assert BaseNotifier.get_severity_str(None) == "none"
    assert BaseNotifier.get_severity_str(0.0) == "none"  # 0.0 is falsy, treated as none
    assert BaseNotifier.get_severity_str(0.1) == "low"
    assert BaseNotifier.get_severity_str(3.9) == "low"
    assert BaseNotifier.get_severity_str(4.0) == "medium"
    assert BaseNotifier.get_severity_str(6.9) == "medium"
    assert BaseNotifier.get_severity_str(7.0) == "high"
    assert BaseNotifier.get_severity_str(8.9) == "high"
    assert BaseNotifier.get_severity_str(9.0) == "critical"
    assert BaseNotifier.get_severity_str(10.0) == "critical"
    assert BaseNotifier.get_severity_str(11.0) == "none"  # Invalid score


@pytest.mark.parametrize(
    "metrics,expected",
    [
        # v4.0 is preferred over every other version
        (
            {
                "cvssV4_0": {"data": {"score": 7.1}},
                "cvssV3_1": {"data": {"score": 5.0}},
                "cvssV3_0": {"data": {"score": 4.0}},
                "cvssV2_0": {"data": {"score": 3.0}},
            },
            (7.1, "CVSS v4.0"),
        ),
        # Empty v4.0 falls back to v3.1
        (
            {"cvssV4_0": {"data": {}}, "cvssV3_1": {"data": {"score": 8.8}}},
            (8.8, "CVSS v3.1"),
        ),
        ({"cvssV3_0": {"data": {"score": 6.5}}}, (6.5, "CVSS v3.0")),
        ({"cvssV2_0": {"data": {"score": 5}}}, (5.0, "CVSS v2.0")),
        # A real 0.0 score is kept, not treated as missing
        ({"cvssV4_0": {"data": {"score": 0.0}}}, (0.0, "CVSS v4.0")),
        # No score at all
        ({}, (None, None)),
        ({"cvssV4_0": {"data": None}, "cvssV3_1": {"data": {}}}, (None, None)),
    ],
)
def test_get_best_cvss(metrics, expected):
    assert BaseNotifier.get_best_cvss(metrics) == expected


# Tests for WebhookNotifier


def test_webhook_notifier_init():
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "notification_conf": {
            "extras": {
                "url": "https://example.com/webhook",
                "headers": {"Authorization": "Bearer token"},
            }
        },
    }

    notifier = WebhookNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=[],
        changes_details={},
        period={"start": "2024-01-01", "end": "2024-01-02"},
    )

    assert notifier.url == "https://example.com/webhook"
    assert notifier.headers == {"Authorization": "Bearer token"}


@pytest.mark.asyncio
async def test_webhook_notifier_send_success(tests_path, tmp_path_factory):
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {
                "url": "https://example.com/webhook",
                "headers": {"Authorization": "Bearer token"},
            }
        },
    }

    change_details = {
        "114e2218-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "114e2218-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "0001/CVE-2024-6962.v1.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-2024-6962",
            "cve_metrics": {},
        }
    }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    semaphore = asyncio.Semaphore(10)
    session = MagicMock()
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.text = AsyncMock(return_value="ok")
    mock_response.headers = {"Content-Type": "application/json"}
    mock_cm = AsyncMock()
    mock_cm.__aenter__.return_value = mock_response
    session.post.return_value = mock_cm

    notifier = WebhookNotifier(
        semaphore=semaphore,
        session=session,
        notification=notification,
        changes=["114e2218-49c5-43fe-bcd7-18a1adc17a25"],
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path):
        result = await notifier.execute()

    assert result["status"] == "success"
    assert result["details"]["status_code"] == 200
    assert result["details"]["response_url"] == "https://example.com/webhook"
    session.post.assert_called_once()
    call_kwargs = session.post.call_args
    assert call_kwargs[0][0] == "https://example.com/webhook"
    assert "json" in call_kwargs[1]
    assert call_kwargs[1]["headers"] == {"Authorization": "Bearer token"}


@pytest.mark.asyncio
async def test_webhook_notifier_send_connection_error(tests_path, tmp_path_factory):
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {
                "url": "https://example.com/webhook",
                "headers": {},
            }
        },
    }

    change_details = {
        "114e2218-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "114e2218-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "0001/CVE-2024-6962.v1.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-2024-6962",
            "cve_metrics": {},
        }
    }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    semaphore = asyncio.Semaphore(10)
    session = MagicMock()

    connection_key = MagicMock()
    os_error = OSError("Connection refused")
    os_error.errno = 61
    session.post.side_effect = aiohttp.ClientConnectorError(
        connection_key, os_error=os_error
    )

    notifier = WebhookNotifier(
        semaphore=semaphore,
        session=session,
        notification=notification,
        changes=["114e2218-49c5-43fe-bcd7-18a1adc17a25"],
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path):
        result = await notifier.execute()

    assert result["status"] == "failed"
    assert "Cannot connect to host" in result["details"]["summary"]


@pytest.mark.asyncio
async def test_webhook_notifier_send_timeout_error(tests_path, tmp_path_factory):
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {
                "url": "https://example.com/webhook",
                "headers": {},
            }
        },
    }

    change_details = {
        "114e2218-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "114e2218-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "0001/CVE-2024-6962.v1.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-2024-6962",
            "cve_metrics": {},
        }
    }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    semaphore = asyncio.Semaphore(10)
    session = MagicMock()
    session.post.side_effect = asyncio.TimeoutError()

    notifier = WebhookNotifier(
        semaphore=semaphore,
        session=session,
        notification=notification,
        changes=["114e2218-49c5-43fe-bcd7-18a1adc17a25"],
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path):
        result = await notifier.execute()

    assert result["status"] == "failed"
    assert result["details"]["summary"] == "Request timed out"


def _email_notifier():
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "notification_conf": {"extras": {"email": "user@example.com"}},
    }
    return EmailNotifier(
        semaphore=asyncio.Semaphore(1),
        session=None,
        notification=notification,
        changes=[],
        changes_details={},
        period={"start": "2024-01-01", "end": "2024-01-02"},
    )


@pytest.mark.asyncio
async def test_email_notifier_send_success():
    """A successful send returns delivered and passes the message to the SMTP client."""
    notifier = _email_notifier()
    message = MagicMock()

    with (
        patch.object(
            notifier,
            "get_template_context",
            return_value={"project": "test-project", "title": "1 change"},
        ),
        patch(
            "includes.notifiers.get_smtp_message",
            new=AsyncMock(return_value=message),
        ),
        patch(
            "includes.notifiers.get_smtp_conf",
            return_value={"hostname": "smtp.example.com", "port": 587},
        ),
        patch(
            "includes.notifiers.aiosmtplib.send",
            new=AsyncMock(return_value=({}, "250 OK")),
        ) as send,
    ):
        result = await notifier.send()

    assert result["status"] == "success"
    assert result["details"]["status"] == "delivered"
    assert result["details"]["response_body"] == "250 OK"
    send.assert_awaited_once()
    assert send.await_args.args[0] is message
    assert send.await_args.kwargs["hostname"] == "smtp.example.com"


@pytest.mark.asyncio
async def test_email_notifier_send_smtp_exception():
    """An SMTPException is reported as a failed notification."""
    notifier = _email_notifier()

    with (
        patch.object(
            notifier,
            "get_template_context",
            return_value={"project": "test-project", "title": "1 change"},
        ),
        patch(
            "includes.notifiers.get_smtp_message",
            new=AsyncMock(return_value=MagicMock()),
        ),
        patch(
            "includes.notifiers.get_smtp_conf",
            return_value={"hostname": "smtp.example.com"},
        ),
        patch(
            "includes.notifiers.aiosmtplib.send",
            new=AsyncMock(side_effect=aiosmtplib.SMTPException("mailbox unavailable")),
        ),
    ):
        result = await notifier.send()

    assert result["status"] == "failed"
    assert "mailbox unavailable" in result["details"]["summary"]


# Tests for SlackNotifier


def test_slack_notifier_init():
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "notification_conf": {
            "extras": {
                "webhook_url": "https://hooks.slack.com/webhook",
            }
        },
    }

    notifier = SlackNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=[],
        changes_details={},
        period={"start": "2024-01-01", "end": "2024-01-02"},
    )

    assert notifier.webhook_url == "https://hooks.slack.com/webhook"


def test_slack_notifier_format_slack_blocks(tests_path, tmp_path_factory):
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {
                "webhook_url": "https://hooks.slack.com/webhook",
            }
        },
    }

    change_details = {
        "114e2218-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "114e2218-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "0001/CVE-2024-6962.v1.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-2024-6962",
            "cve_metrics": {},
        }
    }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    notifier = SlackNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=["114e2218-49c5-43fe-bcd7-18a1adc17a25"],
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path):
        messages = notifier.format_slack_blocks()

    assert isinstance(messages, list)
    assert len(messages) > 0
    assert "blocks" in messages[0]
    assert len(messages[0]["blocks"]) > 0

    # Check first block contains title
    first_block = messages[0]["blocks"][0]
    assert first_block["type"] == "section"
    assert "test-org" in first_block["text"]["text"]
    assert "test-project" in first_block["text"]["text"]


def test_slack_notifier_format_slack_blocks_uses_web_base_url(
    tests_path, tmp_path_factory
):
    """CVE links in Slack blocks use the configured web_base_url."""
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {
                "webhook_url": "https://hooks.slack.com/webhook",
            }
        },
    }

    change_details = {
        "114e2218-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "114e2218-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "0001/CVE-2024-6962.v1.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-2024-6962",
            "cve_metrics": {},
        }
    }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    notifier = SlackNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=["114e2218-49c5-43fe-bcd7-18a1adc17a25"],
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with (
        patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path),
        patch("includes.notifiers.conf") as mock_conf,
    ):
        mock_conf.get.return_value = "https://opencve.example.com"
        messages = notifier.format_slack_blocks()

    block_texts = [
        block["text"]["text"]
        for message in messages
        for block in message["blocks"]
        if block.get("type") == "section" and "text" in block
    ]
    combined = "\n".join(block_texts)
    assert "*<https://opencve.example.com/cve/CVE-2024-6962|CVE-2024-6962>*" in combined
    assert "app.opencve.io" not in combined


def test_slack_notifier_format_slack_blocks_multiple_severities(
    tests_path, tmp_path_factory
):
    """Test that Slack blocks properly group CVEs by severity"""
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {
                "webhook_url": "https://hooks.slack.com/webhook",
            }
        },
    }

    # Create multiple changes with different severities
    change_details = {
        "critical": {
            "change_id": "critical",
            "change_path": "previews/CVE-CRITICAL.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-CRITICAL",
            "cve_metrics": {},
        },
        "high": {
            "change_id": "high",
            "change_path": "previews/CVE-HIGH.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-HIGH",
            "cve_metrics": {},
        },
        "low": {
            "change_id": "low",
            "change_path": "previews/CVE-LOW.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-LOW",
            "cve_metrics": {},
        },
    }

    kb_path = pathlib.Path(__file__).parent / "data"

    notifier = SlackNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=list(change_details.keys()),
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", kb_path):
        messages = notifier.format_slack_blocks()

    assert isinstance(messages, list)
    assert len(messages) > 0

    # Check that blocks contain severity sections
    blocks_text = " ".join(
        block.get("text", {}).get("text", "")
        for message in messages
        for block in message.get("blocks", [])
        if block.get("type") == "section"
    )

    # Should contain severity indicators
    assert "CRITICAL" in blocks_text or "HIGH" in blocks_text or "LOW" in blocks_text


@pytest.mark.asyncio
async def test_slack_notifier_send_success(tests_path, tmp_path_factory):
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {
                "webhook_url": "https://hooks.slack.com/webhook",
            }
        },
    }

    change_details = {
        "114e2218-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "114e2218-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "0001/CVE-2024-6962.v1.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-2024-6962",
            "cve_metrics": {},
        }
    }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    semaphore = asyncio.Semaphore(10)
    session = AsyncMock()
    mock_response = AsyncMock()
    mock_response.status = 200
    mock_response.text = AsyncMock(return_value="ok")
    session.post.return_value.__aenter__.return_value = mock_response

    notifier = SlackNotifier(
        semaphore=semaphore,
        session=session,
        notification=notification,
        changes=["114e2218-49c5-43fe-bcd7-18a1adc17a25"],
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path):
        await notifier.execute()

    session.post.assert_called()
    call_kwargs = session.post.call_args
    assert call_kwargs[0][0] == "https://hooks.slack.com/webhook"
    assert call_kwargs[1]["headers"] == {"Content-Type": "application/json"}
    assert "json" in call_kwargs[1]


@pytest.mark.asyncio
async def test_slack_notifier_send_error(tests_path, tmp_path_factory):
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {
                "webhook_url": "https://hooks.slack.com/webhook",
            }
        },
    }

    change_details = {
        "114e2218-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "114e2218-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "0001/CVE-2024-6962.v1.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-2024-6962",
            "cve_metrics": {},
        }
    }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    semaphore = asyncio.Semaphore(10)
    session = AsyncMock()
    mock_response = AsyncMock()
    mock_response.status = 400
    mock_response.text = AsyncMock(return_value="invalid_payload")
    session.post.return_value.__aenter__.return_value = mock_response

    notifier = SlackNotifier(
        semaphore=semaphore,
        session=session,
        notification=notification,
        changes=["114e2218-49c5-43fe-bcd7-18a1adc17a25"],
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path):
        await notifier.execute()

    # Should still complete without raising
    session.post.assert_called()


@pytest.mark.asyncio
async def test_slack_notifier_send_exception(tests_path, tmp_path_factory):
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {
                "webhook_url": "https://hooks.slack.com/webhook",
            }
        },
    }

    change_details = {
        "114e2218-49c5-43fe-bcd7-18a1adc17a25": {
            "change_id": "114e2218-49c5-43fe-bcd7-18a1adc17a25",
            "change_path": "0001/CVE-2024-6962.v1.json",
            "cve_vendors": ["foo"],
            "cve_id": "CVE-2024-6962",
            "cve_metrics": {},
        }
    }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    semaphore = asyncio.Semaphore(10)
    session = AsyncMock()
    session.post.side_effect = Exception("Network error")

    notifier = SlackNotifier(
        semaphore=semaphore,
        session=session,
        notification=notification,
        changes=["114e2218-49c5-43fe-bcd7-18a1adc17a25"],
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path):
        await notifier.execute()

    # Should complete without raising despite the exception
    session.post.assert_called()


def test_slack_notifier_format_slack_blocks_max_blocks(tests_path, tmp_path_factory):
    """Test that Slack blocks are split when exceeding MAX_BLOCKS"""
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {
                "webhook_url": "https://hooks.slack.com/webhook",
            }
        },
    }

    # Create many changes to exceed MAX_BLOCKS
    change_details = {}
    for i in range(30):  # Should create enough blocks to exceed MAX_BLOCKS=50
        change_id = f"change_{i}"
        change_details[change_id] = {
            "change_id": change_id,
            "change_path": "0001/CVE-2024-6962.v1.json",
            "cve_vendors": ["foo"],
            "cve_id": f"CVE-2024-{i:04d}",
            "cve_metrics": {},
        }

    repo = TestRepo("changes", tests_path, tmp_path_factory)
    repo.commit(["0001/CVE-2024-6962.v1.json"], hour=1, minute=00)

    notifier = SlackNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=list(change_details.keys()),
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", repo.repo_path):
        messages = notifier.format_slack_blocks()

    assert isinstance(messages, list)
    # Each message should have at most MAX_BLOCKS blocks
    for message in messages:
        assert len(message["blocks"]) <= SlackNotifier.MAX_BLOCKS


def _write_kb_cve(kb_path, cve_id, metrics):
    path = kb_path / f"{cve_id}.json"
    path.write_text(
        json.dumps(
            {
                "cve": cve_id,
                "opencve": {
                    "description": {"data": f"Description of {cve_id}"},
                    "metrics": metrics,
                    "changes": [
                        {
                            "id": cve_id,
                            "data": [{"type": "metrics", "details": {}}],
                        }
                    ],
                },
            }
        )
    )
    return {
        "change_id": cve_id,
        "change_path": path.name,
        "cve_vendors": ["foo"],
        "cve_id": cve_id,
        "cve_metrics": {},
    }


def test_slack_notifier_uses_best_available_cvss(tmp_path):
    """
    CVEs scored only in CVSS v4.0 are grouped by their v4.0 severity,
    CVEs without any CVSS score are shown as UNSCORED, and the webhook
    payload keeps the original `cvss31` value.
    """
    change_details = {
        "v4": _write_kb_cve(
            tmp_path,
            "CVE-2026-0001",
            {"cvssV4_0": {"data": {"score": 7.1}}, "cvssV3_1": {"data": {}}},
        ),
        "unscored": _write_kb_cve(
            tmp_path,
            "CVE-2026-0002",
            {"cvssV4_0": {"data": {}}, "cvssV3_1": {"data": {}}},
        ),
        "zero": _write_kb_cve(
            tmp_path, "CVE-2026-0003", {"cvssV3_1": {"data": {"score": 0.0}}}
        ),
    }
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "project_subscriptions": ["foo"],
        "notification_conf": {
            "extras": {"webhook_url": "https://hooks.slack.com/webhook"}
        },
    }
    notifier = SlackNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=list(change_details.keys()),
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", tmp_path):
        payload = notifier.prepare_payload()
        messages = notifier.format_slack_blocks()

    # Webhook payload: cvss31 unchanged, best score added
    cves = {c["cve"]["cve_id"]: c["cve"] for c in payload["changes"]}
    assert cves["CVE-2026-0001"]["cvss31"] is None
    assert cves["CVE-2026-0001"]["best_score"] == 7.1
    assert cves["CVE-2026-0001"]["best_label"] == "CVSS v4.0"
    assert cves["CVE-2026-0002"]["best_score"] is None
    assert cves["CVE-2026-0002"]["best_label"] is None
    assert cves["CVE-2026-0003"]["cvss31"] == 0.0
    assert cves["CVE-2026-0003"]["best_score"] == 0.0

    texts = [
        block["text"]["text"]
        for message in messages
        for block in message["blocks"]
        if block.get("type") == "section"
    ]
    headings = [t for t in texts if "CVE(s)" in t]
    assert headings == [
        "🟠 *HIGH Severity* — 1 CVE(s)",
        "⚪️ *NONE Severity* — 1 CVE(s)",
        "❔ *UNSCORED* — 1 CVE(s)",
    ]

    def cve_text(cve_id):
        return next(t for t in texts if f"|{cve_id}>" in t)

    assert "*CVSS v4.0:* 7.1 |" in cve_text("CVE-2026-0001")
    assert "*CVSS:* N/A |" in cve_text("CVE-2026-0002")
    assert "*CVSS v3.1:* 0.0 |" in cve_text("CVE-2026-0003")


def test_email_notifier_uses_best_available_cvss(tmp_path):
    """
    CVEs scored only in CVSS v4.0 are grouped by their v4.0 severity and
    shown with their CVSS version, CVEs without any CVSS score are grouped
    as "Unscored", and a real 0.0 score stays in the "None" group.
    """
    change_details = {
        "v4": _write_kb_cve(
            tmp_path,
            "CVE-2026-0001",
            {"cvssV4_0": {"data": {"score": 7.1}}, "cvssV3_1": {"data": {}}},
        ),
        "unscored": _write_kb_cve(
            tmp_path,
            "CVE-2026-0002",
            {"cvssV4_0": {"data": {}}, "cvssV3_1": {"data": {}}},
        ),
        "zero": _write_kb_cve(
            tmp_path, "CVE-2026-0003", {"cvssV3_1": {"data": {"score": 0.0}}}
        ),
    }
    notification = {
        "project_name": "test-project",
        "organization_name": "test-org",
        "notification_name": "test-notif",
        "notification_type": "email",
        "project_subscriptions": ["foo"],
        "notification_conf": {"extras": {"email": "target@example.com"}},
    }
    notifier = EmailNotifier(
        semaphore=None,
        session=None,
        notification=notification,
        changes=list(change_details.keys()),
        changes_details=change_details,
        period={
            "start": pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC"),
            "end": pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC").subtract(seconds=1),
        },
    )

    with patch("includes.notifiers.KB_LOCAL_REPO", tmp_path), patch(
        "includes.notifiers.conf"
    ) as mock_conf:
        mock_conf.get.return_value = "https://opencve.example.com"
        context = notifier.get_template_context()

    vulns = context["vulnerabilities"]
    assert [v["cve_id"] for v in vulns["high"]] == ["CVE-2026-0001"]
    assert vulns["high"][0]["best_score"] == 7.1
    assert vulns["high"][0]["best_label"] == "CVSS v4.0"
    assert [v["cve_id"] for v in vulns["unscored"]] == ["CVE-2026-0002"]
    assert [v["cve_id"] for v in vulns["none"]] == ["CVE-2026-0003"]
    assert not vulns["critical"] and not vulns["medium"] and not vulns["low"]

    env = Environment(
        loader=FileSystemLoader(
            pathlib.Path(__file__).parent.parent / "dags/templates"
        ),
        autoescape=select_autoescape(),
    )
    html = env.get_template("email_notification.html").render(context)
    txt = env.get_template("email_notification.txt").render(context)

    assert "7.1 (CVSS v4.0)" in html
    assert "0.0 (CVSS v3.1)" in html
    assert "No CVSS score" in html
    assert "Unscored Vulnerability (1)" in html
    assert "None Severity Vulnerability (1)" in html
    assert "Unknown Severity" not in html
    assert "No CVSS v3.1" not in html
    assert "None" not in html

    assert "- CVE-2026-0001 (7.1 CVSS v4.0)" in txt
    assert "- CVE-2026-0002 (No CVSS score)" in txt
    assert "- CVE-2026-0003 (0.0 CVSS v3.1)" in txt
    assert "Unscored Vulnerability (1)" in txt
    assert "None Severity Vulnerability (1)" in txt
    assert "No CVSS v3.1" not in txt
