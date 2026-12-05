import io
import json
import logging
import uuid
import pathlib
import zipfile
import xml.etree.ElementTree as ET
from unittest.mock import patch, mock_open, MagicMock

from email.mime.multipart import MIMEMultipart
import openai
import pytest
import pendulum

from utils import TestRepo
from includes.utils import (
    divide_list,
    group_changes_by_vendor,
    format_change_details,
    merge_project_subscriptions,
    list_changes_by_project,
    group_automations_by_project,
    minify_change_events,
    format_epss_score,
    get_dates_from_context,
    list_commits,
    get_smtp_conf,
    get_smtp_message,
    call_llm,
    read_cve_from_kb,
    build_scores_distribution,
    build_user_content_for_llm,
    get_xml_text,
    parse_weaknesses,
    extract_weaknesses_xml,
    download_weaknesses_zip,
)


logger = logging.getLogger(__name__)


def test_divide_list():
    assert divide_list(["a", "b", "c", "d"], 5) == [["a"], ["b"], ["c"], ["d"]]
    assert divide_list(["a", "b", "c", "d"], 4) == [["a"], ["b"], ["c"], ["d"]]
    assert divide_list(["a", "b", "c", "d"], 3) == [["a", "b"], ["c"], ["d"]]
    assert divide_list(["a", "b", "c", "d"], 2) == [["a", "b"], ["c", "d"]]
    assert divide_list(["a", "b", "c", "d"], 1) == [["a", "b", "c", "d"]]


def test_group_changes_by_vendor():
    records = [
        ("change1", [], "", ["vendor1", "product1"], "", {}),
        ("change2", [], "", ["vendor2", "product2"], "", {}),
        ("change3", [], "", ["vendor3", "product3"], "", {}),
        ("change4", [], "", ["vendor1", "product2"], "", {}),
    ]

    assert group_changes_by_vendor(records) == {
        "vendor1": ["change1", "change4"],
        "vendor2": ["change2"],
        "vendor3": ["change3"],
        "product1": ["change1"],
        "product2": ["change2", "change4"],
        "product3": ["change3"],
    }


def test_group_changes_by_vendor_stringifies_uuid():
    """psycopg3 returns uuid.UUID; Redis JSON requires strings."""
    change_id = uuid.UUID("11111111-1111-1111-1111-111111111111")
    records = [(change_id, [], "", ["vendor1"], "", {})]
    assert group_changes_by_vendor(records) == {"vendor1": [str(change_id)]}


def test_format_change_details():
    """Test format_change_details with 9-field tuples including cve_created_at, title, description."""
    created_at = pendulum.datetime(2024, 3, 15, 10, 0, tz="UTC")
    records = [
        (
            "change1",
            ["type1"],
            "2024/CVE-2024-0001.json",
            ["vendor1"],
            "CVE-2024-0001",
            {"cvssV3_1": {}},
            created_at,
            "Title for CVE-2024-0001",
            "Description for CVE-2024-0001",
        ),
        (
            "change2",
            ["type2"],
            "2024/CVE-2024-0002.json",
            ["vendor2"],
            "CVE-2024-0002",
            {"cvssV4_0": {}},
            None,
            None,
            None,
        ),
    ]
    assert format_change_details(records) == {
        "change1": {
            "change_id": "change1",
            "change_types": ["type1"],
            "change_path": "2024/CVE-2024-0001.json",
            "cve_vendors": ["vendor1"],
            "cve_id": "CVE-2024-0001",
            "cve_metrics": {"cvssV3_1": {}},
            "cve_created_at": created_at.isoformat(),
            "cve_title": "Title for CVE-2024-0001",
            "cve_description": "Description for CVE-2024-0001",
        },
        "change2": {
            "change_id": "change2",
            "change_types": ["type2"],
            "change_path": "2024/CVE-2024-0002.json",
            "cve_vendors": ["vendor2"],
            "cve_id": "CVE-2024-0002",
            "cve_metrics": {"cvssV4_0": {}},
            "cve_created_at": None,
            "cve_title": None,
            "cve_description": None,
        },
    }


def test_merge_project_subscriptions():
    records = [
        ("project1", {"vendors": [], "products": ["product1"]}),
        ("project2", {"vendors": ["vendor1"], "products": []}),
        ("project3", {"vendors": ["vendor1"], "products": ["product1"]}),
        (
            "project4",
            {"vendors": ["vendor1", "vendor2"], "products": ["product1", "product2"]},
        ),
    ]
    assert merge_project_subscriptions(records) == {
        "project1": ["product1"],
        "project2": ["vendor1"],
        "project3": ["vendor1", "product1"],
        "project4": ["vendor1", "vendor2", "product1", "product2"],
    }


def test_list_changes_by_project():
    changes = {
        "vendor1": ["change1"],
        "vendor2": ["change1", "change2"],
        "vendor3": ["change3"],
    }
    subscriptions = {
        "project1": [],
        "project2": ["vendor1"],
        "project3": ["vendor2"],
        "project4": ["vendor1", "vendor2"],
        "project5": ["vendor1", "vendor2", "vendor3"],
    }
    assert sorted(list_changes_by_project(changes, subscriptions)) == sorted(
        {
            "project2": ["change1"],
            "project3": ["change1", "change2"],
            "project4": ["change1", "change2"],
            "project5": ["change1", "change2", "change3"],
        }
    )


def test_get_dates_from_context():
    context = {
        "data_interval_start": pendulum.parse("2024-01-01T10:00:00"),
        "data_interval_end": pendulum.parse("2024-01-01T11:00:00"),
    }
    assert get_dates_from_context(context) == (
        pendulum.parse("2024-01-01T10:00:00"),
        pendulum.parse("2024-01-01T10:59:59"),
    )


def test_get_dates_from_context_airflow3_point_interval():
    run_at = pendulum.parse("2024-01-01T22:00:00")
    context = {
        "data_interval_start": run_at,
        "data_interval_end": run_at,
    }
    assert get_dates_from_context(context) == (
        pendulum.parse("2024-01-01T21:00:00"),
        pendulum.parse("2024-01-01T21:59:59"),
    )


def test_list_commits(tests_path, tmp_path_factory):
    repo = TestRepo("example", tests_path, tmp_path_factory)
    commit_a = repo.commit(["a/"], hour=1, minute=00)
    commit_b = repo.commit(["b/"], hour=2, minute=00)
    commit_c = repo.commit(["c/"], hour=2, minute=30)

    with patch("includes.utils.KB_LOCAL_REPO", repo.repo_path):
        # No commit between 12:00 and 12:59:59
        assert (
            list_commits(
                logger,
                pendulum.datetime(2024, 1, 1, 12, tz="UTC"),
                pendulum.datetime(2024, 1, 1, 13, tz="UTC"),
            )
            == []
        )

        # One commit between 01:00 and 01:59:59
        assert list_commits(
            logger,
            pendulum.datetime(2024, 1, 1, 1, tz="UTC"),
            pendulum.datetime(2024, 1, 1, 2, tz="UTC"),
        ) == [commit_a]

        # Airflow 3 cron trigger: start == end == run time (02:00) means 01:00–01:59
        assert list_commits(
            logger,
            pendulum.datetime(2024, 1, 1, 2, tz="UTC"),
            pendulum.datetime(2024, 1, 1, 2, tz="UTC"),
        ) == [commit_a]

        # Two commits between 02:00 and 02:59:59
        assert list_commits(
            logger,
            pendulum.datetime(2024, 1, 1, 2, tz="UTC"),
            pendulum.datetime(2024, 1, 1, 3, tz="UTC"),
        ) == [commit_b, commit_c]

        # Three commits between 10:00 and 02:59:59
        assert list_commits(
            logger,
            pendulum.datetime(2024, 1, 1, 1, tz="UTC"),
            pendulum.datetime(2024, 1, 1, 3, tz="UTC"),
        ) == [commit_a, commit_b, commit_c]


def test_get_smtp_conf(override_confs):
    override_confs(
        "opencve",
        {
            "notification_smtp_host": "smtp.example.com",
            "notification_smtp_mail_from": "john@example.com",
            "notification_smtp_port": "587",
            "notification_smtp_use_tls": "True",
            "notification_smtp_validate_certs": "True",
            "notification_smtp_timeout": "30",
            "notification_smtp_user": "user",
            "notification_smtp_password": "password",
            "notification_smtp_start_tls": "True",
        },
    )

    # All available settings
    assert get_smtp_conf() == {
        "hostname": "smtp.example.com",
        "port": 587,
        "use_tls": True,
        "validate_certs": True,
        "timeout": 30,
        "username": "user",
        "password": "password",
        "start_tls": True,
    }

    # Remove optional settings (user, password, start_tls)
    override_confs(
        "opencve",
        {
            "notification_smtp_host": "smtp.example.com",
            "notification_smtp_mail_from": "john@example.com",
            "notification_smtp_port": "587",
            "notification_smtp_use_tls": "True",
            "notification_smtp_validate_certs": "True",
            "notification_smtp_timeout": "30",
            "notification_smtp_user": "",
            "notification_smtp_password": "",
            "notification_smtp_start_tls": "",
        },
    )
    assert get_smtp_conf() == {
        "hostname": "smtp.example.com",
        "port": 587,
        "use_tls": True,
        "validate_certs": True,
        "timeout": 30,
    }


@pytest.mark.asyncio
async def test_get_smtp_message(override_conf):
    override_conf("opencve", "notification_smtp_mail_from", "from@example.com")
    message = await get_smtp_message(
        email_to="to@example.com",
        subject="Test Subject",
        template="email_test",
        context={"web_url": "https://app.opencve.io"},
    )
    assert isinstance(message, MIMEMultipart)
    assert "From: from@example.com" in message.as_string()
    assert "To: to@example.com" in message.as_string()
    assert "Subject: Test Subject" in message.as_string()


@patch("includes.utils.openai.OpenAI")
def test_call_llm_success(mock_openai_client):
    """Test successful LLM API call"""
    mock_client_instance = mock_openai_client.return_value
    mock_response = MagicMock()
    mock_response.choices = [MagicMock()]
    mock_response.choices[0].message.content = "This is a test response from the LLM"
    mock_client_instance.chat.completions.create.return_value = mock_response

    logger = logging.getLogger(__name__)

    result = call_llm(
        api_key="test-api-key",
        api_url="https://api.test.com",
        model="Mistral-7B-Instruct-v0.3",
        messages=[{"role": "user", "content": "Test message"}],
        logger=logger,
    )

    assert result == "This is a test response from the LLM"
    mock_openai_client.assert_called_once_with(
        api_key="test-api-key", base_url="https://api.test.com"
    )
    mock_client_instance.chat.completions.create.assert_called_once_with(
        model="Mistral-7B-Instruct-v0.3",
        messages=[{"role": "user", "content": "Test message"}],
    )


@patch("includes.utils.time.sleep")
@patch("includes.utils.openai.OpenAI")
def test_call_llm_rate_limit_error(mock_openai_client, mock_sleep):
    """Test LLM API call with rate limit error"""
    mock_client_instance = mock_openai_client.return_value
    mock_response = MagicMock()
    mock_response.status_code = 429
    mock_response.headers = {"x-request-id": "test-request-id"}
    mock_response.request = MagicMock()
    mock_client_instance.chat.completions.create.side_effect = openai.RateLimitError(
        "Rate limit exceeded", response=mock_response, body=None
    )

    result = call_llm(
        api_key="test-api-key",
        api_url="https://api.test.com",
        model="Mistral-7B-Instruct-v0.3",
        messages=[{"role": "user", "content": "Test message"}],
        logger=logging.getLogger(__name__),
    )

    assert result is None
    mock_openai_client.assert_called_once_with(
        api_key="test-api-key", base_url="https://api.test.com"
    )


@patch("includes.utils.time.sleep")
@patch("includes.utils.openai.OpenAI")
def test_call_llm_api_error(mock_openai_client, mock_sleep):
    """Test LLM API call with API error"""
    mock_client_instance = mock_openai_client.return_value
    mock_response = MagicMock()
    mock_response.status_code = 500
    mock_response.headers = {"x-request-id": "test-request-id"}
    mock_response.request = MagicMock()
    mock_client_instance.chat.completions.create.side_effect = openai.APIStatusError(
        "API Error occurred", response=mock_response, body=None
    )

    result = call_llm(
        api_key="test-api-key",
        api_url="https://api.test.com",
        model="Mistral-7B-Instruct-v0.3",
        messages=[{"role": "user", "content": "Test message"}],
        logger=logging.getLogger(__name__),
    )

    assert result is None
    mock_openai_client.assert_called_once_with(
        api_key="test-api-key", base_url="https://api.test.com"
    )


@patch("includes.utils.time.sleep")
@patch("includes.utils.openai.OpenAI")
def test_call_llm_unexpected_error(mock_openai_client, mock_sleep):
    """Test LLM API call with unexpected error"""
    mock_client_instance = mock_openai_client.return_value
    mock_client_instance.chat.completions.create.side_effect = Exception(
        "Unexpected error"
    )

    result = call_llm(
        api_key="test-api-key",
        api_url="https://api.test.com",
        model="Mistral-7B-Instruct-v0.3",
        messages=[{"role": "user", "content": "Test message"}],
        logger=logging.getLogger(__name__),
    )

    assert result is None
    mock_openai_client.assert_called_once_with(
        api_key="test-api-key", base_url="https://api.test.com"
    )


@patch("includes.utils.time.sleep")
@patch("includes.utils.openai.OpenAI")
def test_call_llm_retry_success_after_failure(mock_openai_client, mock_sleep):
    """Test LLM API call with retry mechanism (succeeds after initial failure)"""
    mock_client_instance = mock_openai_client.return_value
    mock_response = MagicMock()
    mock_response.choices = [MagicMock()]
    mock_response.choices[0].message.content = "Success after retry"

    # First call fails, second succeeds
    mock_response_error = MagicMock()
    mock_response_error.status_code = 429
    mock_response_error.headers = {"x-request-id": "test-request-id"}
    mock_response_error.request = MagicMock()
    mock_client_instance.chat.completions.create.side_effect = [
        openai.RateLimitError(
            "Rate limit exceeded", response=mock_response_error, body=None
        ),
        mock_response,  # Second call succeeds
    ]

    logger = logging.getLogger(__name__)

    result = call_llm(
        api_key="test-api-key",
        api_url="https://api.test.com",
        model="Mistral-7B-Instruct-v0.3",
        messages=[{"role": "user", "content": "Test message"}],
        logger=logger,
    )

    # Check result is as expected
    assert result == "Success after retry"

    # Check retry was attempted (sleep called once before retry)
    mock_sleep.assert_called_once_with(5)

    # Check create was called twice (initial + retry)
    assert mock_client_instance.chat.completions.create.call_count == 2


@patch("includes.utils.time.sleep")
@patch("includes.utils.openai.OpenAI")
def test_call_llm_retry_all_attempts_fail(mock_openai_client, mock_sleep):
    """Test LLM API call with retry mechanism - all attempts fail"""
    mock_client_instance = mock_openai_client.return_value
    mock_response_error = MagicMock()
    mock_response_error.status_code = 500
    mock_response_error.headers = {"x-request-id": "test-request-id"}
    mock_response_error.request = MagicMock()
    # All 3 attempts fail
    mock_client_instance.chat.completions.create.side_effect = openai.APIStatusError(
        "API Error occurred", response=mock_response_error, body=None
    )

    logger = logging.getLogger(__name__)

    result = call_llm(
        api_key="test-api-key",
        api_url="https://api.test.com",
        model="Mistral-7B-Instruct-v0.3",
        messages=[{"role": "user", "content": "Test message"}],
        logger=logger,
    )

    # Check result is as expected
    assert result is None

    # Check sleep was called 2 times (before 2nd and 3rd attempts)
    assert mock_sleep.call_count == 2

    # Check create was called 3 times (max retries)
    assert mock_client_instance.chat.completions.create.call_count == 3


def test_read_cve_from_kb_success(tests_path, tmp_path_factory):
    """Test successful CVE data building for LLM"""
    repo = TestRepo("llm", tests_path, tmp_path_factory)
    repo.commit(["2025/CVE-2025-1000.json"], hour=1, minute=00)

    with patch("includes.utils.KB_LOCAL_REPO", repo.repo_path):
        result = read_cve_from_kb("CVE-2025-1000")

    assert result == {
        "cve_id": "CVE-2025-1000",
        "created": "2025-05-05T20:55:46.335000+00:00",
        "title": "IBM Db2 denial of service",
        "description": "IBM Db2 for Linux, UNIX and Windows (includes DB2 Connect Server) 11.5.0 through 11.5.9 and 12.1.0 through 12.1.1 \n\ncould allow an authenticated user to cause a denial of service when connecting to a z/OS database due to improper handling of automatic client rerouting.",
        "vendors": ["ibm", "ibm$PRODUCT$db2"],
        "weaknesses": ["CWE-770"],
        "metrics": {
            "cvssV3_1": {
                "score": 5.3,
                "vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:H",
            },
            "epss": {"score": 0.00062},
            "ssvc": {
                "options": {
                    "Automatable": "no",
                    "Exploitation": "none",
                    "Technical Impact": "partial",
                },
                "version": "2.0.3",
            },
        },
    }


def test_read_cve_from_kb_with_missing_fields(tests_path, tmp_path_factory):
    """Test CVE data building for LLM with missing optional fields"""
    repo = TestRepo("llm", tests_path, tmp_path_factory)
    repo.commit(["2025/CVE-2025-9999.json"], hour=1, minute=00)

    # Mock the KB_LOCAL_REPO path to point to our test data
    with patch("includes.utils.KB_LOCAL_REPO", repo.repo_path):
        result = read_cve_from_kb("CVE-2025-9999")

    # Expected result
    expected = {
        "cve_id": "CVE-2025-9999",
        "created": "2025-01-15T10:30:00Z",
        "title": "Test CVE",
        "description": "Test description",
        "vendors": [],
        "weaknesses": [],
        "metrics": {},
    }

    assert result == expected


def test_build_scores_distribution():
    """Test build_scores_distribution with various score ranges"""
    scores = [
        {"score": "9.5", "count": 2},  # Critical
        {"score": "10.0", "count": 1},  # Critical
        {"score": "8.7", "count": 3},  # High
        {"score": "7.0", "count": 1},  # High
        {"score": "5.5", "count": 4},  # Medium
        {"score": "4.0", "count": 2},  # Medium
        {"score": "2.1", "count": 5},  # Low
        {"score": "0.1", "count": 1},  # Low
        {"score": "0.0", "count": 2},  # Unknown
        {"score": "null", "count": 3},  # Unknown
    ]

    result = build_scores_distribution(scores)
    expected = [
        "Critical: 3",
        "High: 4",
        "Medium: 6",
        "Low: 6",
        "Unknown: 5",
    ]
    assert result == expected


def test_build_scores_distribution_edge_cases():
    """Test build_scores_distribution with edge cases and invalid values"""
    scores = [
        {"score": "9.0", "count": 1},  # Critical
        {"score": "8.9", "count": 1},  # High
        {"score": "6.9", "count": 1},  # Medium
        {"score": "3.9", "count": 1},  # Low
        {"score": "invalid", "count": 2},  # Unknown
        {"score": "", "count": 1},  # Unknown
        {"score": "null", "count": 3},  # Unknown
    ]

    result = build_scores_distribution(scores)
    expected = [
        "Critical: 1",
        "High: 1",
        "Medium: 1",
        "Low: 1",
        "Unknown: 6",
    ]
    assert result == expected


def test_build_scores_distribution_empty():
    """Test build_scores_distribution with empty input"""
    result = build_scores_distribution([])
    expected = [
        "Critical: 0",
        "High: 0",
        "Medium: 0",
        "Low: 0",
        "Unknown: 0",
    ]
    assert result == expected


@patch("includes.utils.read_cve_from_kb")
def test_build_user_content_for_llm_basic(mock_read_cve):
    """Test build_user_content_for_llm with basic CVE data"""
    mock_read_cve.return_value = {
        "cve_id": "CVE-2024-0001",
        "created": "2024-01-01T10:00:00Z",
        "title": "Test CVE Title",
        "description": "Test CVE description",
        "vendors": ["vendor1", "vendor2$PRODUCT$product1"],
        "weaknesses": ["CWE-79", "CWE-89"],
        "metrics": {
            "cvssV3_1": {"score": 8.5},
            "epss": {"score": 0.05},
            "kev": True,
        },
    }

    report_cves = ["CVE-2024-0001"]
    report_cves_count = 1
    report_cves_score_distribution = [{"score": "8.5", "count": 1}]

    result = build_user_content_for_llm(
        report_cves, report_cves_count, report_cves_score_distribution
    )

    # Verify key components are present
    assert "=== Statistics ===" in result
    assert "Total CVEs: 1" in result
    assert (
        "CVSS Severity Distribution: Critical: 0, High: 1, Medium: 0, Low: 0, Unknown: 0"
        in result
    )
    assert "=== CVE #1 ===" in result
    assert "CVE-ID: CVE-2024-0001" in result
    assert "Created: 2024-01-01T10:00:00Z" in result
    assert "Title: Test CVE Title" in result
    assert "Vendors: vendor1, vendor2 (product1)" in result
    assert "Weaknesses: CWE-79, CWE-89" in result
    assert "Metrics: CVSS 8.5, EPSS 5%, KEV True" in result
    assert "Description: Test CVE description" in result

    mock_read_cve.assert_called_once_with("CVE-2024-0001")


@patch("includes.utils.read_cve_from_kb")
def test_build_user_content_for_llm_missing_fields(mock_read_cve):
    """Test build_user_content_for_llm with missing optional fields"""
    mock_read_cve.return_value = {
        "cve_id": "CVE-2024-0002",
        "created": "2024-01-02T10:00:00Z",
        "title": None,  # Missing title
        "description": "Test description",
        "vendors": [],  # Empty vendors
        "weaknesses": [],  # Empty weaknesses
        "metrics": {},  # Empty metrics
    }

    report_cves = ["CVE-2024-0002"]
    report_cves_count = 1
    report_cves_score_distribution = []

    result = build_user_content_for_llm(
        report_cves, report_cves_count, report_cves_score_distribution
    )

    assert "Title: [No title provided]" in result
    assert "Vendors: None listed" in result
    assert "Weaknesses: None listed" in result
    assert "Metrics: None available" in result


@patch("includes.utils.read_cve_from_kb")
def test_build_user_content_for_llm_many_vendors(mock_read_cve):
    """Test build_user_content_for_llm with many vendors (truncation)"""
    # Create 20 vendors to test truncation at 15
    vendors = [f"vendor{i}" for i in range(20)]

    mock_read_cve.return_value = {
        "cve_id": "CVE-2024-0003",
        "created": "2024-01-03T10:00:00Z",
        "title": "Test CVE",
        "description": "Test description",
        "vendors": vendors,
        "weaknesses": ["CWE-79"],
        "metrics": {"cvssV3_1": {"score": 5.0}},
    }

    report_cves = ["CVE-2024-0003"]
    report_cves_count = 1
    report_cves_score_distribution = [{"score": "5.0", "count": 1}]

    result = build_user_content_for_llm(
        report_cves, report_cves_count, report_cves_score_distribution
    )

    # Should show first 15 vendors plus truncation message
    assert "vendor0, vendor1" in result
    assert "vendor14" in result
    assert "... (and 5 more)" in result


@patch("includes.utils.read_cve_from_kb")
def test_build_user_content_for_llm_multiple_cves(mock_read_cve):
    """Test build_user_content_for_llm with multiple CVEs"""

    def mock_cve_data(cve_id):
        return {
            "cve_id": cve_id,
            "created": "2024-01-01T10:00:00Z",
            "title": f"Title for {cve_id}",
            "description": f"Description for {cve_id}",
            "vendors": ["vendor1"],
            "weaknesses": ["CWE-79"],
            "metrics": {"cvssV3_1": {"score": 7.5}},
        }

    mock_read_cve.side_effect = lambda cve_id: mock_cve_data(cve_id)

    report_cves = ["CVE-2024-0001", "CVE-2024-0002"]
    report_cves_count = 2
    report_cves_score_distribution = [{"score": "7.5", "count": 2}]

    result = build_user_content_for_llm(
        report_cves, report_cves_count, report_cves_score_distribution
    )

    assert "Total CVEs: 2" in result
    assert "=== CVE #1 ===" in result
    assert "=== CVE #2 ===" in result
    assert "CVE-ID: CVE-2024-0001" in result
    assert "CVE-ID: CVE-2024-0002" in result

    # Verify both CVEs were read
    assert mock_read_cve.call_count == 2


@patch("includes.utils.read_cve_from_kb")
def test_build_user_content_for_llm_epss_formatting(mock_read_cve):
    """Test build_user_content_for_llm with different EPSS score formats"""
    mock_read_cve.return_value = {
        "cve_id": "CVE-2024-0004",
        "created": "2024-01-04T10:00:00Z",
        "title": "Test CVE",
        "description": "Test description",
        "vendors": ["vendor1"],
        "weaknesses": ["CWE-79"],
        "metrics": {
            "cvssV3_1": {"score": 6.0},
            "epss": {"score": 0.001},  # Should format as "< 1%"
        },
    }

    report_cves = ["CVE-2024-0004"]
    report_cves_count = 1
    report_cves_score_distribution = [{"score": "6.0", "count": 1}]

    result = build_user_content_for_llm(
        report_cves, report_cves_count, report_cves_score_distribution
    )

    assert "EPSS < 1%" in result


def test_group_automations_by_project():
    """Test grouping automations by project with subscription enrichment."""
    schedule_time = pendulum.parse("09:00:00").time()
    records = [
        (
            "project-1",
            "proj-name-1",
            "org-1",
            "auto-1",
            "my-alert",
            "alert",
            "daily",
            "UTC",
            schedule_time,
            None,
            {"triggers": [], "conditions": {}, "actions": []},
        ),
        (
            "project-1",
            "proj-name-1",
            "org-1",
            "auto-2",
            "my-report",
            "report",
            "weekly",
            "Europe/Paris",
            schedule_time,
            "monday",
            {"triggers": [], "conditions": {}, "actions": []},
        ),
    ]
    subscriptions = {"project-1": ["vendor1", "vendor1$PRODUCT$prod1"]}
    result = group_automations_by_project(records, subscriptions)
    assert len(result) == 1
    assert len(result["project-1"]) == 2
    assert result["project-1"][0]["automation_id"] == "auto-1"
    assert result["project-1"][0]["trigger_type"] == "alert"
    assert result["project-1"][0]["project_subscriptions"] == [
        "vendor1",
        "vendor1$PRODUCT$prod1",
    ]
    assert result["project-1"][1]["automation_id"] == "auto-2"
    assert result["project-1"][1]["frequency"] == "weekly"
    assert result["project-1"][1]["schedule_weekday"] == "monday"
    assert result["project-1"][1]["schedule_time"] == "09:00"


def test_group_automations_by_project_no_subscriptions():
    """Test grouping automations when project has no subscriptions."""
    records = [
        (
            "project-1",
            "proj-name-1",
            "org-1",
            "auto-1",
            "my-alert",
            "alert",
            "daily",
            "UTC",
            None,
            None,
            {"triggers": []},
        ),
    ]
    result = group_automations_by_project(records, {})
    assert result["project-1"][0]["project_subscriptions"] == []


def test_group_automations_by_project_stringifies_uuid():
    """psycopg3 returns uuid.UUID; Redis JSON requires string keys."""
    project_id = uuid.UUID("23714e97-b6ec-4e43-980c-3303d95ec7fa")
    automation_id = uuid.UUID("11111111-1111-1111-1111-111111111111")
    records = [
        (
            project_id,
            "proj",
            "org",
            automation_id,
            "alert",
            "alert",
            "hourly",
            "UTC",
            None,
            None,
            {},
        )
    ]
    subscriptions = {str(project_id): ["vendor1"]}
    result = group_automations_by_project(records, subscriptions)
    assert list(result) == [str(project_id)]
    assert result[str(project_id)][0]["project_id"] == str(project_id)
    assert result[str(project_id)][0]["automation_id"] == str(automation_id)
    assert result[str(project_id)][0]["project_subscriptions"] == ["vendor1"]


def test_minify_change_events():
    """Test transformation of KB change events list into a compact payload."""
    events = [
        {"type": "description", "details": {"old": None, "new": "New desc"}},
        {"type": "metrics", "details": {"added": {"cvssV3_1": {"score": 8.0}}}},
    ]
    result = minify_change_events(events)
    assert result == {
        "description": {"old": None, "new": "New desc"},
        "metrics": {"added": {"cvssV3_1": {"score": 8.0}}},
    }


def test_minify_change_events_empty():
    """Test minify_change_events with None and empty list."""
    assert minify_change_events(None) == {}
    assert minify_change_events([]) == {}


def test_minify_change_events_skips_missing_type():
    """Test minify_change_events skips events without a type key."""
    events = [{"details": "no type"}, {"type": "title", "details": {"old": "a"}}]
    result = minify_change_events(events)
    assert result == {"title": {"old": "a"}}


def test_get_xml_text_none():
    """Test get_xml_text returns empty string when element is missing."""
    assert get_xml_text(None) == ""


def test_get_xml_text_nested():
    """Test get_xml_text concatenates nested text content."""
    element = ET.fromstring("<root><child>Hello</child> <child>world</child></root>")
    assert get_xml_text(element) == "Hello world"


def test_parse_weaknesses(tests_path):
    """Test parse_weaknesses extracts weakness entries from MITRE XML."""
    xml_content = (tests_path / "data" / "weaknesses" / "cwec_sample.xml").read_bytes()
    weaknesses = parse_weaknesses(xml_content)

    assert len(weaknesses) == 2
    assert weaknesses[0] == {
        "id": "79",
        "name": "Cross-site Scripting",
        "description": "Test XSS description",
    }
    assert weaknesses[1] == {
        "id": "89",
        "name": "SQL Injection",
        "description": "Test SQLi description",
    }


def test_parse_weaknesses_supports_schema_7(tests_path):
    """Test parse_weaknesses continues to support the previous MITRE schema."""
    xml_content = (tests_path / "data" / "weaknesses" / "cwec_sample.xml").read_bytes()
    xml_content = xml_content.replace(b"cwe-8", b"cwe-7")

    weaknesses = parse_weaknesses(xml_content)

    assert len(weaknesses) == 2
    assert weaknesses[0]["name"] == "Cross-site Scripting"


def test_parse_weaknesses_ignores_non_weakness(tests_path):
    """Test parse_weaknesses ignores Category elements."""
    xml_content = (tests_path / "data" / "weaknesses" / "cwec_sample.xml").read_bytes()
    weaknesses = parse_weaknesses(xml_content)

    assert all(weakness["id"] in {"79", "89"} for weakness in weaknesses)


def test_extract_weaknesses_xml(tests_path):
    """Test extract_weaknesses_xml reads XML content from a ZIP archive."""
    xml_content = (tests_path / "data" / "weaknesses" / "cwec_sample.xml").read_bytes()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("cwec_sample.xml", xml_content)

    extracted = extract_weaknesses_xml(buffer.getvalue())
    assert extracted == xml_content


def test_extract_weaknesses_xml_no_xml_raises():
    """Test extract_weaknesses_xml raises when ZIP has no XML file."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("readme.txt", "no xml here")

    with pytest.raises(RuntimeError, match="No XML file found"):
        extract_weaknesses_xml(buffer.getvalue())


def test_download_weaknesses_zip():
    """Test download_weaknesses_zip returns response content."""
    mock_response = MagicMock()
    mock_response.content = b"zip-content"
    mock_response.raise_for_status = MagicMock()

    with patch("includes.utils.requests.get", return_value=mock_response) as mock_get:
        content = download_weaknesses_zip("https://example.com/weaknesses.zip")

    assert content == b"zip-content"
    mock_get.assert_called_once_with("https://example.com/weaknesses.zip", timeout=60)


def test_format_epss_score():
    """Test EPSS score formatting for various ranges."""
    assert format_epss_score(0) == "0%"
    assert format_epss_score(0.005) == "< 1%"
    assert format_epss_score(0.05) == "5%"
    assert format_epss_score(0.956) == "96%"
    assert format_epss_score(1.0) == "100%"
    assert format_epss_score("invalid") == "N/A"
    assert format_epss_score(None) == "N/A"
