import asyncio
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pendulum

from includes.tasks.automations import (
    ALL_CHUNKS_INDEX,
    _cvss_score_to_severity,
    _all_matching_subscriptions,
    _execute_automation_actions,
    _resolve_action_chunks,
    build_alert_work_items,
    build_cves_table_data,
    build_impact_summary_from_cves_table,
    build_notifications_cache,
    build_trackers_cache,
    chunk_actions,
    execute_actions_async,
    filter_changes_for_automation,
    get_accumulation_period_bucket,
    get_due_period_bucket,
    get_report_period_window,
    is_configuration_too_deep,
    list_alert_action_chunk_indices,
    MAX_AUTOMATION_CONFIGURATION_DEPTH,
    skip_too_deep_automations,
    use_alert_action_task_mapping,
)


def _nested_configuration(depth):
    value = 1
    for _ in range(depth):
        value = {"children": value}
    return value


def test_is_configuration_too_deep():
    """Only configurations nested beyond the limit are flagged."""
    assert not is_configuration_too_deep(None)
    assert not is_configuration_too_deep(
        {"conditions": {"operator": "OR", "children": []}, "actions": []}
    )
    assert not is_configuration_too_deep(
        _nested_configuration(MAX_AUTOMATION_CONFIGURATION_DEPTH)
    )
    assert is_configuration_too_deep(
        _nested_configuration(MAX_AUTOMATION_CONFIGURATION_DEPTH + 1)
    )
    assert is_configuration_too_deep(_nested_configuration(5000))


def test_skip_too_deep_automations():
    """Deep configurations are dropped so one tenant cannot fail the shared task."""
    ok = ("p1", "proj", "org", "a1", "ok", "alert", None, None, None, None, {})
    deep = ("p2", "proj", "org", "a2", "deep", "alert", None, None, None, None)
    deep += (_nested_configuration(5000),)
    assert skip_too_deep_automations([ok, deep], conf_index=10) == [ok]


def test_cvss_score_to_severity_critical():
    """Scores 9.0-10.0 are Critical."""
    assert _cvss_score_to_severity(9.0) == "Critical"
    assert _cvss_score_to_severity(10.0) == "Critical"


def test_cvss_score_to_severity_high():
    """Scores 7.0-8.9 are High."""
    assert _cvss_score_to_severity(7.0) == "High"
    assert _cvss_score_to_severity(8.9) == "High"


def test_cvss_score_to_severity_medium():
    """Scores 4.0-6.9 are Medium."""
    assert _cvss_score_to_severity(4.0) == "Medium"
    assert _cvss_score_to_severity(6.9) == "Medium"


def test_cvss_score_to_severity_low():
    """Scores below 4.0 are Low."""
    assert _cvss_score_to_severity(3.9) == "Low"
    assert _cvss_score_to_severity(0.1) == "Low"


def test_cvss_score_to_severity_none():
    """None score returns None."""
    assert _cvss_score_to_severity(None) is None


def test_all_matching_subscriptions():
    """Returns matching vendor/product labels from subscriptions."""
    automation = {"project_subscriptions": ["foo", "foo$PRODUCT$bar"]}
    cve_vendors = ["foo", "foo$PRODUCT$bar", "other"]
    result = _all_matching_subscriptions(automation, cve_vendors)
    assert "foo" in result
    assert "bar" in result


def test_all_matching_subscriptions_no_overlap():
    """Falls back to vendor labels from CVE when no subscription matches."""
    automation = {"project_subscriptions": ["unrelated"]}
    cve_vendors = ["vendor_a", "vendor_b$PRODUCT$prod_b"]
    result = _all_matching_subscriptions(automation, cve_vendors)
    assert "vendor_a" in result
    assert "prod_b" in result


def test_all_matching_subscriptions_empty():
    """Returns empty list when both inputs are empty."""
    result = _all_matching_subscriptions({"project_subscriptions": []}, [])
    assert result == []


def test_build_cves_table_data():
    """Builds CVE table rows from changes details."""
    automation = {"project_subscriptions": ["foo"]}
    item_changes_details = {
        "change-1": {
            "cve_id": "CVE-2024-0001",
            "cve_metrics": {
                "cvssV3_1": {"data": {"score": 8.8}},
                "epss": {"data": {"score": 0.5}},
                "kev": {"data": {"dateAdded": "2024-01-01"}},
            },
            "cve_vendors": ["foo", "foo$PRODUCT$bar"],
        },
    }
    result = build_cves_table_data(automation, item_changes_details)
    assert len(result) == 1
    row = result[0]
    assert row["cve_id"] == "CVE-2024-0001"
    assert row["cvss_31"] == 8.8
    assert row["epss"] == 0.5
    assert row["kev"] is True
    assert "foo" in row["matched_vendors_or_products"]


def test_build_cves_table_data_deduplicates():
    """Multiple changes for the same CVE produce a single row."""
    automation = {"project_subscriptions": []}
    item_changes_details = {
        "c1": {"cve_id": "CVE-2024-0001", "cve_metrics": {}, "cve_vendors": []},
        "c2": {"cve_id": "CVE-2024-0001", "cve_metrics": {}, "cve_vendors": []},
    }
    result = build_cves_table_data(automation, item_changes_details)
    assert len(result) == 1


def test_build_impact_summary_from_cves_table():
    """Builds impact summary with distribution, highest, average, etc."""
    cves_table = [
        {
            "cve_id": "CVE-2024-0001",
            "cvss_31": 9.5,
            "cvss_30": None,
            "cvss_20": None,
            "cvss_40": None,
            "epss": 0.8,
            "kev": True,
            "matched_vendors_or_products": ["vendor1"],
        },
        {
            "cve_id": "CVE-2024-0002",
            "cvss_31": 5.0,
            "cvss_30": None,
            "cvss_20": None,
            "cvss_40": None,
            "epss": 0.1,
            "kev": False,
            "matched_vendors_or_products": ["vendor1"],
        },
    ]
    result = build_impact_summary_from_cves_table(cves_table)
    assert result["cves_count"] == 2
    assert result["highest_cvss"] == 9.5
    assert result["cvss_distribution"]["Critical"] == 1
    assert result["cvss_distribution"]["Medium"] == 1
    assert result["kev_count"] == 1
    assert result["kev_percent"] == 50
    assert len(result["top_vendors_products"]) == 1
    assert result["top_vendors_products"][0]["name"] == "vendor1"
    assert result["top_vendors_products"][0]["count"] == 2


def test_build_impact_summary_from_cves_table_empty():
    """Returns None when input is empty."""
    assert build_impact_summary_from_cves_table([]) is None
    assert build_impact_summary_from_cves_table(None) is None


def test_get_accumulation_period_bucket_daily():
    """Daily accumulation bucket uses the local date."""
    automation = {"frequency": "daily", "schedule_timezone": "UTC"}
    context = {"data_interval_end": pendulum.datetime(2024, 6, 15, 10, 0, tz="UTC")}
    bucket = get_accumulation_period_bucket(automation, context)
    assert bucket["period_day"] == "2024-06-15"
    assert bucket["period_type"] == "daily"
    assert bucket["period_timezone"] == "UTC"


def test_get_accumulation_period_bucket_weekly_friday():
    """Weekly accumulation anchors to the rolling week start (schedule weekday)."""
    automation = {
        "frequency": "weekly",
        "schedule_timezone": "UTC",
        "schedule_weekday": "friday",
    }
    # Thursday May 28, 2026 is in the week starting Friday May 22
    context = {"data_interval_end": pendulum.datetime(2026, 5, 28, 10, 0, tz="UTC")}
    bucket = get_accumulation_period_bucket(automation, context)
    assert bucket["period_type"] == "weekly"
    assert bucket["period_day"] == "2026-05-22"


def test_get_accumulation_period_bucket_timezone():
    """Accumulation bucket respects the automation timezone."""
    automation = {"frequency": "daily", "schedule_timezone": "America/New_York"}
    context = {"data_interval_end": pendulum.datetime(2024, 6, 15, 3, 0, tz="UTC")}
    bucket = get_accumulation_period_bucket(automation, context)
    assert bucket["period_day"] == "2024-06-14"
    assert bucket["period_timezone"] == "America/New_York"


def test_get_due_period_bucket_daily():
    """Daily due bucket returns yesterday's date."""
    automation = {"frequency": "daily", "schedule_timezone": "UTC"}
    context = {"data_interval_end": pendulum.datetime(2024, 6, 15, 9, 0, tz="UTC")}
    bucket = get_due_period_bucket(automation, context)
    assert bucket["period_day"] == "2024-06-14"
    assert bucket["period_type"] == "daily"


def test_get_due_period_bucket_weekly_friday():
    """Weekly due bucket returns the previous complete 7-day rolling week."""
    automation = {
        "frequency": "weekly",
        "schedule_timezone": "UTC",
        "schedule_weekday": "friday",
    }
    context = {"data_interval_end": pendulum.datetime(2026, 5, 29, 9, 0, tz="UTC")}
    bucket = get_due_period_bucket(automation, context)
    assert bucket["period_day"] == "2026-05-22"
    assert bucket["period_type"] == "weekly"


def test_get_due_period_bucket_weekly_monday_paris():
    """Weekly due bucket respects automation timezone."""
    automation = {
        "frequency": "weekly",
        "schedule_timezone": "Europe/Paris",
        "schedule_weekday": "monday",
    }
    context = {"data_interval_end": pendulum.datetime(2026, 5, 25, 7, 0, tz="UTC")}
    bucket = get_due_period_bucket(automation, context)
    assert bucket["period_day"] == "2026-05-18"
    assert bucket["period_type"] == "weekly"


def test_get_due_period_bucket_daily_winnipeg():
    """Daily due bucket uses the previous local day in automation timezone."""
    automation = {
        "frequency": "daily",
        "schedule_timezone": "America/Winnipeg",
    }
    # Friday May 22, 2026 at 02:00 Winnipeg = 07:00 UTC
    context = {"data_interval_end": pendulum.datetime(2026, 5, 22, 7, 0, tz="UTC")}
    bucket = get_due_period_bucket(automation, context)
    assert bucket["period_day"] == "2026-05-21"
    assert bucket["period_type"] == "daily"


def test_get_report_period_window_daily_utc():
    """Daily report window spans the full calendar day in UTC."""
    window = get_report_period_window(
        {
            "period_day": "2024-06-14",
            "period_type": "daily",
            "period_timezone": "UTC",
        }
    )
    assert window["start"] == pendulum.datetime(2024, 6, 14, 0, 0, 0, tz="UTC")
    assert window["end"] == pendulum.datetime(2024, 6, 14, tz="UTC").end_of("day")


def test_get_report_period_window_weekly_friday():
    """Weekly report window spans 7 days from period_day (Friday through Thursday)."""
    window = get_report_period_window(
        {
            "period_day": "2026-05-22",
            "period_type": "weekly",
            "period_timezone": "UTC",
        }
    )
    assert window["start"] == pendulum.datetime(2026, 5, 22, 0, 0, 0, tz="UTC")
    assert window["end"] == pendulum.datetime(2026, 5, 28, tz="UTC").end_of("day")


def test_get_report_period_window_timezone():
    """Report window boundaries use the automation timezone."""
    window = get_report_period_window(
        {
            "period_day": "2024-06-14",
            "period_type": "daily",
            "period_timezone": "America/New_York",
        }
    )
    assert window["start"] == pendulum.datetime(
        2024, 6, 14, 0, 0, 0, tz="America/New_York"
    )
    assert window["end"] == pendulum.datetime(
        2024, 6, 14, tz="America/New_York"
    ).end_of("day")


def test_filter_changes_for_automation_no_conditions():
    """All changes pass when conditions tree is empty (returns False, so none pass)."""
    automation = {
        "trigger_type": "alert",
        "automation_conf": {"conditions": {}, "triggers": []},
    }
    changes = ["change-1"]
    changes_details = {
        "change-1": {"cve_id": "CVE-2024-0001", "cve_metrics": {}},
    }
    result = filter_changes_for_automation(automation, changes, changes_details, {})
    assert result == []


def test_filter_changes_for_automation_with_condition():
    """Changes matching the condition tree are kept."""
    automation = {
        "trigger_type": "alert",
        "automation_conf": {
            "conditions": {"type": "cvss_gte", "value": 7.0},
            "triggers": [],
        },
    }
    changes = ["change-1", "change-2"]
    changes_details = {
        "change-1": {
            "cve_id": "CVE-2024-0001",
            "cve_metrics": {"cvssV3_1": {"data": {"score": 8.8}}},
        },
        "change-2": {
            "cve_id": "CVE-2024-0002",
            "cve_metrics": {"cvssV3_1": {"data": {"score": 3.0}}},
        },
    }
    result = filter_changes_for_automation(automation, changes, changes_details, {})
    assert result == ["change-1"]


def test_filter_changes_for_automation_with_trigger():
    """Alert automations also evaluate triggers."""
    automation = {
        "trigger_type": "alert",
        "project_subscriptions": ["vendor1"],
        "automation_conf": {
            "conditions": {"type": "cvss_gte", "value": 0},
            "triggers": ["new_vendor"],
        },
    }
    changes = ["change-1", "change-2"]
    changes_details = {
        "change-1": {
            "cve_id": "CVE-2024-0001",
            "cve_metrics": {"cvssV3_1": {"data": {"score": 5.0}}},
            "change_payload": {"vendors": {"added": ["new_vendor"]}},
        },
        "change-2": {
            "cve_id": "CVE-2024-0002",
            "cve_metrics": {"cvssV3_1": {"data": {"score": 5.0}}},
            "change_payload": {"vendors": {"added": []}},
        },
    }
    result = filter_changes_for_automation(automation, changes, changes_details, {})
    assert result == ["change-1"]


def test_filter_changes_report_skips_triggers():
    """Report automations skip trigger evaluation."""
    automation = {
        "trigger_type": "report",
        "automation_conf": {
            "conditions": {"type": "cvss_gte", "value": 0},
            "triggers": ["new_vendor"],
        },
    }
    changes = ["change-1"]
    changes_details = {
        "change-1": {
            "cve_id": "CVE-2024-0001",
            "cve_metrics": {"cvssV3_1": {"data": {"score": 5.0}}},
        },
    }
    result = filter_changes_for_automation(automation, changes, changes_details, {})
    assert result == ["change-1"]


def test_filter_changes_for_automation_isolates_condition_errors():
    """A crashing condition skips this automation instead of raising."""
    automation = {
        "automation_id": "broken",
        "trigger_type": "report",
        "automation_conf": {"conditions": {"type": "cvss_gte", "value": 0}},
    }
    changes_details = {"change-1": {"cve_id": "CVE-2024-0001", "cve_metrics": {}}}

    with patch(
        "includes.tasks.automations.evaluate_condition_tree",
        side_effect=TypeError("boom"),
    ):
        result = filter_changes_for_automation(
            automation, ["change-1"], changes_details, {}
        )

    assert result == []


def test_build_alert_work_items_survives_broken_automation():
    """A broken automation is skipped; healthy ones still produce their actions."""
    healthy_conditions = {"type": "cvss_gte", "value": 7.0}
    broken_conditions = {"type": "cvss_gte", "value": "explode"}
    automations = {
        "proj-a": [
            {
                "automation_id": "broken",
                "project_id": "proj-a",
                "trigger_type": "alert",
                "automation_conf": {
                    "conditions": broken_conditions,
                    "actions": [{"type": "send_notification", "value": NOTIF_1}],
                },
            },
            {
                "automation_id": "healthy",
                "project_id": "proj-a",
                "trigger_type": "alert",
                "automation_conf": {
                    "conditions": healthy_conditions,
                    "actions": [{"type": "send_notification", "value": NOTIF_2}],
                },
            },
        ]
    }
    changes_details = {
        "change-1": {
            "cve_id": "CVE-2024-0001",
            "cve_metrics": {"cvssV3_1": {"data": {"score": 9.0}}},
        }
    }

    def _redis_get(conn, prefix, start, end):
        if prefix == "automations":
            return automations
        return changes_details

    def _evaluate(tree, change_details, cve_trackers):
        if tree is broken_conditions:
            raise TypeError("float() argument must be ... not 'dict'")
        return True

    captured = {}

    def _redis_set(conn, prefix, start, end, value):
        captured[prefix] = value

    with (
        patch("includes.tasks.automations.RedisHook"),
        patch("includes.tasks.automations.PostgresHook"),
        patch("includes.tasks.automations.REDIS_PREFIX_AUTOMATIONS", "automations"),
        patch("includes.tasks.automations.redis_get", side_effect=_redis_get),
        patch("includes.tasks.automations.redis_set", side_effect=_redis_set),
        patch(
            "includes.tasks.automations.get_project_changes",
            return_value={"proj-a": ["change-1"]},
        ),
        patch("includes.tasks.automations.build_trackers_cache", return_value={}),
        patch("includes.tasks.automations.update_automations_last_execution"),
        patch(
            "includes.tasks.automations.evaluate_condition_tree",
            side_effect=_evaluate,
        ),
    ):
        assert build_alert_work_items.function(**_alert_automation_context())

    queued = [item for chunk in captured.popitem()[1]["chunks"] for item in chunk]
    assert [item["automation"]["automation_id"] for item in queued] == ["healthy"]
    assert queued[0]["changes"] == ["change-1"]


def test_chunk_actions(override_conf):
    """Actions list is divided into chunks based on max_automations_map_length."""
    override_conf("opencve", "max_automations_map_length", "2")
    actions = [{"a": 1}, {"a": 2}, {"a": 3}]
    result = chunk_actions(actions)
    assert len(result) == 2
    assert result[0] == [{"a": 1}, {"a": 2}]
    assert result[1] == [{"a": 3}]


def test_build_trackers_cache_batches_by_project():
    """One SQL query fills per-project tracker dicts keyed by CVE id."""
    project_changes = {
        "proj-a": ["change-1"],
        "proj-b": ["change-2"],
    }
    changes_details = {
        "change-1": {"cve_id": "CVE-2024-0001"},
        "change-2": {"cve_id": "CVE-2024-0002"},
    }
    postgres_hook = type(
        "Hook",
        (),
        {
            "get_records": lambda self, sql, parameters: [
                ("proj-a", "CVE-2024-0001", "in_triage", "user-1"),
                ("proj-b", "CVE-2024-0002", "resolved", None),
            ]
        },
    )()

    cache = build_trackers_cache(postgres_hook, project_changes, changes_details)

    assert cache["proj-a"]["CVE-2024-0001"] == {
        "status": "in_triage",
        "assignee_id": "user-1",
    }
    assert cache["proj-b"]["CVE-2024-0002"]["status"] == "resolved"


def test_build_trackers_cache_stringifies_uuid_keys():
    """psycopg3 returns uuid.UUID; the cache is keyed by Redis string ids."""
    project_id = uuid.UUID("23714e97-b6ec-4e43-980c-3303d95ec7fa")
    assignee_id = uuid.UUID("11111111-1111-1111-1111-111111111111")
    project_changes = {str(project_id): ["change-1"]}
    changes_details = {"change-1": {"cve_id": "CVE-2026-107203"}}
    postgres_hook = type(
        "Hook",
        (),
        {
            "get_records": lambda self, sql, parameters: [
                (project_id, "CVE-2026-107203", "in_triage", assignee_id)
            ]
        },
    )()

    cache = build_trackers_cache(postgres_hook, project_changes, changes_details)

    assert cache[str(project_id)]["CVE-2026-107203"] == {
        "status": "in_triage",
        "assignee_id": str(assignee_id),
    }


def test_build_trackers_cache_empty_projects():
    assert build_trackers_cache(None, {}, {}) == {}


def test_resolve_action_chunks_all():
    chunks = [[{"a": 1}], [], [{"b": 2}]]
    assert _resolve_action_chunks(chunks, ALL_CHUNKS_INDEX) == [[{"a": 1}], [{"b": 2}]]


def test_resolve_action_chunks_single_index():
    chunks = [[{"a": 1}], [{"b": 2}]]
    assert _resolve_action_chunks(chunks, 1) == [[{"b": 2}]]
    assert _resolve_action_chunks(chunks, 99) == []


def test_use_alert_action_task_mapping(override_conf):
    override_conf("opencve", "max_automations_map_length", "1")
    assert use_alert_action_task_mapping() is False
    override_conf("opencve", "max_automations_map_length", "10")
    assert use_alert_action_task_mapping() is True


def _alert_automation_context():
    start = pendulum.datetime(2024, 1, 1, 1, 0, tz="UTC")
    end = pendulum.datetime(2024, 1, 1, 2, 0, tz="UTC")
    return {"data_interval_start": start, "data_interval_end": end}


def test_list_alert_action_chunk_indices_mapping_disabled(override_conf):
    """Single execute task processes all chunks when map length is 1."""
    override_conf("opencve", "max_automations_map_length", "1")
    result = list_alert_action_chunk_indices.function(**_alert_automation_context())
    assert result == [ALL_CHUNKS_INDEX]


def test_list_alert_action_chunk_indices_mapping_enabled(override_conf):
    """One mapped execute task per Redis chunk when map length > 1."""
    override_conf("opencve", "max_automations_map_length", "10")
    context = _alert_automation_context()

    with patch("includes.tasks.automations.RedisHook") as mock_redis_hook:
        mock_redis_hook.return_value.get_conn.return_value = MagicMock()
        with patch(
            "includes.tasks.automations.redis_get",
            return_value={"chunks": [[{"a": 1}], [{"b": 2}], []]},
        ):
            result = list_alert_action_chunk_indices.function(**context)

    assert result == [0, 1, 2]


NOTIF_1 = "11111111-1111-1111-1111-111111111111"
NOTIF_2 = "22222222-2222-2222-2222-222222222222"


def test_build_notifications_cache_single_query_for_duplicate_ids():
    """Deduplicates notification IDs and loads them in one SQL round-trip."""
    mock_hook = MagicMock()
    mock_hook.get_records.return_value = [
        (NOTIF_1, "Email", "email", {"to": "a@b.c"}),
        (NOTIF_2, "Webhook", "webhook", {"url": "https://x"}),
    ]
    action_items = [
        {
            "actions": [
                {"type": "send_notification", "value": NOTIF_1},
                {"type": "assign_user", "value": "user-1"},
            ]
        },
        {
            "actions": [
                {"type": "send_notification", "value": NOTIF_1},
                {"type": "send_notification", "value": NOTIF_2},
            ]
        },
    ]

    cache = build_notifications_cache(mock_hook, action_items)

    mock_hook.get_records.assert_called_once()
    assert set(
        mock_hook.get_records.call_args.kwargs["parameters"]["notification_ids"]
    ) == {NOTIF_1, NOTIF_2}
    assert cache[NOTIF_1]["name"] == "Email"
    assert cache[NOTIF_2]["type"] == "webhook"


def test_build_notifications_cache_ignores_invalid_ids_and_actions():
    """Non-UUID notification ids and non-dict actions never reach the uuid[] cast."""
    mock_hook = MagicMock()
    mock_hook.get_records.return_value = []
    action_items = [
        {
            "actions": [
                "not-an-action",
                {"type": "send_notification", "value": "not-a-uuid"},
                {"type": "send_notification", "value": {"id": NOTIF_1}},
                {"type": "send_notification", "value": NOTIF_1},
            ]
        }
    ]

    build_notifications_cache(mock_hook, action_items)

    assert mock_hook.get_records.call_args.kwargs["parameters"]["notification_ids"] == [
        NOTIF_1
    ]


def test_build_notifications_cache_normalizes_ids_before_the_uuid_cast():
    """Forms Python accepts but Postgres rejects are sent in canonical form."""
    mock_hook = MagicMock()
    mock_hook.get_records.return_value = []
    action_items = [
        {
            "actions": [
                {"type": "send_notification", "value": f"urn:uuid:{NOTIF_1}"},
                {"type": "send_notification", "value": "{" + NOTIF_1 + "}"},
                {"type": "send_notification", "value": NOTIF_2.replace("-", "")},
                {"type": "send_notification", "value": NOTIF_2.upper()},
            ]
        }
    ]

    build_notifications_cache(mock_hook, action_items)

    assert set(
        mock_hook.get_records.call_args.kwargs["parameters"]["notification_ids"]
    ) == {NOTIF_1, NOTIF_2}


def test_build_notifications_cache_skips_query_when_only_invalid_ids():
    mock_hook = MagicMock()
    action_items = [{"actions": [{"type": "send_notification", "value": "notif-1"}]}]

    assert build_notifications_cache(mock_hook, action_items) == {}
    mock_hook.get_records.assert_not_called()


def test_build_notifications_cache_empty_when_no_send_notification():
    mock_hook = MagicMock()
    assert (
        build_notifications_cache(mock_hook, [{"actions": [{"type": "assign_user"}]}])
        == {}
    )
    mock_hook.get_records.assert_not_called()


def test_execute_automation_actions_single_chunk_index():
    """chunk_index selects one Redis chunk instead of processing the full queue."""
    context = _alert_automation_context()
    captured_items = []

    async def _capture_execute(**kwargs):
        captured_items.append(kwargs["action_items"])

    chunk_a = [{"automation": {"automation_id": "a"}, "changes": [], "actions": []}]
    chunk_b = [{"automation": {"automation_id": "b"}, "changes": [], "actions": []}]

    def _redis_get(conn, prefix, start, end):
        if prefix.startswith("automation_action_queue"):
            return {"chunks": [chunk_a, chunk_b]}
        return {}

    with patch("includes.tasks.automations.RedisHook") as mock_redis_hook:
        mock_redis_hook.return_value.get_conn.return_value = MagicMock()
        with patch("includes.tasks.automations.redis_get", side_effect=_redis_get):
            with patch(
                "includes.tasks.automations.execute_actions_async",
                side_effect=_capture_execute,
            ):
                _execute_automation_actions("alert", chunk_index=1, **context)

    assert captured_items == [chunk_b]


def test_execute_actions_async_skips_non_dict_actions():
    """Malformed actions are skipped; valid ones in the same item still run."""
    valid_action = {"type": "change_status", "value": "resolved"}
    item = {
        "automation": {"automation_id": "a"},
        "changes": [],
        "actions": ["not-an-action", None, valid_action],
    }
    execute_action = AsyncMock(return_value={"status": "success"})

    with (
        patch("includes.tasks.automations.PostgresHook"),
        patch("includes.tasks.automations.conf.getint", return_value=5),
        patch("includes.tasks.automations.build_notifications_cache", return_value={}),
        patch(
            "includes.tasks.automations.insert_automation_execution",
            return_value="exec-1",
        ),
        patch(
            "includes.tasks.automations.insert_automation_execution_result"
        ) as insert_result,
        patch("includes.tasks.automations.execute_action", execute_action),
    ):
        asyncio.run(
            execute_actions_async(
                action_items=[item],
                changes_details={},
                period={
                    "start": pendulum.datetime(2024, 1, 1, 1, tz="UTC"),
                    "end": pendulum.datetime(2024, 1, 1, 2, tz="UTC"),
                },
            )
        )

    execute_action.assert_awaited_once()
    assert execute_action.await_args.args[0] is valid_action
    insert_result.assert_called_once()


def test_chunk_actions_fallback_to_legacy_max_notifications_map_length():
    """Uses max_notifications_map_length when max_automations_map_length is absent."""

    def mock_has_option(section, key):
        return section == "opencve" and key == "max_notifications_map_length"

    def mock_getint(section, key, fallback=None):
        assert section == "opencve"
        assert key == "max_notifications_map_length"
        return 2

    with (
        patch(
            "includes.tasks.automations.conf.has_option", side_effect=mock_has_option
        ),
        patch("includes.tasks.automations.conf.getint", side_effect=mock_getint),
    ):
        actions = [{"a": 1}, {"a": 2}, {"a": 3}]
        result = chunk_actions(actions)
        assert len(result) == 2
        assert result[0] == [{"a": 1}, {"a": 2}]
        assert result[1] == [{"a": 3}]
