import asyncio
import logging
import urllib.parse
import uuid

import aiohttp
import pendulum
from airflow.configuration import conf
from airflow.sdk import task
from airflow.exceptions import AirflowSkipException
from airflow.providers.postgres.hooks.postgres import PostgresHook
from airflow.providers.redis.hooks.redis import RedisHook
from includes.constants import (
    REPORT_UPSERT_PROCEDURE,
    SQL_INSERT_AUTOMATION_EXECUTION,
    SQL_INSERT_AUTOMATION_EXECUTION_RESULT,
    SQL_CVE_TRACKER_STATUS_BATCH,
    SQL_NOTIFICATION_BY_IDS,
    SQL_PROJECT_WITH_AUTOMATIONS,
    SQL_REPORT_CVES_DETAILS_BY_ID,
    SQL_REPORT_SUMMARY_BY_ID,
    SQL_REPORT_DUE_AUTOMATIONS,
    SQL_UPDATE_AUTOMATION_LAST_EXECUTION_AT,
)
from includes.storage import (
    REDIS_PREFIX_AUTOMATIONS,
    REDIS_PREFIX_CHANGES_DETAILS,
    REDIS_PREFIX_REPORT_DUE_WORK_ITEMS,
    REDIS_PREFIX_REPORT_HOURLY_CONTENT_ITEMS,
    REDIS_PREFIX_SUBSCRIPTIONS,
    REDIS_PREFIX_VENDOR_CHANGES,
    automation_action_queue_prefix,
    redis_get,
    redis_set,
)
from includes.tasks.automations.actions import (
    ACTION_TYPE_TO_OUTPUT,
    RESULT_STATUS_FAILED,
    execute_action,
)
from includes.tasks.automations.conditions import evaluate_condition_tree
from includes.tasks.automations.triggers import evaluate_triggers
from includes.tasks.automations.utils import as_number
from includes.utils import (
    divide_list,
    get_dates_from_context,
    group_automations_by_project,
    list_changes_by_project,
)
from more_itertools import chunked
from psycopg.types.json import Jsonb

logger = logging.getLogger(__name__)

AUTOMATION_IDS_UPDATE_BATCH_SIZE = 500
# RedisJSON rejects deeply nested documents, which would fail the task for every
# organization. The web only accepts OR > AND > condition trees (about 7 JSON levels).
MAX_AUTOMATION_CONFIGURATION_DEPTH = 64
# Sentinel chunk_index for a single task that processes every Redis chunk (mapping off).
ALL_CHUNKS_INDEX = -1

SQL_REPORT_BY_PERIOD = """
SELECT id
FROM opencve_reports
WHERE project_id = %(project_id)s
  AND automation_id = %(automation_id)s
  AND day = %(period_day)s
  AND period_type = %(period_type)s
LIMIT 1;
"""


def _cvss_score_to_severity(score):
    if score is None:
        return None
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def _all_matching_subscriptions(automation, cve_vendors):
    subscriptions = automation.get("project_subscriptions") or []
    vendors = cve_vendors or []
    matched = []
    for sub in subscriptions:
        if sub in vendors:
            label = sub.split("$PRODUCT$", 1)[1] if "$PRODUCT$" in sub else sub
            if label not in matched:
                matched.append(label)
    if not matched:
        for vendor in vendors:
            label = vendor.split("$PRODUCT$", 1)[1] if "$PRODUCT$" in vendor else vendor
            if label not in matched:
                matched.append(label)
    return matched


def build_cves_table_data(automation, item_changes_details):
    cve_rows = {}
    for _, change_details in item_changes_details.items():
        cve_id = change_details.get("cve_id")
        if not cve_id:
            continue
        metrics = change_details.get("cve_metrics") or {}
        cvss_31 = as_number(
            (metrics.get("cvssV3_1") or {}).get("data", {}).get("score")
        )
        cvss_30 = as_number(
            (metrics.get("cvssV3_0") or {}).get("data", {}).get("score")
        )
        cvss_20 = as_number(
            (metrics.get("cvssV2_0") or {}).get("data", {}).get("score")
        )
        cvss_40 = as_number(
            (metrics.get("cvssV4_0") or {}).get("data", {}).get("score")
        )
        epss = as_number((metrics.get("epss") or {}).get("data", {}).get("score"))
        kev = bool((metrics.get("kev") or {}).get("data"))
        matched_vendors_or_products = _all_matching_subscriptions(
            automation, change_details.get("cve_vendors") or []
        )
        cve_rows[cve_id] = {
            "cve_id": cve_id,
            "cvss_31": cvss_31,
            "cvss_30": cvss_30,
            "cvss_20": cvss_20,
            "cvss_40": cvss_40,
            "epss": epss,
            "kev": kev,
            "matched_vendors_or_products": matched_vendors_or_products,
        }
    return list(cve_rows.values())


def build_report_item_changes_details(postgres_hook, report_id):
    rows = postgres_hook.get_records(
        sql=SQL_REPORT_CVES_DETAILS_BY_ID,
        parameters={"report_id": report_id},
    )
    return {
        row[0]: {"cve_id": row[0], "cve_metrics": row[1], "cve_vendors": row[2]}
        for row in (rows or [])
    }


def build_impact_summary_from_cves_table(cves_table_data):
    if not cves_table_data:
        return None
    distribution = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    highest_cvss = None
    highest_cvss_version = None
    cvss_scores = []
    epss_values = []
    epss_distribution = {"high": 0, "medium": 0, "low": 0}
    kev_count = 0
    vendor_counts = {}
    for row in cves_table_data:
        scores = {
            "cvss_40": as_number(row.get("cvss_40")),
            "cvss_31": as_number(row.get("cvss_31")),
            "cvss_30": as_number(row.get("cvss_30")),
            "cvss_20": as_number(row.get("cvss_20")),
        }
        filtered_scores = {k: v for k, v in scores.items() if v is not None}
        if filtered_scores:
            version, score = max(filtered_scores.items(), key=lambda item: item[1])
            severity = _cvss_score_to_severity(score)
            if severity:
                distribution[severity] += 1
            cvss_scores.append(score)
            if highest_cvss is None or score > highest_cvss:
                highest_cvss = score
                highest_cvss_version = version
        epss = as_number(row.get("epss"))
        if epss is not None:
            epss_values.append(epss)
            if epss > 0.9:
                epss_distribution["high"] += 1
            elif epss >= 0.7:
                epss_distribution["medium"] += 1
            else:
                epss_distribution["low"] += 1
        if row.get("kev"):
            kev_count += 1
        for vp in row.get("matched_vendors_or_products") or []:
            if vp:
                vendor_counts[vp] = vendor_counts.get(vp, 0) + 1
    cves_count = len(cves_table_data)
    return {
        "cvss_distribution": distribution,
        "highest_cvss": round(highest_cvss, 1) if highest_cvss is not None else None,
        "highest_cvss_version": highest_cvss_version,
        "average_cvss": (
            round(sum(cvss_scores) / len(cvss_scores), 1) if cvss_scores else None
        ),
        "epss_distribution": epss_distribution,
        "epss_avg": (
            round(sum(epss_values) / len(epss_values), 2) if epss_values else None
        ),
        "epss_max": round(max(epss_values), 2) if epss_values else None,
        "kev_count": kev_count,
        "cves_count": cves_count,
        "kev_percent": int(round(100 * kev_count / cves_count)) if cves_count else 0,
        "top_vendors_products": [
            {"name": name, "count": count}
            for name, count in sorted(vendor_counts.items(), key=lambda item: -item[1])[
                :5
            ]
        ],
    }


def update_automations_last_execution(postgres_hook, automation_ids, executed_at):
    if not automation_ids:
        return
    for batch in chunked(automation_ids, AUTOMATION_IDS_UPDATE_BATCH_SIZE):
        postgres_hook.run(
            sql=SQL_UPDATE_AUTOMATION_LAST_EXECUTION_AT,
            parameters={
                "automation_ids": list(batch),
                "executed_at": executed_at,
            },
        )


def insert_automation_execution(
    postgres_hook, item, period, item_changes_details, executed_at=None
):
    execution_id = str(uuid.uuid4())
    automation = item["automation"]
    report_content = item.get("report_content") or {}
    cves_table_data = build_cves_table_data(automation, item_changes_details)
    impact_summary = build_impact_summary_from_cves_table(cves_table_data)
    postgres_hook.run(
        sql=SQL_INSERT_AUTOMATION_EXECUTION,
        parameters={
            "id": execution_id,
            "executed_at": executed_at if executed_at is not None else period["end"],
            "window_start": period["start"],
            "window_end": period["end"],
            "matched_cves_count": len(cves_table_data),
            "automation_id": automation["automation_id"],
            "report_id": report_content.get("report_id"),
            "impact_summary": Jsonb(impact_summary),
            "cves_table_data": Jsonb(cves_table_data),
        },
    )
    return execution_id


def insert_automation_execution_result(
    postgres_hook, execution_id, action, action_result
):
    action_type = action.get("type")
    output_type, label = ACTION_TYPE_TO_OUTPUT.get(
        action_type,
        (
            action_type or "unknown",
            (action_type or "unknown").replace("_", " ").title(),
        ),
    )
    result_status = (action_result or {}).get("status") or RESULT_STATUS_FAILED
    details = (action_result or {}).get("details") or {}
    output_type = (action_result or {}).get("output_type", output_type)
    label = (action_result or {}).get("label", label)
    postgres_hook.run(
        sql=SQL_INSERT_AUTOMATION_EXECUTION_RESULT,
        parameters={
            "id": str(uuid.uuid4()),
            "automation_execution_id": execution_id,
            "output_type": output_type,
            "label": label,
            "status": result_status,
            "details": Jsonb(details),
        },
    )


WEEKDAY_TO_ISO = {
    "monday": 1,
    "tuesday": 2,
    "wednesday": 3,
    "thursday": 4,
    "friday": 5,
    "saturday": 6,
    "sunday": 7,
}


def _get_timezone_name(automation):
    return automation.get("schedule_timezone") or "UTC"


def _get_schedule_weekday(automation):
    weekday = automation.get("schedule_weekday")
    if weekday and weekday.lower() in WEEKDAY_TO_ISO:
        return weekday.lower()
    if automation.get("frequency") == "weekly":
        logger.warning(
            "Weekly automation %s missing schedule_weekday; defaulting to monday",
            automation.get("automation_id"),
        )
    return "monday"


def get_rolling_week_start(local_date, schedule_weekday):
    """Return the most recent schedule_weekday on or before local_date."""
    target = WEEKDAY_TO_ISO[schedule_weekday.lower()]
    offset = (local_date.isoweekday() - target) % 7
    return local_date.subtract(days=offset)


def get_accumulation_period_bucket(automation, context):
    local_anchor = (
        context["data_interval_end"]
        .in_timezone(_get_timezone_name(automation))
        .subtract(seconds=1)
    )
    frequency = automation.get("frequency")

    if frequency == "weekly":
        period_day = str(
            get_rolling_week_start(
                local_anchor.date(), _get_schedule_weekday(automation)
            )
        )
        period_type = "weekly"
    else:
        period_day = str(local_anchor.date())
        period_type = "daily"
    return {
        "period_day": period_day,
        "period_type": period_type,
        "period_timezone": _get_timezone_name(automation),
    }


def get_due_period_bucket(automation, context):
    local_run_end = context["data_interval_end"].in_timezone(
        _get_timezone_name(automation)
    )
    frequency = automation.get("frequency")

    if frequency == "weekly":
        current_week_start = get_rolling_week_start(
            local_run_end.date(), _get_schedule_weekday(automation)
        )
        period_day = str(current_week_start.subtract(days=7))
        period_type = "weekly"
    else:
        period_day = str(local_run_end.subtract(days=1).date())
        period_type = "daily"

    return {
        "period_day": period_day,
        "period_type": period_type,
        "period_timezone": _get_timezone_name(automation),
    }


def get_report_period_window(period_bucket):
    """Return start/end datetimes covering the full daily or weekly report period."""
    tz = period_bucket.get("period_timezone") or "UTC"
    period_day = period_bucket["period_day"]
    period_type = period_bucket["period_type"]
    start = pendulum.parse(str(period_day), tz=tz).start_of("day")
    if period_type == "weekly":
        end = start.add(days=6).end_of("day")
    else:
        end = start.end_of("day")
    return {"start": start, "end": end}


def filter_changes_for_automation(automation, changes, changes_details, cve_trackers):
    conditions_tree = automation.get("automation_conf", {}).get("conditions")
    triggers = automation.get("automation_conf", {}).get("triggers") or []
    trigger_type = automation.get("trigger_type")

    matching_changes = []
    for change_id in changes:
        change_details = changes_details.get(change_id)
        if not change_details:
            continue

        if trigger_type == "alert" and not evaluate_triggers(
            triggers=triggers, change_details=change_details, automation=automation
        ):
            continue

        try:
            matches = evaluate_condition_tree(
                conditions_tree, change_details, cve_trackers
            )
        except Exception:
            logger.exception(
                "Condition evaluation failed, skipping automation=%s project=%s change=%s",
                automation.get("automation_id"),
                automation.get("project_id"),
                change_id,
            )
            return []

        if not matches:
            continue

        matching_changes.append(change_id)

    return matching_changes


def get_project_changes(redis_conn, start, end):
    vendor_changes = redis_get(redis_conn, REDIS_PREFIX_VENDOR_CHANGES, start, end)
    subscriptions = redis_get(redis_conn, REDIS_PREFIX_SUBSCRIPTIONS, start, end)
    if not vendor_changes or not subscriptions:
        return {}
    return list_changes_by_project(vendor_changes, subscriptions)


def build_trackers_cache(postgres_hook, project_changes, changes_details):
    """
    Load CVE tracker status for all projects with changes in one SQL round-trip.
    Returns {project_id: {cve_id: {"status", "assignee_id"}}}.
    """
    if not project_changes:
        return {}

    project_ids = list(project_changes.keys())
    cve_ids = {
        changes_details[change_id]["cve_id"]
        for changes in project_changes.values()
        for change_id in changes
        if change_id in changes_details
    }
    cache = {project_id: {} for project_id in project_ids}
    if not cve_ids:
        return cache

    tracker_records = postgres_hook.get_records(
        sql=SQL_CVE_TRACKER_STATUS_BATCH,
        parameters={
            "project_ids": list(project_ids),
            "cve_ids": list(cve_ids),
        },
    )
    for project_id, cve_id, status, assignee_id in tracker_records:
        # psycopg3 returns uuid.UUID; Redis project keys are strings.
        cache[str(project_id)][cve_id] = {
            "status": status,
            "assignee_id": str(assignee_id) if assignee_id else None,
        }
    return cache


def use_alert_action_task_mapping():
    return _get_max_automations_map_length() > 1


def _get_max_automations_map_length():
    section = "opencve"

    if conf.has_option(section, "max_automations_map_length"):
        return conf.getint(section, "max_automations_map_length")

    return conf.getint(section, "max_notifications_map_length", fallback=1)


def chunk_actions(actions_to_execute):
    max_map_length = _get_max_automations_map_length()
    return divide_list(actions_to_execute, max_map_length)


def is_configuration_too_deep(configuration):
    stack = [(configuration, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, dict):
            children = value.values()
        elif isinstance(value, list):
            children = value
        else:
            continue
        if depth > MAX_AUTOMATION_CONFIGURATION_DEPTH:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def skip_too_deep_automations(records, conf_index):
    kept = []
    for record in records:
        if is_configuration_too_deep(record[conf_index]):
            logger.warning(
                "Skipping automation %s: configuration is nested too deeply",
                record[3],
            )
            continue
        kept.append(record)
    return kept


@task(task_id="load_enabled_automations")
def load_enabled_automations(**context):
    start, end = get_dates_from_context(context)
    redis_hook = RedisHook(redis_conn_id="opencve_redis").get_conn()

    subscriptions = redis_get(redis_hook, REDIS_PREFIX_SUBSCRIPTIONS, start, end)
    if not subscriptions:
        raise AirflowSkipException("No subscribed project found")

    postgres_hook = PostgresHook(postgres_conn_id="opencve_postgres")
    records = postgres_hook.get_records(
        sql=SQL_PROJECT_WITH_AUTOMATIONS,
        parameters={"projects": list(subscriptions.keys())},
    )
    records = skip_too_deep_automations(records, conf_index=10)
    automations = group_automations_by_project(records, subscriptions)
    if not automations:
        raise AirflowSkipException("No automation found")

    redis_set(redis_hook, REDIS_PREFIX_AUTOMATIONS, start, end, automations)


@task(task_id="build_alert_work_items")
def build_alert_work_items(**context):
    start, end = get_dates_from_context(context)
    redis_hook = RedisHook(redis_conn_id="opencve_redis").get_conn()
    postgres_hook = PostgresHook(postgres_conn_id="opencve_postgres")

    def _empty_queue():
        redis_set(
            redis_hook,
            automation_action_queue_prefix("alert"),
            start,
            end,
            {"chunks": []},
        )
        return True

    # List the automations by project
    automations = redis_get(redis_hook, REDIS_PREFIX_AUTOMATIONS, start, end)
    if not automations:
        return _empty_queue()

    # Update last_execution_at for every alert automation evaluated this run.
    alert_automation_ids = []
    for project_automations in automations.values():
        for automation in project_automations or []:
            if automation.get("trigger_type") == "alert":
                alert_automation_ids.append(automation["automation_id"])
    update_automations_last_execution(postgres_hook, alert_automation_ids, end)

    # Group the changes by project
    project_changes = get_project_changes(redis_hook, start, end)
    if not project_changes:
        return _empty_queue()
    logger.debug("List of project changes: %s", project_changes)

    # List the changes details
    changes_details = redis_get(redis_hook, REDIS_PREFIX_CHANGES_DETAILS, start, end)

    # Build the trackers cache to avoid multiple SQL queries
    trackers_cache = build_trackers_cache(
        postgres_hook, project_changes, changes_details
    )

    # For each project, build the actions to execute
    actions_to_execute = []
    for project_id, changes in project_changes.items():
        project_automations = automations.get(project_id) or []

        # Only keep the alert automations
        alert_automations = [
            a for a in project_automations if a.get("trigger_type") == "alert"
        ]
        if not alert_automations:
            continue

        cve_trackers = trackers_cache.get(project_id, {})
        for automation in alert_automations:
            filtered_changes = filter_changes_for_automation(
                automation=automation,
                changes=changes,
                changes_details=changes_details,
                cve_trackers=cve_trackers,
            )
            if not filtered_changes:
                continue

            actions = automation.get("automation_conf", {}).get("actions", [])
            if not actions:
                continue

            actions_to_execute.append(
                {
                    "automation": automation,
                    "changes": filtered_changes,
                    "actions": actions,
                }
            )

    logger.info(
        "build_alert_work_items: actions=%s",
        len(actions_to_execute),
    )
    chunks = chunk_actions(actions_to_execute)
    logger.info(
        "build_alert_work_items: chunks=%s (max_automations_map_length=%s)",
        len(chunks),
        _get_max_automations_map_length(),
    )
    redis_set(
        redis_hook,
        automation_action_queue_prefix("alert"),
        start,
        end,
        {"chunks": chunks},
    )
    return True


@task(task_id="build_report_content_hourly")
def build_report_content_hourly(**context):
    start, end = get_dates_from_context(context)
    redis_hook = RedisHook(redis_conn_id="opencve_redis").get_conn()
    changes_details = redis_get(redis_hook, REDIS_PREFIX_CHANGES_DETAILS, start, end)
    automations = redis_get(redis_hook, REDIS_PREFIX_AUTOMATIONS, start, end)
    project_changes = get_project_changes(redis_hook, start, end)
    if not automations:
        redis_set(redis_hook, REDIS_PREFIX_REPORT_HOURLY_CONTENT_ITEMS, start, end, [])
        return True

    postgres_hook = PostgresHook(postgres_conn_id="opencve_postgres")
    report_automation_ids = []
    for project_automations in automations.values():
        for automation in project_automations or []:
            if automation.get("trigger_type") == "report":
                report_automation_ids.append(automation["automation_id"])
    update_automations_last_execution(postgres_hook, report_automation_ids, end)
    items = []

    # Build the trackers cache to avoid multiple SQL queries
    trackers_cache = build_trackers_cache(
        postgres_hook, project_changes, changes_details
    )

    for project_id, project_automations in automations.items():

        # Only keep the report automations
        report_automations = [
            a for a in (project_automations or []) if a.get("trigger_type") == "report"
        ]
        if not report_automations:
            continue

        project_hourly_changes = project_changes.get(project_id, [])
        cve_trackers = trackers_cache.get(project_id, {})

        for automation in report_automations:
            filtered_changes = filter_changes_for_automation(
                automation=automation,
                changes=project_hourly_changes,
                changes_details=changes_details,
                cve_trackers=cve_trackers,
            )

            # If no changes were found, skip the report
            if not filtered_changes:
                continue

            period_bucket = get_accumulation_period_bucket(automation, context)
            items.append(
                {
                    "automation": automation,
                    "changes": filtered_changes,
                    "period_bucket": period_bucket,
                }
            )

    redis_set(redis_hook, REDIS_PREFIX_REPORT_HOURLY_CONTENT_ITEMS, start, end, items)
    return True


@task(task_id="upsert_report_content_and_entries")
def upsert_report_content_and_entries(**context):
    start, end = get_dates_from_context(context)
    redis_hook = RedisHook(redis_conn_id="opencve_redis").get_conn()
    scheduled_hourly_items = redis_get(
        redis_hook,
        REDIS_PREFIX_REPORT_HOURLY_CONTENT_ITEMS,
        start,
        end,
        default=[],
    )

    if not scheduled_hourly_items:
        return {"reports_touched": 0}

    postgres_hook = PostgresHook(postgres_conn_id="opencve_postgres")
    accumulated = []
    for item in scheduled_hourly_items:
        automation = item["automation"]
        bucket = item["period_bucket"]
        project_id = automation["project_id"]
        automation_id = automation["automation_id"]

        # BACKLOG: the old populate_reports task caught IntegrityError/DataError in case
        # a project was deleted between the subscription resolution and this upsert.
        # The UPSERT procedure is idempotent so concurrent deletions should be harmless,
        # but consider wrapping in a try/except if orphan-row errors occur in production.
        postgres_hook.run(
            sql=REPORT_UPSERT_PROCEDURE,
            parameters={
                "report": str(uuid.uuid4()),
                "project": project_id,
                "automation": automation_id,
                "period_day": bucket["period_day"],
                "period_type": bucket["period_type"],
                "period_timezone": bucket["period_timezone"],
                "changes": Jsonb(item["changes"]),
            },
        )

        report_record = postgres_hook.get_first(
            sql=SQL_REPORT_BY_PERIOD,
            parameters={
                "project_id": project_id,
                "automation_id": automation_id,
                "period_day": bucket["period_day"],
                "period_type": bucket["period_type"],
            },
        )
        if not report_record:
            continue

        accumulated.append(
            {
                "automation_id": automation_id,
                "report_id": str(report_record[0]),
                "period_day": bucket["period_day"],
                "period_type": bucket["period_type"],
                "period_timezone": bucket["period_timezone"],
            }
        )

    return {"reports_touched": len(accumulated)}


@task(task_id="evaluate_report_due_in_automation_timezone", trigger_rule="none_failed")
def evaluate_report_due_in_automation_timezone(**context):
    start, end = get_dates_from_context(context)
    data_interval_end = context["data_interval_end"]

    redis_hook = RedisHook(redis_conn_id="opencve_redis").get_conn()
    postgres_hook = PostgresHook(postgres_conn_id="opencve_postgres")

    records = postgres_hook.get_records(
        sql=SQL_REPORT_DUE_AUTOMATIONS,
        parameters={"data_interval_end": data_interval_end},
    )
    records = skip_too_deep_automations(records, conf_index=10)

    if not records:
        redis_set(redis_hook, REDIS_PREFIX_REPORT_DUE_WORK_ITEMS, start, end, [])
        return True

    due_work_items = []
    due_automation_ids = []

    for record in records:
        (
            p_id,
            p_name,
            o_name,
            a_id,
            a_name,
            a_trigger,
            a_frequency,
            a_timezone,
            a_time,
            a_weekday,
            a_conf,
            p_subscriptions,
        ) = record

        project_subscriptions = (
            (
                (p_subscriptions.get("vendors") or [])
                + (p_subscriptions.get("products") or [])
            )
            if p_subscriptions
            else []
        )

        automation = {
            "project_id": p_id,
            "project_name": p_name,
            "project_subscriptions": project_subscriptions,
            "organization_name": o_name,
            "automation_id": a_id,
            "automation_name": a_name,
            "trigger_type": a_trigger,
            "frequency": a_frequency,
            "schedule_timezone": a_timezone,
            "schedule_time": (
                a_time.strftime("%H:%M") if hasattr(a_time, "strftime") else None
            ),
            "schedule_weekday": a_weekday,
            "automation_conf": a_conf,
        }

        due_automation_ids.append(a_id)
        due_work_items.append(
            {
                "automation": automation,
                "period_bucket": get_due_period_bucket(automation, context),
            }
        )

    update_automations_last_execution(postgres_hook, due_automation_ids, end)
    redis_set(
        redis_hook, REDIS_PREFIX_REPORT_DUE_WORK_ITEMS, start, end, due_work_items
    )
    return True


@task(task_id="build_report_notification_payload")
def build_report_notification_payload(**context):
    start, end = get_dates_from_context(context)
    redis_hook = RedisHook(redis_conn_id="opencve_redis").get_conn()
    due_work_items = redis_get(
        redis_hook,
        REDIS_PREFIX_REPORT_DUE_WORK_ITEMS,
        start,
        end,
        default=[],
    )

    if not due_work_items:
        redis_set(
            redis_hook,
            automation_action_queue_prefix("report_due"),
            start,
            end,
            {"chunks": []},
        )
        return True

    postgres_hook = PostgresHook(postgres_conn_id="opencve_postgres")
    web_base_url = conf.get("opencve", "web_base_url")
    due_action_items = []

    for item in due_work_items:
        automation = item["automation"]
        bucket = item["period_bucket"]

        report_record = postgres_hook.get_first(
            sql=SQL_REPORT_BY_PERIOD,
            parameters={
                "project_id": automation["project_id"],
                "automation_id": automation["automation_id"],
                "period_day": bucket["period_day"],
                "period_type": bucket["period_type"],
            },
        )
        if not report_record:
            continue

        # NOTE: SQL_REPORT_SUMMARY_BY_ID computes score_distribution using cvssV3_1 only.
        # This is intentional for the email summary (CVSS 3.1 is the most widely reported
        # version). The execution impact_summary stored by the scheduler uses all CVSS
        # versions via build_cves_table_data / build_impact_summary_from_cves_table.
        # If multi-version score distribution in emails becomes a requirement, replace
        # SQL_REPORT_SUMMARY_BY_ID with the richer pre-computed impact_summary JSON.
        report_id = str(report_record[0])
        summary = postgres_hook.get_first(
            sql=SQL_REPORT_SUMMARY_BY_ID, parameters={"report_id": report_id}
        )

        # If no CVEs were found, skip the report
        cve_count = int(summary[0]) if summary else 0
        if cve_count == 0:
            continue

        score_distribution = summary[1] if summary else []
        report_url = (
            f"{web_base_url}/org/{urllib.parse.quote(automation['organization_name'])}"
            f"/projects/{urllib.parse.quote(automation['project_name'])}/reports/{report_id}"
        )

        actions = automation.get("automation_conf", {}).get("actions", [])
        if not actions:
            continue

        due_action_items.append(
            {
                "automation": automation,
                "changes": [],
                "actions": actions,
                "report_content": {
                    "report_id": report_id,
                    "report_day": bucket["period_day"],
                    "period_type": bucket["period_type"],
                    "period_timezone": bucket["period_timezone"],
                    "cve_count": cve_count,
                    "score_distribution": score_distribution,
                    "report_url": report_url,
                },
            }
        )

    redis_set(
        redis_hook,
        automation_action_queue_prefix("report_due"),
        start,
        end,
        {"chunks": chunk_actions(due_action_items)},
    )
    return True


def _canonical_uuid(value):
    # Python parses forms Postgres rejects (e.g. "urn:uuid:..."), so normalize
    # before the value reaches a uuid[] cast
    if not isinstance(value, str):
        return None
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


def build_notifications_cache(postgres_hook, action_items):
    """
    Build a cache of notifications to avoid multiple SQL queries.
    """
    notification_ids = set()
    for item in action_items:
        for action in item.get("actions", []):
            if not isinstance(action, dict):
                continue
            if action.get("type") != "send_notification":
                continue
            notification_id = _canonical_uuid(action.get("value"))
            if notification_id:
                notification_ids.add(notification_id)

    if not notification_ids:
        return {}
    records = postgres_hook.get_records(
        sql=SQL_NOTIFICATION_BY_IDS,
        parameters={"notification_ids": list(notification_ids)},
    )
    return {
        str(record[0]): {
            "name": record[1],
            "type": record[2],
            "configuration": record[3],
        }
        for record in records
    }


async def execute_actions_async(
    action_items, changes_details, period, executed_at=None
):
    max_notifications_per_task = conf.getint("opencve", "max_notifications_per_task")
    semaphore = asyncio.Semaphore(max_notifications_per_task)
    postgres_hook = PostgresHook(postgres_conn_id="opencve_postgres")
    run_executed_at = executed_at if executed_at is not None else period["end"]
    notifications_cache = build_notifications_cache(postgres_hook, action_items)

    async with aiohttp.ClientSession(raise_for_status=True) as session:
        for item in action_items:
            item_changes_details = {
                change_id: changes_details[change_id]
                for change_id in item.get("changes", [])
                if change_id in changes_details
            }
            report_content = item.get("report_content")
            report_id = (report_content or {}).get("report_id")
            if not item_changes_details and report_id:
                item_changes_details = build_report_item_changes_details(
                    postgres_hook, report_id
                )
            item_period = period
            if report_content:
                item_period = get_report_period_window(
                    {
                        "period_day": report_content["report_day"],
                        "period_type": report_content["period_type"],
                        "period_timezone": report_content.get("period_timezone", "UTC"),
                    }
                )
            execution_id = insert_automation_execution(
                postgres_hook=postgres_hook,
                item=item,
                period=item_period,
                item_changes_details=item_changes_details,
                executed_at=run_executed_at,
            )
            action_context = {
                "session": session,
                "semaphore": semaphore,
                "postgres_hook": postgres_hook,
                "notifications_cache": notifications_cache,
                "automation": item["automation"],
                "changes": item.get("changes", []),
                "item_changes_details": item_changes_details,
                "period": item_period,
                "report_content": report_content,
            }
            notification_tasks = []
            for action in item["actions"]:
                if not isinstance(action, dict):
                    logger.warning(
                        "Skipping invalid action %r for automation %s",
                        action,
                        item["automation"].get("automation_id"),
                    )
                    continue

                # send_notification actions are dispatched concurrently via asyncio.gather
                # (collected below) to parallelise HTTP calls. All other action types
                # (assign_user, change_status, …) are awaited inline because they are
                # short database writes that don't benefit from concurrency.
                if action.get("type") == "send_notification":
                    notification_tasks.append(
                        (
                            action,
                            asyncio.create_task(execute_action(action, action_context)),
                        )
                    )
                else:
                    action_result = await execute_action(action, action_context)
                    insert_automation_execution_result(
                        postgres_hook=postgres_hook,
                        execution_id=execution_id,
                        action=action,
                        action_result=action_result,
                    )

            if notification_tasks:
                task_outputs = await asyncio.gather(
                    *[task for _, task in notification_tasks], return_exceptions=True
                )
                for (action, _), action_result in zip(notification_tasks, task_outputs):
                    if isinstance(action_result, Exception):
                        action_result = {
                            "status": RESULT_STATUS_FAILED,
                            "details": {"summary": str(action_result)},
                        }
                    insert_automation_execution_result(
                        postgres_hook=postgres_hook,
                        execution_id=execution_id,
                        action=action,
                        action_result=action_result,
                    )


def _resolve_action_chunks(chunks, chunk_index):
    if chunk_index is None or chunk_index == ALL_CHUNKS_INDEX:
        return [c for c in chunks if c]
    if chunk_index < 0 or chunk_index >= len(chunks):
        return []
    chunk = chunks[chunk_index]
    return [chunk] if chunk else []


def _execute_automation_actions(
    queue_name: str, chunk_index=ALL_CHUNKS_INDEX, **context
):
    """
    Runs notification/actions for one logical queue. Payload lives in Redis under
    ``automation_action_queue_*`` as ``{"chunks": [...]}`` (never large XCom).

    When ``chunk_index`` is ALL_CHUNKS_INDEX (-1), every chunk is processed in one task.
    Otherwise only the chunk at that index is processed (Airflow dynamic task mapping).
    """
    start, end = get_dates_from_context(context)
    redis_hook = RedisHook(redis_conn_id="opencve_redis").get_conn()
    prefix = automation_action_queue_prefix(queue_name)
    payload = redis_get(redis_hook, prefix, start, end) or {}
    chunks = payload.get("chunks") or []
    chunks_to_run = _resolve_action_chunks(chunks, chunk_index)
    if not chunks_to_run:
        return True

    action_count = sum(len(chunk) for chunk in chunks_to_run)
    logger.info(
        "execute_%s_actions: chunk_index=%s chunks=%s actions=%s",
        queue_name,
        chunk_index,
        len(chunks_to_run),
        action_count,
    )

    changes_details = redis_get(redis_hook, REDIS_PREFIX_CHANGES_DETAILS, start, end)

    for chunk in chunks_to_run:
        asyncio.run(
            execute_actions_async(
                action_items=chunk,
                changes_details=changes_details,
                period={"start": start, "end": end},
                executed_at=end,
            )
        )
    return True


@task(task_id="list_alert_action_chunk_indices")
def list_alert_action_chunk_indices(**context):
    """
    Drives dynamic mapping of execute_alert_actions.
    Returns [-1] when mapping is disabled (single task, all chunks).
    """
    start, end = get_dates_from_context(context)
    if not use_alert_action_task_mapping():
        return [ALL_CHUNKS_INDEX]

    redis_hook = RedisHook(redis_conn_id="opencve_redis").get_conn()
    payload = (
        redis_get(
            redis_hook,
            automation_action_queue_prefix("alert"),
            start,
            end,
        )
        or {}
    )
    chunks = payload.get("chunks") or []
    return list(range(len(chunks)))


@task(task_id="execute_alert_actions")
def execute_alert_automation_actions(chunk_index=ALL_CHUNKS_INDEX, **context):
    return _execute_automation_actions("alert", chunk_index=chunk_index, **context)


@task(task_id="send_report_notifications_daily_or_weekly", trigger_rule="none_failed")
def execute_report_due_automation_actions(**context):
    return _execute_automation_actions("report_due", **context)
