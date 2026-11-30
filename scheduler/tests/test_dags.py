import pytest
from unittest.mock import patch

from airflow.models import DagBag


@pytest.fixture()
def dagbag():
    return DagBag()


def test_dag_opencve_loaded(dagbag):
    dag = dagbag.get_dag(dag_id="opencve")
    assert dagbag.import_errors == {}
    assert dag is not None
    task_ids = {t.task_id for t in dag.tasks}
    # Core tasks still exist
    assert "kb_refresh.process_kb" in task_ids
    assert "kb_refresh.compute_statistics" in task_ids
    assert "report_inputs.collect_hourly_changes" in task_ids
    assert "report_inputs.resolve_subscriptions" in task_ids
    assert "report_inputs.load_enabled_automations" in task_ids
    assert "automation_processing.report.build_report_content_hourly" in task_ids
    assert "automation_processing.report.upsert_report_content_and_entries" in task_ids
    assert (
        "automation_processing.report.evaluate_report_due_in_automation_timezone"
        in task_ids
    )
    assert "automation_processing.report.build_report_notification_payload" in task_ids
    assert "automation_processing.alert.build_alert_work_items" in task_ids
    assert "automation_processing.alert.list_alert_action_chunk_indices" in task_ids
    assert "automation_processing.alert.execute_alert_actions" in task_ids
    assert (
        "automation_processing.report.send_report_notifications_daily_or_weekly"
        in task_ids
    )
    # Short-circuit guards removed
    assert "should_create_reports" not in task_ids
    assert "should_launch_automations" not in task_ids


def test_dag_check_smtp_loaded(dagbag):
    dag = dagbag.get_dag(dag_id="check_smtp")
    assert dagbag.import_errors == {}
    assert dag is not None
    assert len(dag.tasks) == 1
    tasks = [t.task_id for t in dag.tasks]
    assert tasks == ["run"]


def test_dag_sync_weaknesses_loaded(dagbag):
    dag = dagbag.get_dag(dag_id="sync_weaknesses")
    assert dagbag.import_errors == {}
    assert dag is not None
    assert dag.timetable.expression == "0 3 * * 1"
    assert dag.catchup is False
    assert {t.task_id for t in dag.tasks} == {"sync_weaknesses"}


def test_dag_clean_reports_loaded(dagbag):
    """The cleanup DAG loads, runs daily at 02:00 UTC, and does not catch up."""
    dag = dagbag.get_dag(dag_id="clean_reports")
    assert dagbag.import_errors == {}
    assert dag is not None
    assert dag.timetable.expression == "0 2 * * *"
    assert dag.catchup is False
    assert {t.task_id for t in dag.tasks} == {"clean_reports"}


def test_dag_summarize_reports_loaded(dagbag):
    """The summary DAG loads, runs daily at 02:00 UTC, and catches up."""
    dag = dagbag.get_dag(dag_id="summarize_reports")
    assert dagbag.import_errors == {}
    assert dag is not None
    assert dag.timetable.expression == "0 2 * * *"
    assert dag.catchup is True
    assert {t.task_id for t in dag.tasks} == {
        "summarize_reports",
        "summarize_weekly_reports",
    }


def test_dag_opencve_task_order(dagbag):
    """Each opencve task feeds the next, from the KB refresh through alert chunks and report delivery."""
    dag = dagbag.get_dag(dag_id="opencve")
    assert dagbag.import_errors == {}

    def downstream(task_id):
        return set(dag.get_task(task_id).downstream_task_ids)

    assert set(dag.get_task("kb_refresh.process_kb").upstream_task_ids) == {
        "kb_refresh.fetch_kb",
        "kb_refresh.fetch_mitre",
        "kb_refresh.fetch_nvd",
        "kb_refresh.fetch_redhat",
        "kb_refresh.fetch_vulnrichment",
    }
    assert downstream("kb_refresh.process_kb") == {"kb_refresh.compute_statistics"}
    assert downstream("kb_refresh.compute_statistics") == {
        "report_inputs.collect_hourly_changes"
    }
    assert downstream("report_inputs.collect_hourly_changes") == {
        "report_inputs.resolve_subscriptions"
    }
    assert downstream("report_inputs.resolve_subscriptions") == {
        "report_inputs.load_enabled_automations"
    }
    assert downstream("report_inputs.load_enabled_automations") == {
        "automation_processing.alert.build_alert_work_items",
        "automation_processing.report.build_report_content_hourly",
        "automation_processing.report.evaluate_report_due_in_automation_timezone",
    }
    assert downstream("automation_processing.alert.build_alert_work_items") == {
        "automation_processing.alert.list_alert_action_chunk_indices"
    }
    assert downstream(
        "automation_processing.alert.list_alert_action_chunk_indices"
    ) == {"automation_processing.alert.execute_alert_actions"}
    assert downstream("automation_processing.report.build_report_content_hourly") == {
        "automation_processing.report.upsert_report_content_and_entries"
    }
    assert downstream(
        "automation_processing.report.evaluate_report_due_in_automation_timezone"
    ) == {"automation_processing.report.build_report_notification_payload"}
    assert downstream(
        "automation_processing.report.upsert_report_content_and_entries"
    ) == {"automation_processing.report.send_report_notifications_daily_or_weekly"}
    assert downstream(
        "automation_processing.report.build_report_notification_payload"
    ) == {"automation_processing.report.send_report_notifications_daily_or_weekly"}


def test_shortcircuit_removed(dagbag):
    """Sanity check: removed guard tasks."""
    dag = dagbag.get_dag(dag_id="opencve")
    task_ids = {t.task_id for t in dag.tasks}
    assert "should_create_reports" not in task_ids
    assert "should_launch_automations" not in task_ids
