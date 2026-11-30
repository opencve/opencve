"""psycopg3 cannot expand IN %(x)s with a Python tuple (psycopg2 could).

These queries must parse with = ANY(%(x)s) and a one-element list, which is
what failed on load_enabled_automations after the Airflow 3 upgrade.
"""

import pendulum
import pytest

from includes.constants import (
    SQL_CVE_ID_BY_CVE_ID,
    SQL_CVE_TRACKER_STATUS_BATCH,
    SQL_NOTIFICATION_BY_IDS,
    SQL_PROJECT_WITH_AUTOMATIONS,
    SQL_UPDATE_AUTOMATION_LAST_EXECUTION_AT,
)

PROJECT_ID = "23714e97-b6ec-4e43-980c-3303d95ec7fa"
NOTIFICATION_ID = "bbbb0001-0001-0001-0001-000000000001"
AUTOMATION_ID = "aaaa0001-0001-0001-0001-000000000001"


@pytest.mark.web_db
def test_any_list_placeholders_parse_with_psycopg3(web_pg_hook):
    """A 1-item list must not produce `IN $1` / syntax error at or near $1."""
    web_pg_hook.get_records(
        sql=SQL_PROJECT_WITH_AUTOMATIONS,
        parameters={"projects": [PROJECT_ID]},
    )
    web_pg_hook.get_records(
        sql=SQL_CVE_ID_BY_CVE_ID,
        parameters={"cve_ids": ["CVE-2024-0001"]},
    )
    web_pg_hook.get_records(
        sql=SQL_CVE_TRACKER_STATUS_BATCH,
        parameters={"project_ids": [PROJECT_ID], "cve_ids": ["CVE-2024-0001"]},
    )
    web_pg_hook.get_records(
        sql=SQL_NOTIFICATION_BY_IDS,
        parameters={"notification_ids": [NOTIFICATION_ID]},
    )
    web_pg_hook.run(
        sql=SQL_UPDATE_AUTOMATION_LAST_EXECUTION_AT,
        parameters={
            "automation_ids": [AUTOMATION_ID],
            "executed_at": pendulum.datetime(2026, 12, 1, 7, 0, tz="UTC"),
        },
    )
