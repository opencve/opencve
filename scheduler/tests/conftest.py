import json
import logging
import os
import pathlib
from types import SimpleNamespace

import pytest

# AIRFLOW_HOME has to be defined before airflow imports
AIRFLOW_HOME = os.path.dirname(os.path.dirname(__file__))
os.environ["AIRFLOW_HOME"] = AIRFLOW_HOME
# Isolate tests from scheduler/airflow.cfg (opencve_scheduler), whose schema
# can lag behind the Airflow version under test.
_AIRFLOW_TEST_DB = pathlib.Path("/tmp/opencve-scheduler-unittests.db")
if _AIRFLOW_TEST_DB.exists():
    _AIRFLOW_TEST_DB.unlink()
os.environ["AIRFLOW__DATABASE__SQL_ALCHEMY_CONN"] = f"sqlite:///{_AIRFLOW_TEST_DB}"

from airflow.exceptions import AirflowSkipException
from airflow.providers.postgres.hooks.postgres import PostgresHook
from airflow.providers.redis.hooks.redis import RedisHook
from airflow.utils import db as airflow_db
from airflow.utils.state import TaskInstanceState

# Override Airflow configuration during tests
os.environ["AIRFLOW__DATABASE__LOAD_DEFAULT_CONNECTIONS"] = "False"
os.environ["AIRFLOW__CORE__LOAD_EXAMPLES"] = "False"
os.environ["AIRFLOW__CORE__UNIT_TEST_MODE"] = "True"

os.environ["AIRFLOW__OPENCVE__WEB_BASE_URL"] = "https://app.opencve.io"
os.environ["AIRFLOW__OPENCVE__MITRE_REPO_PATH"] = AIRFLOW_HOME
os.environ["AIRFLOW__OPENCVE__ADVISORIES_REPO_PATH"] = AIRFLOW_HOME
os.environ["AIRFLOW__OPENCVE__KB_REPO_PATH"] = AIRFLOW_HOME
os.environ["AIRFLOW__OPENCVE__NVD_REPO_PATH"] = AIRFLOW_HOME
os.environ["AIRFLOW__OPENCVE__VULNRICHMENT_REPO_PATH"] = AIRFLOW_HOME
os.environ["AIRFLOW__OPENCVE__REDHAT_REPO_PATH"] = AIRFLOW_HOME
os.environ["AIRFLOW__OPENCVE__START_DATE"] = "2024-01-01"
os.environ["AIRFLOW__OPENCVE__START_DATE_SUMMARIZE_REPORTS"] = "2024-01-01"
os.environ["AIRFLOW__OPENCVE__START_DATE_SYNC_WEAKNESSES"] = "2026-06-08"
os.environ["AIRFLOW__OPENCVE__NOTIFICATION_REQUEST_TIMEOUT"] = "5"

os.environ["AIRFLOW__OPENCVE__DEVELOPMENT_MODE"] = "False"
os.environ.setdefault(
    "AIRFLOW_CONN_OPENCVE_POSTGRES",
    "postgresql://opencve:opencve@localhost:5432/opencve",
)
os.environ["AIRFLOW_CONN_OPENCVE_REDIS"] = "redis://localhost:6379"


@pytest.fixture(scope="session", autouse=True)
def _init_airflow_test_db():
    airflow_db.initdb()


@pytest.fixture(autouse=True)
def process_markers(request, web_pg_hook, web_redis_hook):
    node = request.node

    # Reset Airflow database
    airflow_db_marker = node.get_closest_marker("airflow_db")
    if airflow_db_marker:
        airflow_db.resetdb()

    # Reset Web database
    web_db_marker = node.get_closest_marker("web_db")
    if web_db_marker:
        sql_query = (
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema='public' AND table_type='BASE TABLE';"
        )

        tables = [r[0] for r in web_pg_hook.get_records(sql_query)]
        web_pg_hook.run(f'TRUNCATE TABLE {",".join(tables)} RESTART IDENTITY CASCADE;')

    # Reset Redis database
    redis_db_marker = node.get_closest_marker("web_redis")
    if redis_db_marker:
        web_redis_hook.flushall()


@pytest.fixture(scope="session")
def web_pg_hook():
    return PostgresHook(postgres_conn_id="opencve_postgres")


@pytest.fixture(scope="session")
def web_redis_hook():
    return RedisHook(redis_conn_id="opencve_redis").get_conn()


@pytest.fixture(scope="session")
def tests_path():
    return pathlib.Path(__file__).parent.resolve()


@pytest.fixture(scope="function")
def open_file():
    def _open_file(name):
        with open(pathlib.Path(__file__).parent.resolve() / "data" / name) as f:
            return json.load(f)

    return _open_file


@pytest.fixture(scope="function")
def run_dag_task():
    """Call a @task function with an explicit data interval.

    Airflow 3's SDK DAG has no create_dagrun(), and DagRun execution goes
    through the task supervisor. These tests only need the function, the
    interval, and the skip/success state.
    """

    def _run_dag_task(task_fn, start, end, params=None):
        context = {
            "data_interval_start": start,
            "data_interval_end": end,
            "params": params or {},
        }
        try:
            task_fn.function(**context)
        except AirflowSkipException as exc:
            # The task runner used to log the skip reason; tests still assert it.
            logging.getLogger("airflow.task").info("%s", exc)
            return SimpleNamespace(state=TaskInstanceState.SKIPPED)
        return SimpleNamespace(state=TaskInstanceState.SUCCESS)

    return _run_dag_task


@pytest.fixture(scope="function")
def override_conf():
    def _override_conf(section, key, value):
        full_key = f"AIRFLOW__{section.upper()}__{key.upper()}"
        os.environ[full_key] = value

    return _override_conf


@pytest.fixture(scope="function")
def override_confs(override_conf):
    def _override_confs(section, data):
        for key, value in data.items():
            override_conf(section, key, value)

    return _override_confs
