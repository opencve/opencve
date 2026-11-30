### Airflow 3 upgrade (read this before you upgrade)

This release moves the OpenCVE scheduler from **Apache Airflow 2.10** to **Apache Airflow 3.4** (Python 3.13).

The usual upgrade command does **not** change. Back up PostgreSQL yourself, then run:

```bash
cd docker
./install.sh -r v3.2.0 upgrade
```

(`-y` still skips the confirmation prompt. Replace `v3.2.0` with this release tag.)

See also the [upgrade documentation](https://docs.opencve.io/deployment/operations/#upgrade).

#### What you must do

1. **Dump PostgreSQL** before running `upgrade`. The script only prints a reminder; it does not take a backup. Airflow metadata and OpenCVE data share the same database, so this dump is your rollback.

2. **Keep `docker/.env`**. `upgrade` does not replace it (it only updates `OPENCVE_VERSION`). Do **not** change `AIRFLOW__CORE__FERNET_KEY`: existing Airflow connections are encrypted with it.

3. **Keep `scheduler/airflow.cfg`**, especially the `[opencve]` section (`start_date`, repository paths, SMTP, LLM, …) and `fernet_key`.

4. **Optional:** copy the new Airflow 3 lines from [`docker/conf/.env.example`](../docker/conf/.env.example) into `docker/.env` if you want them explicit. If you skip this, Compose still applies the same defaults so a 2.x `.env` can boot:

   ```bash
   AIRFLOW__CORE__AUTH_MANAGER=airflow.providers.fab.auth_manager.fab_auth_manager.FabAuthManager
   AIRFLOW__CORE__EXECUTION_API_SERVER_URL=http://airflow-apiserver:8080/execution/
   AIRFLOW__API_AUTH__JWT_SECRET=opencve_airflow_jwt_secret
   AIRFLOW__API_AUTH__JWT_ISSUER=airflow
   AIRFLOW__CORE__CREATE_CRON_DATA_INTERVALS=True
   ```

   You can change `JWT_SECRET` to any long random string; it must be the **same** for every Airflow container. It is not your UI password.

5. Run `./install.sh -r v3.2.0 upgrade` from `docker/` as usual. Type `yes` when asked (unless you use `-y`).

6. After the script finishes, open the Airflow UI (same port as before, `AIRFLOW_WEBSERVER_PORT`). Confirm DAGs are unpaused and the next `opencve` hourly run starts after the last completed interval — it should not replay history already stored in Airflow.

#### What the script already does

- Pauses OpenCVE DAGs, waits for running runs (warning after 5 minutes, then continues).
- Stops Airflow 2 processes (including the old `airflow-webserver` container) before migrating the schema.
- Rebuilds images, runs Django migrations and `collectstatic`.
- Starts Airflow 3 (`airflow-init` runs `db migrate`, then api-server, dag-processor, scheduler, worker) and removes the obsolete webserver container.
- Recreates `opencve_postgres` / `opencve_redis` connections and unpauses all managed DAGs, same as previous releases.

Existing DAG runs stay in the database. Hourly and daily schedules keep the same data intervals as Airflow 2 (`CREATE_CRON_DATA_INTERVALS=True`). The scheduler continues from the last recorded run; it does not rebuild CVE history from your original `start_date`.

#### What changed in the stack

| Airflow 2 | Airflow 3 |
| --- | --- |
| `airflow-webserver` | `airflow-apiserver` (same host port) |
| DAG parsing in the scheduler | extra `airflow-dag-processor` service |
| Built-in FAB | FAB via the official provider (same `airflow` / `airflow` login by default) |

#### If something goes wrong

Stop the stack, restore your PostgreSQL dump, and redeploy the **previous** OpenCVE release. Do not rely on `airflow db downgrade`.
