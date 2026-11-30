ARG AIRFLOW_VERSION="3.4.0"
ARG PYTHON_VERSION="3.13"
ARG AIRFLOW_IMAGE="apache/airflow:slim-${AIRFLOW_VERSION}-python${PYTHON_VERSION}"

FROM ${AIRFLOW_IMAGE} AS builder

USER root

RUN apt-get update \
    && ACCEPT_EULA=Y apt-get install -y \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ARG OPENCVE_REPOSITORY="https://github.com/opencve/opencve.git"
ARG OPENCVE_VERSION="master"
ARG OPENCVE_GIT_SHA=unknown

RUN git clone --depth 1 -b "${OPENCVE_VERSION}" --single-branch "${OPENCVE_REPOSITORY}" \
    && echo "OPENCVE_GIT_SHA=${OPENCVE_GIT_SHA}"

FROM ${AIRFLOW_IMAGE}

USER root

RUN apt-get update \
    && ACCEPT_EULA=Y apt-get upgrade -y \
    && ACCEPT_EULA=Y apt-get install -y \
    git \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder --chown=airflow:root /app/opencve/scheduler/requirements.txt /requirements.txt

USER airflow

ARG AIRFLOW_VERSION
ARG PYTHON_VERSION

RUN mkdir -p /home/airflow/repositories \
    && pip install --no-cache-dir \
        -r /requirements.txt \
        --constraint "https://raw.githubusercontent.com/apache/airflow/constraints-${AIRFLOW_VERSION}/constraints-${PYTHON_VERSION}.txt"

ARG OPENCVE_VERSION="master"

ENV OPENCVE_VERSION=${OPENCVE_VERSION}

COPY --from=builder --chown=airflow:root /app/opencve/scheduler/dags/ /opt/airflow/dags/
