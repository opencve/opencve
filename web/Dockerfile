FROM python:3.13-slim-trixie AS base

# Source
FROM base AS source

ARG OPENCVE_REPOSITORY="https://github.com/opencve/opencve.git"
ARG OPENCVE_VERSION="master"

RUN apt-get update && apt-get upgrade -y && apt-get install -y \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ARG OPENCVE_GIT_SHA=unknown

RUN git clone --depth 1 -b "${OPENCVE_VERSION}" --single-branch "${OPENCVE_REPOSITORY}" \
    && echo "OPENCVE_GIT_SHA=${OPENCVE_GIT_SHA}"

# Builder
FROM base AS builder

RUN python3 -m venv /app/venv

ENV PATH="/app/venv/bin:$PATH"

RUN python3 -m pip install --upgrade pip

# Copy only requirements.txt from the clone, so a code change reuses the cached pip layer.
COPY --from=source /app/opencve/web/requirements.txt /app/requirements.txt

RUN python3 -m pip install -r /app/requirements.txt

# OpenCVE Image
FROM base

ARG OPENCVE_REPOSITORY
ARG OPENCVE_VERSION
ARG GUNICORN_CMD_ARGS

LABEL name="opencve"
LABEL maintainer="dev@opencve.io"
LABEL url="${OPENCVE_REPOSITORY}"

COPY --from=builder /app/venv /app/venv
COPY --from=source /app/opencve/web /app/opencve/web

ENV PATH="/app/venv/bin:$PATH"
ENV GUNICORN_CMD_ARGS="${GUNICORN_CMD_ARGS}"
ENV OPENCVE_VERSION="${OPENCVE_VERSION}"

WORKDIR /app/opencve/web/

EXPOSE 8000

ENTRYPOINT ["gunicorn", "opencve.wsgi"]
CMD ["-b" ,"0.0.0.0:8000"]
