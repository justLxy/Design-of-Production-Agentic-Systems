# Image for vulnagent (HW3). The agent Job, the test Pod and the MCP Deployment all use it:
# the Job runs `vulnagent ...` and the Deployment runs `python -m vulnagent.server`.
#
#   docker build -t vulnagent:hw3 .
FROM python:3.12-slim
# tini runs as PID 1 and starts the agent as its child, so `kill -9 <agent pid>` reaches
# the agent (the kernel ignores SIGKILL to PID 1 from inside the container).
# procps gives pgrep and kill for the kill tests.
RUN apt-get update && apt-get install -y --no-install-recommends tini procps \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir -r /app/requirements.lock
COPY pyproject.toml config.schema.json report.schema.json trace.schema.json /app/
COPY src /app/src
RUN pip install --no-cache-dir --no-deps -e /app \
 && useradd -u 1000 -m agent
# The root file system is read-only in the cluster: no .pyc files, and HOME is the /tmp volume.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp SYSTEM_PYTHON=/usr/local/bin/python3.12
USER 1000
WORKDIR /app
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["vulnagent", "--help"]
