ARG NODE_BASE=docker.m.daocloud.io/library/node:24-bookworm-slim
FROM ${NODE_BASE}

# python3 for the deterministic rule engine; debian mirrors for CN build speed
RUN sed -i 's|deb.debian.org|mirrors.aliyun.com|g' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true \
 && apt-get update \
 && apt-get install -y --no-install-recommends python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Pi coding agent (runtime does not install anything)
RUN npm config set registry https://registry.npmmirror.com \
 && npm install -g --ignore-scripts @earendil-works/pi-coding-agent@1.7.0 \
 && npm cache clean --force

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PYTHONPATH=/opt/contest \
    PI_BIN=/usr/local/bin/pi

WORKDIR /workspace
COPY submission_agent /opt/contest/submission_agent

USER root
ENTRYPOINT ["python3", "-m", "submission_agent.runner"]
