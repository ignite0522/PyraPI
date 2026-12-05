ARG NODE_BASE=docker.m.daocloud.io/library/node:24-bookworm-slim
FROM ${NODE_BASE}

# python3 for the deterministic rule engine; ripgrep for opencode's grep tool; CN mirrors for speed
RUN sed -i 's|deb.debian.org|mirrors.aliyun.com|g' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true \
 && apt-get update \
 && apt-get install -y --no-install-recommends python3 ca-certificates ripgrep \
 && rm -rf /var/lib/apt/lists/*

# opencode CLI (native OpenAI-compatible client; no protocol proxy needed)
RUN npm config set registry https://registry.npmmirror.com \
 && npm install -g opencode-ai@1.19.6 \
 && npm cache clean --force

# opencode npm-installs provider packages and ripgrep at first use; the contest container has
# NO network, so install them here into the exact dirs opencode looks at, and copy them per run.
RUN mkdir -p /opt/opencode-home/.config/opencode /opt/opencode-home/.cache/opencode/bin \
 && cd /opt/opencode-home/.config/opencode \
 && npm init -y >/dev/null \
 && npm install --no-audit --no-fund @ai-sdk/openai-compatible \
 && ln -sf /usr/bin/rg /opt/opencode-home/.cache/opencode/bin/rg \
 && test -d node_modules/@ai-sdk/openai-compatible \
 && test -x /opt/opencode-home/.cache/opencode/bin/rg

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PYTHONPATH=/opt/contest \
    OPENCODE_BIN=/usr/local/bin/opencode \
    OPENCODE_DISABLE_AUTOUPDATE=1 \
    OPENCODE_PREWARMED_HOME=/opt/opencode-home

WORKDIR /workspace
COPY submission_agent /opt/contest/submission_agent

USER root
ENTRYPOINT ["python3", "-m", "submission_agent.runner"]
