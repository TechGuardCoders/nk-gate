# =============================================================================
# runner/Dockerfile — NK-GATE Hardened GitHub Actions Runner Image
#
# Base: Official Microsoft GitHub Actions Runner image.
# Hardening:
#   - Runs as non-root `runner` user (no sudo, cap_drop: ALL, no-new-privileges)
#   - Pre-bakes security scanners (gitleaks, shellcheck, ruff, bandit, pip-audit)
#     and common runtime deps (Python 3, Node 22, WeasyPrint/Pango libs, Docker CLI)
#     so workflows never need `sudo apt-get`.
#   - Talks ONLY to isolated `dind` sidecar over mutual TLS (no host socket).
# =============================================================================

ARG RUNNER_VERSION=2.338.2
FROM ghcr.io/actions/actions-runner:${RUNNER_VERSION}

USER root

# Core utilities, shellcheck, Python, and PDF/WeasyPrint system libs
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        wget \
        gnupg \
        git \
        jq \
        unzip \
        zip \
        shellcheck \
        python3 \
        python3-pip \
        python3-venv \
        build-essential \
        libffi-dev \
        libpango-1.0-0 \
        libpangoft2-1.0-0 \
        libpangocairo-1.0-0 \
        libcairo2 \
        libgdk-pixbuf-2.0-0 \
        shared-mime-info \
        fonts-liberation \
        && \
    rm -rf /var/lib/apt/lists/*

# Docker CLI + Buildx + Compose plugins (client only — connects to DinD via TLS)
RUN install -m 0755 -d /etc/apt/keyrings && \
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
        -o /etc/apt/keyrings/docker.asc && \
    chmod a+r /etc/apt/keyrings/docker.asc && \
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
        https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
        > /etc/apt/sources.list.d/docker.list && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        docker-ce-cli \
        docker-buildx-plugin \
        docker-compose-plugin \
        && \
    rm -rf /var/lib/apt/lists/*

# Gitleaks (secret scanning)
ARG GITLEAKS_VERSION=8.24.0
RUN ARCH="$(dpkg --print-architecture)" && \
    GL_ARCH="$( [ "$ARCH" = "arm64" ] && echo "arm64" || echo "x64" )" && \
    curl -fsSL \
        "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" \
        | tar -xz -C /usr/local/bin gitleaks && \
    chmod 0755 /usr/local/bin/gitleaks

# Node.js 22 LTS + pnpm
ARG NODE_MAJOR=22
RUN curl -fsSL "https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key" \
        | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg && \
    echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main" \
        > /etc/apt/sources.list.d/nodesource.list && \
    apt-get update && \
    apt-get install -y --no-install-recommends nodejs && \
    npm install -g pnpm && \
    rm -rf /var/lib/apt/lists/*

# Pre-baked Python security & test tools in isolated venv on PATH
RUN python3 -m venv /opt/ci-tools && \
    /opt/ci-tools/bin/pip install --no-cache-dir --upgrade pip && \
    /opt/ci-tools/bin/pip install --no-cache-dir ruff bandit pip-audit pytest pytest-xdist

# Remove sudo privileges completely for non-root hardening
RUN rm -f /etc/sudoers.d/runner /etc/sudoers.d/* 2>/dev/null || true

# Prepare directories and scripts
RUN mkdir -p /ci/cache/toolcache /ci/cache/pip /ci/cache/npm /ci/cache/pnpm \
             /certs/client /home/runner/_work /home/runner/.runner-state /opt/ci && \
    chown -R runner:runner /ci/cache /home/runner/_work /home/runner/.runner-state /opt/ci

COPY --chown=runner:runner start.sh /opt/ci/start.sh
COPY --chown=runner:runner job-done.sh /opt/ci/job-done.sh
RUN chmod 0755 /opt/ci/start.sh /opt/ci/job-done.sh

ENV PATH="/opt/ci-tools/bin:${PATH}"
ENV DOCKER_HOST=tcp://docker:2376
ENV DOCKER_TLS_VERIFY=1
ENV DOCKER_CERT_PATH=/certs/client
ENV EPHEMERAL=false

USER runner
WORKDIR /home/runner

ENTRYPOINT ["/opt/ci/start.sh"]
