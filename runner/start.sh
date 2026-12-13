#!/usr/bin/env bash
# =============================================================================
# runner/start.sh — NK-GATE Hardened Runner Entrypoint
#
# Registers the runner via GitHub's official config.sh (reusing persisted
# credentials in /home/runner/.runner-state across restarts in persistent mode,
# or running --ephemeral one-shot jobs in ephemeral mode), then execs run.sh.
#
# Post-job workspace & DinD cleanup is triggered natively by GitHub Actions via
# ACTIONS_RUNNER_HOOK_JOB_COMPLETED=/opt/ci/job-done.sh.
# =============================================================================
set -euo pipefail

: "${RUNNER_URL:?ERROR: RUNNER_URL must be set (e.g. https://github.com/YourOrg)}"

RUNNER_NAME="${RUNNER_NAME:-nk-gate-$(hostname)}"
RUNNER_WORKDIR="${RUNNER_WORKDIR:-/home/runner/_work}"
RUNNER_LABELS="${RUNNER_LABELS:-self-hosted,linux,x64,ci-x64,ci-linux}"
RUNNER_GROUP="${RUNNER_GROUP:-Default}"
EPHEMERAL="${EPHEMERAL:-false}"
STATE_DIR="/home/runner/.runner-state"
TOKEN_FILE="${RUNNER_TOKEN_FILE:-/ci/secrets/token}"

# ---------------------------------------------------------------------------
# 1. Wait for isolated DinD TLS client certificates
# ---------------------------------------------------------------------------
echo "[nk-gate] Waiting for DinD TLS certificates at /certs/client/ca.pem..."
MAX_WAIT=90
WAITED=0
while [[ ! -f /certs/client/ca.pem ]] && [[ ${WAITED} -lt ${MAX_WAIT} ]]; do
    sleep 2
    WAITED=$((WAITED + 2))
done

if [[ ! -f /certs/client/ca.pem ]]; then
    echo "[nk-gate] ERROR: DinD TLS certificates not available after ${MAX_WAIT}s" >&2
    exit 1
fi

for _ in $(seq 1 15); do
    if docker info >/dev/null 2>&1; then
        break
    fi
    sleep 2
done
docker info >/dev/null 2>&1 || {
    echo "[nk-gate] ERROR: Cannot reach isolated DinD daemon at ${DOCKER_HOST}" >&2
    exit 1
}
echo "[nk-gate] Isolated DinD connection OK (${DOCKER_HOST})"

# ---------------------------------------------------------------------------
# 2. Ensure shared warm cache & state directories exist
# ---------------------------------------------------------------------------
mkdir -p /ci/cache/toolcache /ci/cache/pip /ci/cache/npm /ci/cache/pnpm "${RUNNER_WORKDIR}" "${STATE_DIR}"

# Restore persisted registration files if present (persistent mode)
if [[ "${EPHEMERAL}" != "true" ]] && [[ -f "${STATE_DIR}/.runner" ]] && [[ -f "${STATE_DIR}/.credentials" ]]; then
    cp -f "${STATE_DIR}/.runner" /home/runner/.runner
    cp -f "${STATE_DIR}/.credentials" /home/runner/.credentials
    [[ -f "${STATE_DIR}/.credentials_rsaparams" ]] && cp -f "${STATE_DIR}/.credentials_rsaparams" /home/runner/.credentials_rsaparams
fi

# ---------------------------------------------------------------------------
# 3. Register runner if not yet configured (or always in ephemeral mode)
# ---------------------------------------------------------------------------
if [[ "${EPHEMERAL}" == "true" ]] || [[ ! -f /home/runner/.runner ]]; then
    REG_TOKEN="${RUNNER_TOKEN:-}"
    if [[ -z "${REG_TOKEN}" ]] && [[ -r "${TOKEN_FILE}" ]]; then
        REG_TOKEN="$(tr -d '[:space:]' < "${TOKEN_FILE}")"
    fi

    if [[ -z "${REG_TOKEN}" ]]; then
        echo "[nk-gate] Waiting for registration token (${TOKEN_FILE} or RUNNER_TOKEN env)..."
        while [[ ! -s "${TOKEN_FILE}" ]]; do
            sleep 5
        done
        REG_TOKEN="$(tr -d '[:space:]' < "${TOKEN_FILE}")"
    fi

    CONFIG_ARGS=(
        --unattended
        --replace
        --url "${RUNNER_URL}"
        --token "${REG_TOKEN}"
        --name "${RUNNER_NAME}"
        --labels "${RUNNER_LABELS}"
        --work "${RUNNER_WORKDIR}"
        --disableupdate
    )

    # --runnergroup is supported for org-level runners; omit for single-repo URLs
    if [[ "${RUNNER_URL}" =~ ^https://github\.com/[^/]+/?$ ]]; then
        CONFIG_ARGS+=(--runnergroup "${RUNNER_GROUP}")
    fi

    if [[ "${EPHEMERAL}" == "true" ]]; then
        CONFIG_ARGS+=(--ephemeral)
    fi

    echo "[nk-gate] Registering runner '${RUNNER_NAME}' with labels '${RUNNER_LABELS}'..."
    /home/runner/config.sh "${CONFIG_ARGS[@]}"
    unset REG_TOKEN RUNNER_TOKEN

    if [[ "${EPHEMERAL}" != "true" ]]; then
        cp -f /home/runner/.runner "${STATE_DIR}/.runner"
        cp -f /home/runner/.credentials "${STATE_DIR}/.credentials"
        [[ -f /home/runner/.credentials_rsaparams ]] && cp -f /home/runner/.credentials_rsaparams "${STATE_DIR}/.credentials_rsaparams"
    fi
else
    echo "[nk-gate] Reusing existing registration for '${RUNNER_NAME}'."
fi

echo "=============================================="
echo " NK-GATE Runner: ${RUNNER_NAME}"
echo " Mode:           $([[ "${EPHEMERAL}" == "true" ]] && echo "EPHEMERAL" || echo "PERSISTENT (hook-cleaned)")"
echo " Labels:         ${RUNNER_LABELS}"
echo " Docker:         ${DOCKER_HOST} (TLS isolated)"
echo "=============================================="

export ACTIONS_RUNNER_HOOK_JOB_COMPLETED="/opt/ci/job-done.sh"
exec /home/runner/run.sh
