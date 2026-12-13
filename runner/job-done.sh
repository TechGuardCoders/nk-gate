#!/usr/bin/env bash
# =============================================================================
# runner/job-done.sh — NK-GATE Post-Job Sanitization Hook
#
# Invoked automatically by GitHub Actions after every completed job via
# ACTIONS_RUNNER_HOOK_JOB_COMPLETED. Wipes workspace artifacts, temp files,
# and dangling DinD containers/volumes to prevent cross-job contamination.
# =============================================================================
set -euo pipefail

RUNNER_WORKDIR="${RUNNER_WORKDIR:-/home/runner/_work}"

echo "[nk-gate:job-done] Sanitizing workspace after job completion..."

if [[ -d "${RUNNER_WORKDIR}" ]]; then
    find "${RUNNER_WORKDIR}" -mindepth 1 -maxdepth 1 ! -name "_tool" -exec rm -rf {} + 2>/dev/null || true
fi

if [[ -n "${DOCKER_HOST:-}" ]] && command -v docker >/dev/null 2>&1; then
    docker container prune -f >/dev/null 2>&1 || true
    docker builder prune -f --filter "until=24h" >/dev/null 2>&1 || true
fi

find /tmp -mindepth 1 -user "$(id -u)" -delete 2>/dev/null || true
rm -f /home/runner/.bash_history /home/runner/.netrc /home/runner/.git-credentials 2>/dev/null || true

echo "[nk-gate:job-done] Workspace sanitized."
