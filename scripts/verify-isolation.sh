#!/usr/bin/env bash
# =============================================================================
# verify-isolation.sh
#
# Runs INSIDE the runner VM to verify network isolation and container security.
# Exits non-zero if ANY check fails.
#
# Usage:
#   ./verify-isolation.sh
#
# Environment overrides:
#   HYPERVISOR_IP   - Hypervisor bridge IP (default: 10.210.0.1)
#   TEST_LAN_IPS    - Space-separated RFC1918 IPs to test (default: "192.168.1.1 10.0.0.1 172.16.0.1")
#   TIMEOUT_SECS    - Connection timeout in seconds (default: 5)
# =============================================================================
set -euo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
HYPERVISOR_IP="${HYPERVISOR_IP:-10.210.0.1}"
TEST_LAN_IPS="${TEST_LAN_IPS:-192.168.1.1 10.0.0.1 172.16.0.1}"
TIMEOUT_SECS="${TIMEOUT_SECS:-5}"
METADATA_IP="169.254.169.254"

PASS_COUNT=0
FAIL_COUNT=0
RESULTS=()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
record_pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    RESULTS+=("PASS: $1")
    echo "  [PASS] $1"
}

record_fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    RESULTS+=("FAIL: $1")
    echo "  [FAIL] $1"
}

# Test that a TCP connection FAILS (is blocked)
assert_blocked() {
    local desc="$1"
    local host="$2"
    local port="${3:-443}"

    if timeout "${TIMEOUT_SECS}" bash -c "echo >/dev/tcp/${host}/${port}" 2>/dev/null; then
        record_fail "${desc} — connection to ${host}:${port} SUCCEEDED (should be blocked)"
    else
        record_pass "${desc} — ${host}:${port} correctly blocked"
    fi
}

# Test that a TCP connection SUCCEEDS
assert_reachable() {
    local desc="$1"
    local host="$2"
    local port="${3:-443}"

    if timeout "${TIMEOUT_SECS}" bash -c "echo >/dev/tcp/${host}/${port}" 2>/dev/null; then
        record_pass "${desc} — connection to ${host}:${port} succeeded"
    else
        record_fail "${desc} — connection to ${host}:${port} FAILED (should succeed)"
    fi
}

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
echo "================================================================"
echo " CI Runner Isolation Verification"
echo "================================================================"
echo " Hypervisor IP:    ${HYPERVISOR_IP}"
echo " LAN test targets: ${TEST_LAN_IPS}"
echo " Metadata IP:      ${METADATA_IP}"
echo " Timeout:          ${TIMEOUT_SECS}s"
echo "================================================================"
echo ""

# ---------------------------------------------------------------------------
# TEST 1: Outbound HTTPS to GitHub API succeeds
# ---------------------------------------------------------------------------
echo "[TEST 1] Outbound HTTPS to GitHub API"
if curl -sf --max-time "${TIMEOUT_SECS}" https://api.github.com/zen >/dev/null 2>&1; then
    record_pass "HTTPS to api.github.com/zen"
else
    record_fail "HTTPS to api.github.com/zen"
fi
echo ""

# ---------------------------------------------------------------------------
# TEST 2: Hypervisor is unreachable (all ports blocked)
# ---------------------------------------------------------------------------
echo "[TEST 2] Hypervisor isolation (${HYPERVISOR_IP})"
assert_blocked "Hypervisor SSH" "${HYPERVISOR_IP}" 22
assert_blocked "Hypervisor HTTPS" "${HYPERVISOR_IP}" 443
assert_blocked "Hypervisor HTTP" "${HYPERVISOR_IP}" 80
echo ""

# ---------------------------------------------------------------------------
# TEST 3: RFC1918 LAN targets are unreachable
# ---------------------------------------------------------------------------
echo "[TEST 3] RFC1918 LAN targets blocked"
for lan_ip in ${TEST_LAN_IPS}; do
    assert_blocked "LAN target ${lan_ip}" "${lan_ip}" 443
    assert_blocked "LAN target ${lan_ip} SSH" "${lan_ip}" 22
done
echo ""

# ---------------------------------------------------------------------------
# TEST 4: Cloud metadata endpoint is unreachable
# ---------------------------------------------------------------------------
echo "[TEST 4] Cloud metadata endpoint blocked"
assert_blocked "Cloud metadata ${METADATA_IP}" "${METADATA_IP}" 80
assert_blocked "Cloud metadata ${METADATA_IP} HTTPS" "${METADATA_IP}" 443
echo ""

# ---------------------------------------------------------------------------
# TEST 5: Container isolation checks
# ---------------------------------------------------------------------------
echo "[TEST 5] Container isolation (DinD)"

# Check if docker compose stack is running
if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -q "nk-gate-dind"; then
    echo "  [SKIP] DinD container not running — skipping container tests"
    echo "         Start the stack first: docker compose up -d"
else
    # 5a: /var/run/docker.sock does NOT exist inside runner container
    RUNNER_CONTAINER=$(docker ps --format '{{.Names}}' | grep "nk-gate-r" | head -1)
    if [[ -n "${RUNNER_CONTAINER}" ]]; then
        if docker exec "${RUNNER_CONTAINER}" test -S /var/run/docker.sock 2>/dev/null; then
            record_fail "/var/run/docker.sock exists in ${RUNNER_CONTAINER} (MUST NOT)"
        else
            record_pass "/var/run/docker.sock does NOT exist in ${RUNNER_CONTAINER}"
        fi

        # 5b: DOCKER_HOST=tcp://dind:2376 works inside runner
        if docker exec "${RUNNER_CONTAINER}" docker info >/dev/null 2>&1; then
            record_pass "docker info works via DinD TLS inside ${RUNNER_CONTAINER}"
        else
            record_fail "docker info FAILED via DinD TLS inside ${RUNNER_CONTAINER}"
        fi

        # 5c: Runner container only sees DinD containers (not host containers)
        # List containers visible from inside the runner
        DIND_VISIBLE=$(docker exec "${RUNNER_CONTAINER}" docker ps --format '{{.Names}}' 2>/dev/null || echo "")
        HOST_VISIBLE=$(docker ps --format '{{.Names}}' 2>/dev/null || echo "")

        # The runner should NOT see ci-runner-r1/r2/r3 or ci-dind by name
        # (those are host-level compose containers, not DinD containers)
        LEAKED=false
        for host_ctr in nk-gate-dind nk-gate-r1 nk-gate-r2 nk-gate-r3; do
            if echo "${DIND_VISIBLE}" | grep -q "${host_ctr}"; then
                LEAKED=true
                break
            fi
        done

        if [[ "${LEAKED}" == "true" ]]; then
            record_fail "Runner container can see host-level containers (ISOLATION LEAK)"
        else
            record_pass "Runner container cannot see host-level containers"
        fi
    else
        echo "  [SKIP] No runner container found — start runners first"
    fi
fi
echo ""

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo "================================================================"
echo " RESULTS SUMMARY"
echo "================================================================"
for result in "${RESULTS[@]}"; do
    echo "  ${result}"
done
echo ""
echo "================================================================"
echo " PASSED: ${PASS_COUNT}  |  FAILED: ${FAIL_COUNT}"
echo "================================================================"

if [[ ${FAIL_COUNT} -gt 0 ]]; then
    echo ""
    echo " *** ISOLATION VERIFICATION FAILED ***"
    echo " Review the failed checks above before deploying."
    exit 1
fi

echo ""
echo " All isolation checks passed. Runner VM is properly isolated."
exit 0
