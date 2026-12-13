# QUICKSTART — NK-GATE Operator Runbook

> Target: Ubuntu 24.04 KVM host · libvirt · nftables · GitHub Actions self-hosted runners

---

## Prerequisites

- Ubuntu 24.04 KVM host (`kvm`, `libvirt`, `qemu-kvm`, `virt-manager` or `virsh`)
- `nftables` (`nft`)
- `git`, `curl`, `gh` CLI (authenticated)
- A GitHub org (`TechGuardCoders`) or repo with Actions enabled
- A dedicated `virbr-ci` NAT network (isolated from your LAN)

---

## Step 1 — Hypervisor isolation (`virbr-ci` + `tg-ci-fw.nft`)

Create an isolated NAT network:

```bash
# Define virbr-ci (isolated NAT, no LAN bridge)
virsh net-define virbr-ci.xml
virsh net-start virbr-ci
virsh net-autostart virbr-ci
```

`virbr-ci.xml` (template):

```xml
<network>
  <name>virbr-ci</name>
  <forward mode='nat'/>
  <bridge name='virbr-ci' stp='on' delay='0'/>
  <ip address='192.168.250.1' netmask='255.255.255.0'>
    <dhcp>
      <range start='192.168.250.100' end='192.168.250.200'/>
    </dhcp>
  </ip>
</network>
```

Apply the RFC1918 DROP ruleset:

```bash
sudo cp tg-ci-fw.nft /etc/nftables.d/tg-ci-fw.nft
sudo nft -f /etc/nftables.d/tg-ci-fw.nft
sudo systemctl enable --now nftables
```

`tg-ci-fw.nft` (template — adjust the VM subnet to match your `virbr-ci`):

```nft
table inet tg_ci {
    chain forward {
        type filter hook forward priority 0; policy drop;

        ct state established,related accept

        # Drop RFC1918 destinations from the CI VM subnet
        ip saddr 192.168.250.0/24 ip daddr 10.0.0.0/8        drop
        ip saddr 192.168.250.0/24 ip daddr 172.16.0.0/12     drop
        ip saddr 192.168.250.0/24 ip daddr 192.168.0.0/16    drop
        ip saddr 192.168.250.0/24 ip daddr 169.254.0.0/16    drop
        ip saddr 192.168.250.0/24 ip daddr 127.0.0.0/8       drop

        # Allow outbound internet (GitHub, package registries)
        ip saddr 192.168.250.0/24 accept
    }
}
```

> **Verify:** from inside the VM, `curl` to any RFC1918 address must fail.

---

## Step 2 — Provision `runner01`

```bash
# Create the VM (Ubuntu 24.04 cloud image)
virt-install \
  --name runner01 \
  --memory 8192 \
  --vcpus 4 \
  --disk path=/var/lib/libvirt/images/runner01.qcow2,size=40 \
  --os-variant ubuntu24.04 \
  --network network=virbr-ci \
  --graphics none \
  --console pty,target_type=serial \
  --import \
  --noautoconsole
```

Inside the VM:

```bash
# Non-root user (no sudo for CI jobs)
sudo adduser ci-runner
sudo usermod -aG docker ci-runner   # only if DinD sidecar is used
```

---

## Step 3 — Configure `.env`

```bash
# /etc/tg-ci/.env (mode 600, owned by ci-runner)
GITHUB_REPO=TechGuardCoders/nk-gate
GITHUB_ORG=TechGuardCoders
RUNNER_NAME=runner01
RUNNER_GROUP=ci-bastion
RUNNER_TOKEN_FILE=/etc/tg-ci/runner-token.txt
DOCKER_TLS_DIR=/etc/tg-ci/docker-tls
```

> **Never commit `.env`.** It contains short-lived tokens and TLS material.

---

## Step 4 — Register runners (org-level or repo-level, no long-lived PATs)

**Org-level (recommended for shared bastion):**

```bash
# Short-lived registration token (expires ~1 hour)
TOKEN=$(gh api -X POST /orgs/TechGuardCoders/actions/runners/registration-token \
  --jq '.token')

# Register (run inside the VM as ci-runner)
./config.sh \
  --url https://github.com/TechGuardCoders/nk-gate \
  --token "$TOKEN" \
  --name runner01 \
  --labels ci-bastion \
  --ephemeral
```

**Repo-level (no org token needed):**

```bash
TOKEN=$(gh api -X POST /repos/TechGuardCoders/nk-gate/actions/runners/registration-token \
  --jq '.token')
```

> **Do not** save a long-lived PAT. Registration tokens are short-lived by design. Rotate and revoke on a schedule.

---

## Step 5 — Verify zero-LAN isolation

```bash
# Run inside the VM (as ci-runner)
./verify-isolation.sh
```

`verify-isolation.sh` (template):

```bash
#!/bin/bash
set -euo pipefail

echo "Testing RFC1918 reachability..."
for ip in 10.0.0.1 172.16.0.1 192.168.1.1 192.168.250.1; do
  if timeout 5 curl -s -o /dev/null "http://$ip"; then
    echo "FAIL: $ip reachable"
    exit 1
  else
    echo "OK: $ip unreachable"
  fi
done

echo "Testing outbound internet (GitHub)..."
curl -s -o /dev/null https://github.com && echo "OK: outbound internet"
```

> **Pass criteria:** all RFC1918 addresses unreachable; outbound internet reachable.

---

## Step 6 — Hook up `secure-push-gate.yml`

Create `.github/workflows/secure-push-gate.yml` in your repo:

```yaml
name: secure-push-gate
on:
  pull_request:
  push:
    branches: [main]

jobs:
  gate:
    uses: TechGuardCoders/nk-gate/.github/workflows/secure-push-gate.yml@main
    with:
      runner: ci-bastion
      gitleaks: true
      sast: true
      cve-audit: true
      workflow-lint: true
      parallel-tests: true
      container-smoke: true
```

Add the gate as a **required status check** in branch protection.

---

## Troubleshooting

### DNS
- **Symptom:** `curl: (6) Could not resolve host`
- **Fix:** ensure the VM's `/etc/resolv.conf` points to the NAT resolver (e.g., `192.168.250.1`), or set `dns_servers` in the VM's network config. Do not hardcode external DNS.

### DinD TLS cert permissions
- **Symptom:** `docker:dind` fails with `permission denied` on cert files
- **Fix:** certs must be mode `600`, owned by `ci-runner` (or the DinD container user). Never world-readable. Regenerate with `openssl` if permissions are wrong.

### Cache cleanup
- **Symptom:** VM disk fills; runner jobs fail with `no space left`
- **Fix:** prune runner caches and Docker layers:
  ```bash
  # Inside VM
  docker system prune -af
  rm -rf /home/ci-runner/.cache
  ```
  Schedule via cron (e.g., weekly).

### Re-registering expired runners
- **Symptom:** runner shows `offline` / `expired`
- **Fix:** registration tokens expire (~1 hour). Re-register:
  ```bash
  TOKEN=$(gh api -X POST /orgs/TechGuardCoders/actions/runners/registration-token --jq '.token')
  ./config.sh --url https://github.com/TechGuardCoders/nk-gate --token "$TOKEN" --name runner01 --ephemeral
  ```
  Remove stale runners from the org/repo settings first.
```

---

**Notes for the operator:**
- The `virbr-ci.xml`, `tg-ci-fw.nft`, and `verify-isolation.sh` templates above are illustrative — adapt the subnet, VM name, and paths to your environment before production use.
- The `secure-push-gate.yml` reusable workflow is referenced as `TechGuardCoders/nk-gate/.github/workflows/secure-push-gate.yml@main` — publish it in the repo before wiring it into downstream repos.
- This is a defensive-security architecture; it does not replace a full threat model. Review your own environment before deploying.
