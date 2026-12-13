# THREAT MODEL — NK-GATE

**Scope:** Self-hosted GitHub Actions runner fleet deployed on operator-owned
Linux/KVM hardware, plus the push/PR security gate workflows shipped in this
repository.

**Out of scope:** GitHub's own infrastructure (SaaS), operator workstation
security, physical security of the hypervisor host, and the security of
third-party container registries beyond pinning guidance.

**Trust boundaries:**

```
[GitHub SaaS] ──(outbound-only HTTPS)──> [Hypervisor Host] ──(virbr-ci NAT)──> [Runner VM]
                                              │
                                              ├── nftables hard-DROP zone (RFC1918 + v6)
                                              └── [dind sidecar container, TLS, no host socket]
```

**Assumptions:**
- The hypervisor host is trusted; everything inside a runner VM is NOT.
- Any PR from a fork is fully attacker-controlled input.
- GitHub Actions workflow YAML in untrusted PRs is attacker-controlled input.
- The runner VM will eventually execute malicious code. Design for *when*,
  not *if*.

---

## 1. Untrusted Code Execution / Fork PRs (STRIDE: Tampering, Elevation of Privilege)

### Attack surface
A pull request from a fork on a public repo can execute arbitrary code in the
workflow context. Historically this has led to runner compromise, secret
exfiltration (`GITHUB_TOKEN`, cloud creds), and workflow injection via
`pull_request_target` misuse.

### Why this is catastrophic on self-hosted runners
GitHub-hosted runners are ephemeral and network-sandboxed by GitHub. A
**self-hosted runner attached to a public repo is a standing invitation**:
GitHub explicitly warns that forks can run workflows that "compromise the
runner or exfiltrate secrets." A compromised self-hosted runner persists,
holds network position, and may hold credentials.

### Mandatory controls (non-negotiable)
1. **`Require approval for all outside collaborators`** — set in
   *Settings → Actions → Fork pull request workflows*. No first-time or
   outside-contributor workflow runs without human approval. Review the diff
   of the workflow file itself before approving.
2. **Separate runner groups** — fork/untrusted PRs may ONLY target a runner
   group with:
   - No access to organization/private repos.
   - No access to secrets (empty secret allowlist).
   - Distinct labels (e.g., `untrusted-fork`) so trusted jobs can never
     schedule onto them.
3. **Ephemeral mode** — runners are registered per-job and deregistered on
   completion (`--ephemeral`). No state survives a job. A compromised runner
   cannot be reused or re-queued by an attacker.
4. **Never use `pull_request_target` with a checkout of the PR head.** If
   privileged workflows must run on PRs, check out the *base* ref and treat
   PR content as data, never as code.
5. **`GITHUB_TOKEN` permissions default-deny** (`permissions: {}` at workflow
   level; grant per-job minimum).

### Residual risk
An approved-but-malicious PR can still execute inside the untrusted runner VM.
This is why the network and hypervisor controls in §2 and §3 exist: the blast
radius is a disposable VM with no route anywhere.

---

## 2. LAN Lateral Movement & Cloud Metadata SSRF (STRIDE: Information Disclosure, Elevation of Privilege)

### Attack surface
A runner VM (or malicious job inside it) scanning the operator's LAN:
- RFC1918 ranges (10/8, 172.16/12, 192.168/16), link-local (169.254/16 —
  **cloud metadata endpoints** such as 169.254.169.254), and IPv6 ULA/link-local.
- Typical payoff: cloud IAM credentials via metadata SSRF, pivot into internal
  services (databases, admin panels, hypervisor management UIs).

### Controls
1. **Dedicated libvirt NAT bridge `virbr-ci`** — runner VMs attach ONLY to a
   purpose-built NAT network. They are never bridged onto the host's physical
   LAN interface. The host NATs outbound; nothing inbound is forwarded.
2. **Hypervisor-enforced nftables hard DROP** — the host firewall drops all
   traffic from `virbr-ci` to RFC1918, link-local (incl. 169.254.169.254),
   loopback-sourced, and IPv6 private/link-local destinations. This is
   enforced **in the hypervisor kernel**, outside the guest.

   **Why this is immune to root compromise inside the runner VM:** the guest
   cannot alter host nftables rules. Even `root` in the VM cannot remove the
   filter, disable it, or route around it — the packets are dropped by the
   host's netfilter hooks before they ever leave the bridge. This is the
   single most important property of the NK-GATE architecture.

3. **Outbound allowlist** — egress from `virbr-ci` is restricted to what CI
   actually needs (e.g., github.com, package registries) via destination
   FQDN/IP allowlisting where feasible; default-deny otherwise.
4. **No cloud metadata route** — if the host itself runs in a cloud, the
   metadata endpoint is unreachable from `virbr-ci` by rule; jobs needing
   cloud creds receive them via short-lived OIDC tokens, not metadata.

### Verification
```bash
# From inside a runner VM — all MUST fail/timeout:
curl -m 3 http://169.254.169.254/latest/meta-data/   # cloud metadata
curl -m 3 http://192.168.1.1/                        # LAN gateway
curl -m 3 http://10.0.0.1/                           # RFC1918
ping -c1 -W2 172.16.0.1                              # RFC1918
curl -m 3 -g 'http://[fe80::1%25eth0]/'              # v6 link-local
```
CI gate `network-isolation-verify` runs these checks on every runner image
build and fails the pipeline if any succeeds.

---

## 3. Host/Hypervisor Escape & Docker Socket Breakout (STRIDE: Elevation of Privilege, Tampering)

### Attack surface
- Container escape from the job container → host filesystem, host Docker
  socket, other containers.
- VM escape from runner guest → hypervisor host.
- Privilege escalation via mounted host resources.

### Controls
1. **KVM hardware virtualization** — runners are full KVM guests, not
   containers on the host. A guest kernel exploit must additionally defeat
   KVM/QEMU (and ideally SELinux sVirt) to touch the host. Containers are
   never used as the primary isolation boundary for untrusted code.
2. **NO host `/var/run/docker.sock` mount — ever.** The classic
   self-hosted-runner footgun (mounting the host socket into the job) grants
   root on the hypervisor to any job. NK-GATE forbids it outright.
3. **Isolated `docker:dind` sidecar with TLS** — jobs needing Docker get a
   dedicated DinD sidecar:
   - `DOCKER_TLS_CERTDIR` enforced; `DOCKER_HOST=tcp://dind:2376` with
     mutual TLS. No unauthenticated `:2375`.
   - The DinD daemon is itself unprivileged-adjacent: `--privileged` is
     scoped to the sidecar container only, on the job's ephemeral network,
     destroyed with the job.
   - The sidecar's daemon has no access to the host's images, volumes, or
     socket. A job can only damage its own throwaway DinD instance.
4. **Container hardening (all job + sidecar containers):**
   - `security-opt: no-new-privileges:true`
   - `cap_drop: [ALL]`, add back only explicitly required caps.
   - `read_only: true` rootfs where the image allows; writable tmpfs only.
   - `pids_limit`, `mem_limit`, `cpus` — resource ceilings to blunt
     cryptojacking and fork-bomb DoS.
   - `user:` non-root UID where the image supports it.
5. **Hypervisor host hardening:** SELinux/AppArmor enforcing, sVirt for
   QEMU, unattended security updates, SSH key-only + management interface
   NOT reachable from `virbr-ci`, no container runtime on the bare host for
   untrusted workloads.

### Residual risk
A KVM/QEMU 0-day escape is out of scope for any blueprint. Mitigation is
defense-in-depth (sVirt, minimal host services, fast patching) and the fact
that runner VMs hold no secrets worth escaping for (§4).

---

## 4. Cross-Job Poisoning & Credential Persistence (STRIDE: Tampering, Information Disclosure)

### Attack surface
- Job A (compromised) plants artifacts, modified toolchains, or a poisoned
  cache that Job B (trusted) consumes → supply-chain pivot inside CI.
- Credentials written to disk by one job harvested by the next.
- Runner registration tokens / long-lived PATs lingering on the runner
  filesystem.

### Controls
1. **`--ephemeral` runners** — every job gets a freshly registered runner
   that deregisters itself on completion. The VM/container is then destroyed.
   No job ever runs on a "warm" runner.
2. **Per-job workspace wipe** — workspace is a fresh volume per job; caches
   are either disabled for untrusted jobs or keyed/validated (no cache
   restore across trust boundaries).
3. **tmpfs / ephemeral secrets** — secrets are injected as environment or
   short-lived files on tmpfs, never written to persistent volumes. Nothing
   sensitive persists past job teardown.
4. **Zero long-lived PATs on disk** — the runner uses the ephemeral
   registration flow; no PAT is stored on the runner host. Where a token is
   required in workflows, use the job's `GITHUB_TOKEN` or OIDC
   (`id-token: write` → short-lived cloud federation). Static cloud keys in
   repo secrets are treated as legacy debt to eliminate.
5. **Trust-boundary cache isolation** — jobs in the untrusted runner group
   never write to caches/artifacts consumed by trusted jobs.

---

## 5. Supply-Chain Attacks in GitHub Actions (STRIDE: Tampering)

### Attack surface
- Compromised or hijacked third-party Actions (tag rebasing, maintainer
  account takeover) executing attacker code in *your* trusted context.
- Malicious `post-install` scripts in npm dependencies.
- Over-privileged `GITHUB_TOKEN` enabling persistence via workflow
  modification.

### Controls
1. **Full commit-SHA pinning** — every `uses:` is pinned to a full 40-char
   commit SHA, never a tag or branch. A CI gate fails any workflow file
   containing `uses:` without `@<40-hex>`. (SHAs are annotated with the
   version in a comment for auditability.)
2. **`npm ci --ignore-scripts`** — dependency install never executes
   package lifecycle scripts. Any package genuinely requiring scripts is
   explicitly allowlisted, reviewed, and installed in a separate audited
   step.
3. **Minimal `permissions`** — top-level `permissions: contents: read`;
   per-job elevation only where provably needed (e.g., `id-token: write`
   for OIDC). No `packages: write`, `deployments: write` by default.
4. **Gate pipeline on every push/PR:**
   - **gitleaks** — secret scanning of the diff and full history.
   - **SAST** (semgrep or equivalent) — code and workflow analysis.
   - **CVE audit** (`npm audit --omit=dev` / `osv-scanner` on lockfiles and
     container images) — fail on high/critical.
   - **Workflow lint** — action-SHA pinning check + dangerous-pattern check
     (`pull_request_target` misuse, `docker.sock`, unpinned images).
5. **Container image pinning by digest** (`image@sha256:...`), never
   `:latest`.

---

## 6. Controls Matrix

| # | Threat | Attack Vector | Control | Verification Proof |
|---|--------|---------------|---------|--------------------|
| T1 | Fork PR code execution on self-hosted runner | Attacker opens PR; workflow runs without review | "Require approval for all outside collaborators" + separate untrusted runner group + `--ephemeral` | Screenshot/config export of repo settings; runner group config in `deploy/`; `runs-on: untrusted-fork` label audit |
| T2 | Secret exfiltration from fork PR | `printenv` / file read of secrets in PR job | Untrusted group has empty secret allowlist; `permissions: {}` default | Job log shows empty secret set; workflow-level `permissions: {}` enforced by CI lint |
| T3 | LAN lateral movement from runner VM | Port scan / service exploitation of operator LAN | Dedicated `virbr-ci` NAT bridge; hypervisor nftables hard-DROP of RFC1918/ULA/link-local | `network-isolation-verify` CI gate: all curl/ping probes from guest fail; nftables ruleset committed in `deploy/nftables.conf` |
| T4 | Cloud metadata SSRF (169.254.169.254) | SSRF from job to metadata endpoint | Host-level DROP of link-local from `virbr-ci`; OIDC instead of metadata creds | Probe fails with timeout; no static cloud keys in repo secrets (gitleaks gate) |
| T5 | Docker socket breakout → host root | Job mounts `/var/run/docker.sock` | Forbidden by policy; DinD sidecar with mTLS instead; no host socket anywhere | CI lint rejects `docker.sock` strings in workflows; compose files contain no socket mounts |
| T6 | Container escape / privilege escalation | Kernel exploit from job container | `no-new-privileges`, `cap_drop: ALL`, read-only rootfs, non-root user, resource limits | Compose manifests audited; `docker inspect` verification script in `deploy/verify.sh` |
| T7 | Hypervisor host compromise | VM escape via KVM/QEMU 0-day | KVM hardware isolation + SELinux sVirt + minimal host services + mgmt iface unreachable from `virbr-ci` | Host hardening checklist in `docs/HARDENING.md`; `getenforce` = Enforcing; nftables blocks mgmt from ci bridge |
| T8 | Cross-job poisoning via cache/artifacts | Job A plants payload consumed by Job B | Ephemeral runners; per-job workspace; no cache restore across trust boundaries | `--ephemeral` flag in runner unit files; cache config diff in `deploy/` |
| T9 | Credential persistence on runner | PAT/keys left on disk between jobs | Zero PATs on disk; tmpfs-only secret injection; VM destroyed post-job | `find` sweep in teardown script; no PATs in repo secrets (gitleaks) |
| T10 | Malicious third-party Action (tag rebase / takeover) | `uses: action@v4` silently retargeted | Full 40-char commit-SHA pinning enforced by CI gate | `action-pin-check` job fails any unpinned `uses:`; all workflows pass |
| T11 | Malicious npm post-install scripts | `npm install` runs attacker lifecycle script | `npm ci --ignore-scripts`; explicit reviewed allowlist for exceptions | Install logs show ignore-scripts; allowlist file reviewed in PRs |
| T12 | Over-privileged GITHUB_TOKEN abuse | Token used to modify workflows / push code | `permissions: contents: read` baseline; per-job minimal elevation | Workflow lint enforces baseline; audit of `permissions:` blocks |
| T13 | Secrets committed to repo | Developer pushes API key | gitleaks gate on every push/PR + full-history scan | `secret-scan` job green; gitleaks config committed |
| T14 | Vulnerable dependencies / images | CVE in lockfile or base image | `npm audit` / `osv-scanner` gate; images pinned by digest | `cve-audit` job fails on high/critical; digests in compose files |
| T15 | DoS of runner fleet (fork bomb, cryptojack) | Malicious job spawns unbounded processes | `pids_limit`, `mem_limit`, `cpus` on all containers; ephemeral teardown | Limits present in compose manifests; `verify.sh` inspects live containers |

---

## 7. Residual Risks & Accepted Limitations

- **KVM/QEMU 0-day escape:** accepted; mitigated by sVirt, patch cadence,
  and low-value guest contents.
- **Approved malicious PR:** human approval is the control; reviewers must
  read workflow diffs. The untrusted VM architecture caps blast radius.
- **GitHub SaaS compromise:** out of scope; OIDC short-lived tokens limit
  downstream damage.
- **Operator misconfiguration:** the blueprint ships `verify.sh` and CI
  gates that fail loudly when invariants are violated — run them.
