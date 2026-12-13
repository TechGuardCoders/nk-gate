# SECURITY.md — NK-GATE

## Security Policy

### Supported versions

| Version | Supported |
|---------|-----------|
| latest `main` | ✅ |
| older tags | ❌ — always deploy from `main` or a tagged release ≤ 30 days old |

NK-GATE is a security blueprint. Running stale versions means running
without the latest hardening. Update frequently.

### Reporting a vulnerability

**Do NOT open a public GitHub issue for security vulnerabilities.**

1. Use **GitHub Private Vulnerability Reporting** on this repository
   (Security tab → Report a vulnerability), or
2. Email `security@techguard.io` (replace with the published address
   before release) with:
   - Affected component and file(s)
   - Reproduction steps or PoC
   - Impact assessment and any known mitigations

**SLA:** acknowledgment within **72 hours**, initial triage within **7 days**,
fix or mitigation target within **30 days** for high/critical findings.

**Scope:** everything in this repository — workflow files, deployment
manifests, hardening scripts, verification tooling, and documentation that,
if followed as written, produces an insecure deployment.

**Out of scope:** GitHub SaaS, third-party Actions not vendored here,
hypervisor CVEs (report upstream), and findings requiring physical access.

**Disclosure:** coordinated. We credit reporters by default; opt out in your
report. CVEs requested for high/critical issues.

---

## Non-Negotiable Invariants

These are hard requirements. If any of these cannot hold, **do not deploy**.
`deploy/verify.sh` checks every invariant it can and fails loudly.

1. **NO host Docker socket.** `/var/run/docker.sock` is never mounted into
   any job, sidecar, or runner container. Jobs requiring Docker use the
   isolated `docker:dind` mTLS sidecar.
2. **NO runner on a bridged physical LAN interface.** Runner VMs attach only
   to the dedicated `virbr-ci` NAT network.
3. **Hypervisor nftables hard-DROP is always active** for RFC1918,
   link-local (incl. 169.254.169.254), and private IPv6 sourced from
   `virbr-ci`. If the ruleset fails to load, the runner fleet must not start.
4. **`--ephemeral` mode on every runner.** No persistent, reusable runner
   processes. No warm runners.
5. **Fork PRs require approval** ("Require approval for all outside
   collaborators") and may only target the untrusted runner group with an
   empty secret allowlist.
6. **Every `uses:` is pinned to a full 40-character commit SHA.** Every
   container image is pinned by digest. No `:latest`, no floating tags.
7. **`npm ci --ignore-scripts`** for all dependency installation; exceptions
   only via the reviewed allowlist.
8. **Baseline `permissions: contents: read`** at workflow level; per-job
   elevation is minimal and justified in a comment.
9. **Zero long-lived credentials on runner hosts.** No PATs on disk. OIDC
   short-lived federation for cloud access. Secrets on tmpfs only.
10. **All containers run with `no-new-privileges`, `cap_drop: ALL`,
    resource limits, and non-root where supported.**
11. **Gate pipeline must pass on every push and PR:** gitleaks, SAST, CVE
    audit, action-pin check, workflow lint. A red gate blocks merge — no
    admin-force-push exceptions without a security review record.
12. **The hypervisor management interface is unreachable from `virbr-ci`.**

Violating any invariant in a PR is a security finding and blocks merge.

---

## ⚠️ Public Repository Warning Checklist

Self-hosted runners connected to **public repositories** are targeted
constantly. Before enabling ANY runner on a public repo, verify every item:

- [ ] **"Require approval for all outside collaborators" is ENABLED**
      (Settings → Actions → Fork pull request workflows → *Require approval
      for all outside collaborators*).
- [ ] **A dedicated runner group exists for untrusted/fork PRs** with:
      - [ ] No access to private/organization repositories.
      - [ ] **Empty secret allowlist** (no repository or organization
            secrets reachable).
      - [ ] Distinct labels; trusted jobs cannot schedule onto it.
- [ ] **Runners run in `--ephemeral` mode** and are destroyed after each job.
- [ ] **Runner VMs are KVM guests on `virbr-ci`**, not containers on the
      host, and not bridged to the LAN.
- [ ] **Hypervisor nftables rules are loaded and verified** — run
      `deploy/verify.sh` and confirm the network-isolation probes fail.
- [ ] **No `/var/run/docker.sock` is mounted anywhere.** Grep your compose
      files. Then grep again.
- [ ] **All Actions pinned by full commit SHA; all images pinned by digest.**
- [ ] **Workflow-level `permissions: {}` / `contents: read` baseline set.**
- [ ] **No `pull_request_target` workflows that check out PR head code.**
- [ ] **No long-lived PATs or static cloud keys** used by or stored on
      runners; OIDC federation configured where cloud access is needed.
- [ ] **gitleaks / SAST / CVE / pin-check gates are required status checks**
      on the default branch.
- [ ] **You have read `docs/THREAT-MODEL.md` in full** and understand the
      residual risks in §7.

**If you cannot check every box, do not attach a runner to a public
repository.** Use GitHub-hosted runners until the blueprint is fully
deployed.

---

## Hardened Deployment Quick Reference

```
deploy/
├── nftables-ci.conf        # hypervisor hard-DROP ruleset for virbr-ci
├── libvirt/network-ci.xml  # dedicated NAT network definition
├── docker-compose.runner.yml  # runner + dind sidecar (mTLS, hardened)
├── runner-systemd/         # --ephemeral runner unit files
└── verify.sh               # invariant verification — run after every deploy
```

Deploy → run `sudo ./deploy/verify.sh` → all checks green → then, and only
then, register runners.
