# NK-GATE

**Hardened, self-hosted GitHub Actions runners on your own KVM/Linux hardware — with zero LAN exposure and defense-in-depth CI gates.**

> Built by [Tech Guard LLC](https://github.com/TechGuardCoders) · Apache-2.0

---

## Why this exists

Self-hosted runners are the fastest, cheapest way to run CI — but they are also one of the most commonly misconfigured attack surfaces in a company. A naive self-hosted runner is a Linux box on your LAN that executes untrusted code from forks, PRs, and third-party workflows. One compromised job and your hypervisor, internal services, and credentials are reachable.

**NK-GATE** exists to close that gap. It gives you:

- **Blazing-fast, $0-spend CI** on your own KVM/Linux hardware — no per-minute cloud bill, no queue latency.
- **Zero LAN exposure** — the runner VM lives on an isolated `virbr-ci` NAT network, and the hypervisor drops all RFC1918 traffic at the `nftables` layer. Even a fully compromised VM root cannot reach your LAN, hypervisor, or internal services.
- **Defense-in-depth push/PR gates** — `gitleaks` secret scanning, SAST, dependency CVE audits, workflow security linting, parallel tests, and container smoke tests, wired in as a reusable workflow you drop into any repo.
- **TLS-isolated DinD** — a `docker:dind` sidecar with its own TLS certs, no host socket mount, no shared daemon.

---

## Architecture

```
 GitHub Actions (github.com / GHES)
        │  outbound HTTPS only (runner → GitHub)
        ▼
 ┌──────────────────────────────────────────────┐
 │  Hypervisor (Ubuntu 24.04 + libvirt)         │
 │                                              │
 │   nftables: tg-ci-fw.nft                      │
 │   RFC1918 DROP (10/8, 172.16/12, 192.168/16)  │
 │   ┌──────────────────────────────────────┐   │
 │   │  virbr-ci NAT network (isolated)     │   │
 │   │                                      │   │
 │   │   ┌──────────────────────────────┐   │   │
 │   │   │  runner01 (KVM VM, non-root) │   │   │
 │   │   │                              │   │   │
 │   │   │  ┌─────────┐ ┌─────────┐     │   │   │
 │   │   │  │ runner  │ │ runner  │ ... │   │   │
 │   │   │  │ (non-  │ │ (non-   │     │   │   │
 │   │   │  │  root) │ │  root)  │     │   │   │
 │   │   │  └─────────┘ └─────────┘     │   │   │
 │   │   │                              │   │   │
 │   │   │  ┌────────────────────────┐  │   │   │
 │   │   │  │ docker:dind sidecar    │  │   │   │
 │   │   │  │ (TLS-isolated, no      │  │   │   │
 │   │   │  │  host socket)          │  │   │   │
 │   │   │  └────────────────────────┘  │   │   │
 │   │   └──────────────────────────────┘   │   │
 │   └──────────────────────────────────────┘   │
 │                                              │
 │   ❌ LAN / hypervisor / Docker daemon: DROP  │
 └──────────────────────────────────────────────┘
```

**Key properties:**

- The runner VM is the *only* thing with a network path, and that path is NAT-outbound only.
- `nftables` drops RFC1918 at the hypervisor — the VM cannot route to your LAN even if it is fully compromised.
- Runners run as non-root; the DinD sidecar is TLS-isolated and never mounts the host Docker socket.

---

## Feature comparison

| Capability | Naive Self-Hosted Runner | NK-GATE Hardened Bastion |
|---|---|---|
| Runs on own KVM/Linux hardware | ✅ | ✅ |
| $0-spend CI | ✅ | ✅ |
| Isolated `virbr-ci` NAT VM | ❌ | ✅ |
| Hypervisor RFC1918 DROP (LAN unreachable) | ❌ | ✅ |
| Non-root runners | ❌ | ✅ |
| TLS-isolated `docker:dind` sidecar (no host socket) | ❌ | ✅ |
| `gitleaks` secret scanning gate | ❌ | ✅ |
| SAST gate | ❌ | ✅ |
| Dependency CVE audit gate | ❌ | ✅ |
| Workflow security linting (`actionlint`) | ❌ | ✅ |
| Parallel test execution | ❌ | ✅ |
| Container smoke tests | ❌ | ✅ |
| Reusable `secure-push-gate.yml` | ❌ | ✅ |
| Ephemeral runner mode | ❌ | ✅ |
| Public-repo fork PR approval enforcement | ❌ | ✅ |

---

## Quickstart (5 steps)

1. **Install hypervisor isolation** — enable `virbr-ci` NAT + apply `tg-ci-fw.nft` (RFC1918 DROP) on the KVM host.
2. **Provision VM** — create `runner01` (Ubuntu 24.04, non-root user, no host socket).
3. **Configure runner token** — register runners via short-lived registration tokens (org-level or repo-level); never persist long-lived PATs.
4. **Run `verify-isolation.sh`** — confirm zero LAN reachability from inside the VM.
5. **Add reusable `secure-push-gate.yml`** — drop the reusable workflow into your repos as a required gate.

See [`docs/QUICKSTART.md`](docs/QUICKSTART.md) for the full operator runbook.

---

## Public Repository Safety Checklist

Mandatory before enabling self-hosted runners on any public repo:

- [ ] **Require approval for fork PRs** — Settings → Actions → "Require approval for fork pull requests" (or equivalent org policy).
- [ ] **Separate runner groups** — public-repo runners in a dedicated runner group, never shared with private-repo runners.
- [ ] **Ephemeral mode** — enable ephemeral runners (`--ephemeral`) so each job gets a fresh runner and nothing persists between jobs.
- [ ] **No long-lived PATs** — use short-lived registration tokens; rotate and revoke on a schedule.
- [ ] **No host socket mounts** — DinD sidecar only; never mount `/var/run/docker.sock`.
- [ ] **RFC1918 DROP verified** — `verify-isolation.sh` passes before any runner is registered.

---

## License

Apache-2.0. See [LICENSE](LICENSE).

Built and maintained by **Tech Guard LLC** — [github.com/TechGuardCoders](https://github.com/TechGuardCoders).
```

---
