# DocVault — DevSecOps project (ING-5-SSIR, TEK-UP)

Document storage and sharing app, deliberately vulnerable at the start, then secured across its whole
lifecycle: code -> build -> pipeline -> deploy -> runtime monitoring.

## Stack
| Need | Choice |
|---|---|
| App | Flask + SQLite (default) or PostgreSQL (opt-in overlay) |
| CI | GitHub Actions and GitLab CI |
| SAST | Semgrep |
| Dependencies + image | Trivy |
| Secrets | Gitleaks |
| IaC scan | Trivy config (or Checkov) |
| DAST | OWASP ZAP (authenticated) |
| Orchestration | Kubernetes (kind + Calico) |
| Admission | Kyverno |
| Observability | Prometheus + Grafana + Loki |

## Quickstart (local demo)

Demo accounts are **off by default**. To create `alice`/`bob`/`admin1` with the documented demo
passwords, opt in explicitly:

```bash
cd app
SEED_DEMO_USERS=1 docker compose up --build
```

The API listens on `127.0.0.1:5000`. Without `SEED_DEMO_USERS=1`, the app starts with an empty
database; register your own account through the dashboard. Never enable demo seeding on a shared or
public host.

## Security telemetry (local demo)

Each request gets an `X-Request-ID` and emits a JSON line on stdout; security audit events emit a
second JSON line with the same id. Prometheus counters are exposed at `/metrics` (unauthenticated;
restrict it at the network layer in any shared environment). Alert rules live in
`observability/alerts.yml`.

To replay an access-control probe and see the detection:

```bash
cd app
SEED_DEMO_USERS=1 docker compose up --build -d
cd ..
scripts/demo_attack.sh
```

The script logs in as the two demo users, has `alice` request `bob`'s document, then prints the
response request ids, the matching JSON log lines and the `docvault_idor_probes_total` counter before
and after.

## Repository layout
- `app/` application code and Dockerfile
- `k8s/` deployment manifests (RBAC, NetworkPolicy, Kyverno policies)
- `.github/workflows/` CI pipeline with the blocking security stage
- `docs/` threat model, vulnerability register, blocking policy, incident response plan, AI usage declaration
- `docs/evidence/` screenshots/logs proving each requirement
- `scripts/` helper scripts

## Progress (requirement -> status)
| Step | Requirement | Status |
|---|---|---|
| 0 | Foundations | in progress |
| 1 | 4.1 / 4.2 Vulnerable app | todo |
| 2 | 4.2 Threat model + flaw register | todo |
| 3 | 4.1 Hardened container | todo |
| 4 | 4.3 Blocking security pipeline | todo |
| 5 | 4.4 Secrets | todo |
| 6 | 4.5 K8s hardening + admission | todo |
| 7 | 4.6 DAST | todo |
| 8 | 4.7 Observability + incident response | todo |

> All offensive testing is done only against our own app, locally. No real secrets are ever used.
