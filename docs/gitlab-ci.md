# CI on GitLab (self-hosted runner)

## Why GitLab, and why our own runner

GitHub Actions on our account is blocked ("account is locked due to a billing issue", support ticket open), so the
same security pipeline was ported to GitLab CI (`.gitlab-ci.yml`). The controls, tool versions and blocking policy
are identical to `.github/workflows/ci.yml` and `docs/blocking-policy.md`.

The jobs run on **our own GitLab Runner** (Docker executor on a team laptop), registered only to this project with
the tag `docvault-local`. GitLab's shared runners are disabled for the project. Reasons: shared runners require card
verification for new accounts, and an own runner has no minute quota.

| GitHub Actions | GitLab CI |
|---|---|
| job `test` | `tests` |
| `sast` | `sast-semgrep` |
| `secrets` (`fetch-depth: 0`) | `secrets-gitleaks` (`GIT_DEPTH: 0`) |
| `dependencies` | `deps-trivy-fs` |
| `iac` | `iac-trivy-config` (Dockerfile **and** `k8s/` manifests) |
| `image` | `image-trivy` |
| `pinned-actions` (actions pinned to commit SHA) | `pinned-images` (every image pinned by `@sha256` digest, via `ci/pin-images.sh`) |
| `security gate` (required status check) | `security-gate` + project setting "Pipelines must succeed" |

## Accepted risk: the runner has the Docker socket

`image-trivy` builds the image with the host Docker daemon, so the runner mounts `/var/run/docker.sock`. Any job can
therefore control Docker on the runner host, which is equivalent to root on that machine. We accept this because:
the runner is registered to this single project, shared/group runners are off, only team members can push, and
pipelines for merge requests from forks do not run on it. In a real organisation this runner would be an isolated,
disposable VM, or the build would use a rootless builder.
