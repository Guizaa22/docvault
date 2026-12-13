# Demo: make Gitleaks fail, then revoke and purge (fake secret only)

This is a local demonstration for the course. **Use only a fake, obviously invalid value.**
Never commit a real credential, even on a temporary branch that you intend to delete: CI logs,
caches and remotes may retain it.

The fake values below are AWS documentation examples, not working credentials.

## 1. Create a throw-away branch and an intentionally leaking commit

```bash
git switch -c demo/fake-secret-leak

cat > leak-demo.txt <<'EOF'
# fake values for a local Gitleaks demo
FAKE_AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
FAKE_AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
EOF

git add leak-demo.txt
git commit -m "demo: add a fake secret to show Gitleaks blocking"
```

## 2. Run the same scanner the pipeline runs

```bash
docker run --rm -v "$PWD:/repo" -w /repo \
  ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f \
  git . --redact --verbose --exit-code 1 --no-banner
echo "exit code: $?"
```

Expected: Gitleaks reports `leak-demo.txt`, prints a redacted finding, and exits non-zero. In GitLab,
the `secrets-gitleaks` job therefore fails and the `security-gate` job does not pass.

## 3. Revoke/rotate first

For a real incident, **revoke or rotate the credential at the provider before touching git history**.
Purging history does not un-leak a value that was already pushed or seen by a pipeline. Record the
revocation time and ticket in the incident log.

For this fake demo there is nothing to revoke. Delete the value locally:

```bash
git rm leak-demo.txt
git commit -m "demo: remove the fake secret"
```

## 4. Purge the value from local history (owner action only)

History rewriting changes every commit id and requires a force-push. Do this only with the
repository owner's explicit approval, after revocation, and after telling collaborators to
re-clone.

```bash
# Option A: git-filter-repo (recommended)
git filter-repo --path leak-demo.txt --invert-paths

# Option B: BFG
# bfg --delete-files leak-demo.txt
# git reflog expire --expire=now --all && git gc --prune=now --aggressive
```

Then the owner force-pushes the cleaned branch. This audit/change session **does not push or rewrite
history**.

## 5. Verify

```bash
docker run --rm -v "$PWD:/repo" -w /repo \
  ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f \
  git . --redact --verbose --exit-code 1 --no-banner
echo "exit code: $?"      # expected: 0
```

Also confirm the value is gone from the remote (GitLab UI, provider audit logs) and that any
rotation was completed. A green scanner after a leak does not prove the credential was safe.

## Limitations

- Gitleaks cannot prove that a secret was never copied elsewhere (forks, CI artifacts, logs).
- Purging history is disruptive: coordinate the force-push and re-clone with the owner.
- The `.gitleaks.toml` allowlist for `docs/evidence/.*` is narrow, but any allowlist reduces
  coverage; review it whenever evidence files change.
