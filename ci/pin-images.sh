#!/usr/bin/env bash
# Pin every image in .gitlab-ci.yml to its current digest: "repo:tag" -> "repo:tag@sha256:...".
# Run on your machine (needs Docker), review the diff, commit. Re-run when you bump a version on purpose.
set -euo pipefail
f=.gitlab-ci.yml
for ref in $(grep -oE '(python|ghcr\.io/gitleaks/gitleaks|aquasec/trivy|docker):[A-Za-z0-9._-]+' "$f" | sort -u); do
  docker pull -q "$ref" >/dev/null
  digest=$(docker inspect --format '{{index .RepoDigests 0}}' "$ref" | cut -d@ -f2)
  echo "$ref -> $digest"
  # replace only occurrences not already followed by @sha256
  sed -i -E "s#(${ref//./\\.})(\"|\s|$)#\1@${digest}\2#g" "$f"
done
grep -nE 'image:|name:|TRIVY_IMAGE' "$f"
