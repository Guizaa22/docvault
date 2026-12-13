#!/usr/bin/env bash
# Detection demo: user A probes user B's document, then we show the correlation id,
# the matching JSON log lines and the docvault_idor_probes_total counter.
#
# Localhost only. Requires the compose stack with demo users:
#   cd app && SEED_DEMO_USERS=1 docker compose up --build -d
#   scripts/demo_attack.sh
set -euo pipefail

BASE="${BASE_URL:-http://127.0.0.1:5000}"
case "$BASE" in
  http://127.0.0.1:*|http://localhost:*) ;;
  *) echo "Refusing to run: BASE_URL must point at localhost (got: $BASE)" >&2; exit 2 ;;
esac

for tool in curl python3; do
  command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 2; }
done

json_field() {
  python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"
}

login() {
  local user=$1 pass=$2 body
  body=$(curl -sS -f -X POST -H 'Content-Type: application/json' \
    -d "{\"username\":\"$user\",\"password\":\"$pass\"}" "$BASE/api/auth/login") || return 1
  printf '%s' "$body" | json_field access_token
}

metric_total() {
  curl -sS "$BASE/metrics" | awk -v name="$1" 'index($1, name) == 1 {sum += $2} END {printf "%.0f\n", sum + 0}'
}

TMP_FILE=$(mktemp /tmp/docvault-demo-doc-XXXXXX.txt)
HDR_FILE=$(mktemp /tmp/docvault-demo-hdr-XXXXXX.txt)
trap 'rm -f "$TMP_FILE" "$HDR_FILE"' EXIT
printf 'document owned by bob: alice must never read this\n' > "$TMP_FILE"

echo ">> Logging in as the two seeded demo users (alice, bob)"
ALICE_TOKEN=$(login alice correct-horse-battery) || {
  echo "Login failed. Start the stack with SEED_DEMO_USERS=1 and try again." >&2
  exit 1
}
BOB_TOKEN=$(login bob another-long-password) || {
  echo "Login failed for bob. Start the stack with SEED_DEMO_USERS=1 and try again." >&2
  exit 1
}

echo ">> Uploading a document as bob"
DOC_ID=$(curl -sS -f -X POST -H "Authorization: Bearer $BOB_TOKEN" \
  -F "file=@$TMP_FILE;filename=bob-secret.txt" \
  -F "title=Bob private demo" "$BASE/api/documents" | json_field id)
[ -n "$DOC_ID" ] || { echo "Upload failed" >&2; exit 1; }
echo "   document id: $DOC_ID"

BEFORE=$(metric_total docvault_idor_probes_total)

echo ">> Alice requests bob's document 5 times (expected: 404 each time)"
REQUEST_IDS=()
for _ in 1 2 3 4 5; do
  CODE=$(curl -sS -D "$HDR_FILE" -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer $ALICE_TOKEN" "$BASE/api/documents/$DOC_ID/download")
  RID=$(tr -d '\r' < "$HDR_FILE" | awk 'tolower($1) == "x-request-id:" {print $2; exit}')
  REQUEST_IDS+=("$RID")
  echo "   status=$CODE request_id=$RID"
done

AFTER=$(metric_total docvault_idor_probes_total)

echo
echo ">> Correlation ids from the responses"
printf '   %s\n' "${REQUEST_IDS[@]}"

echo
echo ">> Matching JSON log lines"
LOGS=""
if [ -n "${LOG_FILE:-}" ] && [ -f "$LOG_FILE" ]; then
  LOGS=$(cat "$LOG_FILE")
elif command -v docker >/dev/null && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'docvault-api'; then
  LOGS=$(docker logs docvault-api 2>&1 || true)
else
  COMPOSE_FILE="$(cd "$(dirname "$0")/.." && pwd)/app/docker-compose.yml"
  if command -v docker >/dev/null && [ -f "$COMPOSE_FILE" ]; then
    LOGS=$(docker compose -f "$COMPOSE_FILE" logs --no-color api 2>/dev/null || true)
  fi
fi

if [ -z "$LOGS" ]; then
  echo "   No container logs available. Set LOG_FILE=/path/to/app.log or run the compose stack."
else
  for rid in "${REQUEST_IDS[@]}"; do
    [ -n "$rid" ] || continue
    echo "   --- request_id=$rid ---"
    printf '%s\n' "$LOGS" | grep -F "$rid" || echo "   (no matching line; logs may have rotated)"
  done
fi

echo
echo ">> docvault_idor_probes_total before=$BEFORE after=$AFTER"
if [ "$AFTER" -gt "$BEFORE" ]; then
  echo "   OK: the IDOR probes were counted."
else
  echo "   WARNING: the counter did not increase; check that /metrics is reachable." >&2
fi
