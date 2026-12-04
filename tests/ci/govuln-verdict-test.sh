#!/usr/bin/env bash
# Deterministic scanner protocol/verdict cases; no scanner download or build.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$ROOT/scripts/lib/govuln-verdict.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf 'GO-2026-1111\n' > "$TMP/allow"
check() {
  local want="$1" status="$2" stream="$3" rc=0
  printf '%s' "$stream" > "$TMP/stream"
  govuln_parse_stream "$TMP/stream" "$TMP/parsed"
  govuln_verdict "$status" "$TMP/parsed" "$TMP/allow" fixture >"$TMP/out" 2>&1 || rc=$?
  if [ "$rc" != "$want" ]; then
    cat "$TMP/out" >&2
    echo "FAIL: status=$status stream=$stream: exit $rc, want $want" >&2
    exit 1
  fi
}
check 0 0 '{"config":{"protocol_version":"v1.0.0"}}'
check 0 0 '{"finding":{"osv":"GO-2026-1111"}}'
check 0 3 '{"finding":{"osv":"GO-2026-1111"}}'
for status in 0 3; do
  for stream in '{}' '{"nonsense":true}' '{"config":{}}' '{"config":{"protocol_version":"future"}}' '{"progress":{"message":"running"}}'; do
    check 1 "$status" "$stream"
  done
  check 1 "$status" '{"finding":{"osv":"GO-2026-2222"}}'
  for stream in '' 'not json' '{"finding":' '[]' 'null' '1' '"text"' \
    '{"finding":null}' '{"finding":[]}' '{"finding":"GO-2026-1111"}' \
    '{"finding":{}}' '{"finding":{"osv":null}}' '{"finding":{"osv":[]}}' \
    '{"finding":{"osv":"GO-2026-1111\nfinding GO-2026-9999"}}'; do
    check 1 "$status" "$stream"
  done
 done
check 1 3 '{"config":{"protocol_version":"v1.0.0"}}'
for status in 1 2 130 137; do
  check 1 "$status" '{"config":{"protocol_version":"v1.0.0"}}'
  check 1 "$status" '{"finding":{"osv":"GO-2026-1111"}}'
done
echo GOVULN-VERDICT-TEST-PASS
