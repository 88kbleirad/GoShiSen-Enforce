#!/usr/bin/env bash
# harness-verdict-writer-test.sh — the lab harness's verdict writer, executed.
#
# The v0.2.10 publish audit named the harness's verdict writer as an untested
# gap: scripts/openwrt-upgrade-e2e.sh needs a QEMU/nftables lab, so its last
# block (the only writer of the step-10 verdict) was never run by CI. The block
# is delimited by explicit markers and executed here against a controlled
# environment and the real scripts/release-verdict.sh, so each refusal is a
# behavioural check instead of a grep. What stays lab-only: the counted `ck;`
# assertions themselves and the CHECKS_TOTAL they accumulate.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HARNESS="$ROOT/scripts/openwrt-upgrade-e2e.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

grep -q 'release-verdict writer (begin' "$HARNESS" || fail "the writer begin marker is gone from $HARNESS"
grep -q 'release-verdict writer (end' "$HARNESS" || fail "the writer end marker is gone from $HARNESS"
sed -n '/# --- release-verdict writer (begin/,/# --- release-verdict writer (end/p' "$HARNESS" > "$TMP/writer.sh"
[ -s "$TMP/writer.sh" ] || fail "the extracted writer block is empty"
[ "$(grep -c 'release-verdict.sh" write' "$TMP/writer.sh")" = 1 ] || fail "the extracted block does not call release-verdict.sh write exactly once"
[ "$(grep -c 'release-verdict.sh" write' "$HARNESS")" = 1 ] || fail "the harness calls release-verdict.sh write outside the marked block"

# The block expects these names from the harness; the driver supplies them.
DRIVE="$TMP/drive.sh"
cat > "$DRIVE" <<'DRIVE'
set -uo pipefail
ROOT="$HARNESS_ROOT"
note() { echo "note: $*"; }
CHECKS_TOTAL="${CT:-36}"
CHECKS_PASSED=0
PROBE_TOTAL="${PT:-60}"
PROBE_PASS="${PP:-0}"
ALLOW_UNTRUSTED="${AU:-0}"
PAYLOAD_CROSSCHECK="${PC:-done}"
NEW_APK="$FIXTURE_APK"
STARTED="$FIXTURE_STARTED"
# shellcheck disable=SC1090
. "$BLOCK"
DRIVE

# A real fixture: the writer hashes the apk and the evidence SHA256SUMS.
mkdir -p "$TMP/apk" "$TMP/ev"
printf 'signed apk bytes\n' > "$TMP/apk/goshisen-9.9.9-r1.apk"
# apk_created is the file's mtime; recorded_at must be strictly later.
touch -d @$(( $(date +%s) - 60 )) "$TMP/apk/goshisen-9.9.9-r1.apk"
APK_SHA="$(sha256sum "$TMP/apk/goshisen-9.9.9-r1.apk" | awk '{print $1}')"
printf '%s  goshisen-9.9.9-r1.apk\n' "$APK_SHA" > "$TMP/ev/SHA256SUMS"

writer() { # writer <env...> — runs the extracted block with the fixture paths
  env BLOCK="$TMP/writer.sh" HARNESS_ROOT="$ROOT" \
      FIXTURE_APK="$TMP/apk/goshisen-9.9.9-r1.apk" FIXTURE_STARTED="2026-01-01T00:00:00Z" "$@" \
      bash "$DRIVE" >"$TMP/out" 2>&1
}

# --- 1. all checks passed, trusted anchor, evidence present -> verdict written.
verdict="$TMP/ev/step10-verdict.txt"
rm -f "$verdict"
writer RELEASE_VERDICT_FILE="$verdict" RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" \
  || { cat "$TMP/out" >&2; fail "the writer reported failure on a complete trusted run"; }
[ -f "$verdict" ] || { cat "$TMP/out" >&2; fail "no verdict file was written"; }
grep -qx 'signature_mode=trusted-anchor' "$verdict" || fail "signature_mode is not trusted-anchor"
grep -qx 'checks_passed=36' "$verdict" || fail "checks_passed is not the counted total"
grep -qx "apk_sha256=$APK_SHA" "$verdict" || fail "the verdict does not record the apk hash"
bash "$ROOT/scripts/release-verdict.sh" check --file "$verdict" --tag v9.9.9 \
  --apk "$TMP/apk/goshisen-9.9.9-r1.apk" --harness "$HARNESS" --evidence-sums "$TMP/ev/SHA256SUMS" \
  >/dev/null 2>"$TMP/check.err" || { cat "$TMP/check.err" >&2; fail "the written verdict does not pass release-verdict.sh check"; }

# --- 2. every refusal writes nothing and leaves the harness exit status 0.
refuse() { # refuse <label> <env...>
  local label="$1"; shift
  rm -f "$verdict"
  writer RELEASE_VERDICT_FILE="$verdict" "$@" || { cat "$TMP/out" >&2; fail "$label: the writer returned non-zero"; }
  [ ! -f "$verdict" ] || fail "$label: a verdict was written"
  grep -q 'WARN:' "$TMP/out" || { cat "$TMP/out" >&2; fail "$label: no WARN was reported"; }
}
refuse "no RELEASE_VERDICT_TAG"     RELEASE_VERDICT_TAG="" RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS"
refuse "--allow-untrusted run"      RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" AU=1
refuse "zero counted checks"        RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" CT=0
refuse "a leaked probe"             RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" PP=1
refuse "missing evidence SHA256SUMS" RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/missing.txt"

# --- 2b. the cross-check did not run: a verdict is written, but the gate must
# refuse it (payload_crosscheck=skipped is not `done`).
rm -f "$verdict"
writer RELEASE_VERDICT_FILE="$verdict" RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" PC=skipped \
  || { cat "$TMP/out" >&2; fail "the skipped-cross-check run failed"; }
[ -f "$verdict" ] || { cat "$TMP/out" >&2; fail "no verdict was written for the skipped cross-check"; }
grep -qx 'payload_crosscheck=skipped' "$verdict" || fail "payload_crosscheck is not skipped"
if bash "$ROOT/scripts/release-verdict.sh" check --file "$verdict" --tag v9.9.9 \
     --apk "$TMP/apk/goshisen-9.9.9-r1.apk" --harness "$HARNESS" --evidence-sums "$TMP/ev/SHA256SUMS" \
     >/dev/null 2>"$TMP/check.err"; then
  cat "$TMP/check.err" >&2; fail "check accepted a verdict whose payload cross-check was skipped"
fi
grep -q 'payload_crosscheck' "$TMP/check.err" || { cat "$TMP/check.err" >&2; fail "the refusal does not name payload_crosscheck"; }

# --- 3. no opt-in at all: the block must not run and nothing is written.
rm -f "$verdict"
writer RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" || fail "the no-opt-in run failed"
[ ! -f "$verdict" ] || fail "the no-opt-in run wrote a verdict"

# Execute the payload cross-check against the same www/new.apk layout used by
# the harness. The extractor fixture refuses any other input path.
sed -n '/^# The new apk.s payload daemon hash/,/^p100=/p' "$HARNESS" | sed '$d' > "$TMP/payload.sh"
mkdir -p "$TMP/payload-work/www"
printf 'payload fixture\n' > "$TMP/payload-work/www/new.apk"
cat > "$TMP/apk-tool" <<'APK'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" = 3 ] && [ "$1" = extract ] && [ "$2" = --allow-untrusted ]
[ "$3" = "$WORK/www/new.apk" ]
mkdir -p usr/sbin
cp "$3" usr/sbin/goshisen
APK
chmod +x "$TMP/apk-tool"
cat > "$TMP/payload-drive.sh" <<'PAYLOAD'
set -euo pipefail
ck() { CHECKS=$((CHECKS + 1)); }
fail() { echo "$*" >&2; exit 1; }
note() { :; }
CHECKS=0
source "$BLOCK"
[ "$PAYLOAD_CROSSCHECK" = "$EXPECTED" ]
if [ "$EXPECTED" = done ]; then [ "$CHECKS" = 1 ]; else [ "$CHECKS" = 0 ]; fi
PAYLOAD
payload_sha=$(sha256sum "$TMP/payload-work/www/new.apk" | awk '{print $1}')
payload() {
    env WORK="$TMP/payload-work" BLOCK="$TMP/payload.sh" APK_TOOL="$1" NEW_EXE="$2" EXPECTED="$3" bash "$TMP/payload-drive.sh"
}
payload "$TMP/apk-tool" "$payload_sha" done || fail "matching payload did not complete the cross-check"
if payload "$TMP/apk-tool" "$(printf '%064d' 0)" done > "$TMP/payload.err" 2>&1; then
    fail "mismatched running daemon was accepted"
fi
grep -q 'running binary sha' "$TMP/payload.err" || fail "mismatch failed for the wrong reason"
payload "$TMP/missing-apk-tool" "$payload_sha" skipped || fail "missing extractor did not record skipped"
printf '#!/usr/bin/env bash\nexit 1\n' > "$TMP/failing-apk-tool"
chmod +x "$TMP/failing-apk-tool"
payload "$TMP/failing-apk-tool" "$payload_sha" skipped || fail "failed extraction did not record skipped"

echo "HARNESS-VERDICT-WRITER-TEST-PASS"