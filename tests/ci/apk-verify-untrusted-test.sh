#!/usr/bin/env bash
# apk-verify-untrusted-test.sh — pin the apk trust gate's exit codes.
#
# scripts/apk-verify.sh is the only gate between an UNTRUSTED OpenWrt package
# and /etc/apk/keys, and its negative exit code had no test: a regression that
# printed VERIFY-FAIL but exited 0 would have passed CI. The real apk-tools
# binary is not needed here — a stub APK_TOOL prints the exact `apk verify`
# lines the gate parses, so every branch is deterministic.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERIFY="$ROOT/scripts/apk-verify.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

printf 'fake apk bytes\n' > "$TMP/goshisen-0.9.9-r1.apk"
printf 'anchor\n' > "$TMP/anchor.pub"
SHA="$(sha256sum "$TMP/goshisen-0.9.9-r1.apk" | cut -d' ' -f1)"

stub() { # stub <line to print> [exit status] -> $TMP/apk
  cat > "$TMP/apk" <<STUB
#!/usr/bin/env bash
echo "$1"
exit ${2:-0}
STUB
  chmod +x "$TMP/apk"
}
run() { # run <args...> -> exit code, output in $TMP/out
  local rc=0
  APK_TOOL="$TMP/apk" bash "$VERIFY" "$@" >"$TMP/out" 2>&1 || rc=$?
  echo "$rc"
}

# 1. An UNTRUSTED package must exit 4 (not 0) and say VERIFY-FAIL.
stub "goshisen-0.9.9-r1.apk: UNTRUSTED signature"
[ "$(run --key "$TMP/anchor.pub" "$TMP/goshisen-0.9.9-r1.apk")" = 4 ] \
  || { cat "$TMP/out" >&2; fail "an UNTRUSTED apk must exit 4"; }
grep -q 'VERIFY-FAIL' "$TMP/out" || fail "an UNTRUSTED apk must print VERIFY-FAIL"

# 2. Trusted signature + the recorded sha256 must exit 0.
stub "goshisen-0.9.9-r1.apk: OK"
[ "$(run --key "$TMP/anchor.pub" --sha256 "$TMP/goshisen-0.9.9-r1.apk=$SHA" "$TMP/goshisen-0.9.9-r1.apk")" = 0 ] \
  || { cat "$TMP/out" >&2; fail "trusted + matching sha256 must exit 0"; }
grep -q 'trusted signature + sha256 match' "$TMP/out" || fail "missing the trusted+sha OK line"

# 3. Trusted signature but a different recorded sha256 must exit 4.
[ "$(run --key "$TMP/anchor.pub" \
        --sha256 "$TMP/goshisen-0.9.9-r1.apk=0000000000000000000000000000000000000000000000000000000000000000" \
        "$TMP/goshisen-0.9.9-r1.apk")" = 4 ] \
  || { cat "$TMP/out" >&2; fail "a sha256 mismatch must exit 4"; }
grep -q 'sha256 mismatch' "$TMP/out" || fail "missing the sha256-mismatch line"

# 4. Unrecognised apk output must exit 4 (fail closed, not "assume OK").
stub "something else entirely"
[ "$(run --key "$TMP/anchor.pub" "$TMP/goshisen-0.9.9-r1.apk")" = 4 ] \
  || fail "unexpected apk output must exit 4"

# 5. A missing apk file must exit 2.
[ "$(run --key "$TMP/anchor.pub" "$TMP/nope.apk")" = 2 ] || fail "a missing apk must exit 2"

# A verifier failure must not be masked by an earlier successful output line.
stub "goshisen-0.9.9-r1.apk: OK" 2
[ "$(run --key "$TMP/anchor.pub" "$TMP/goshisen-0.9.9-r1.apk")" = 4 ] \
  || fail "apk-tools failure with OK output must exit 4"

stub "goshisen-0.9.9-r1.apk: OK"
[ "$(run --key "$TMP/anchor.pub" --sha256 "$TMP/typo.apk=$SHA" "$TMP/goshisen-0.9.9-r1.apk")" = 1 ] \
  || fail "an unused recorded hash must not silently disable the byte check"

# 6. A missing apk tool is an environment error (2), not a signature verdict (4).
rc=0
APK_TOOL="$TMP/no-such-apk" bash "$VERIFY" --key "$TMP/anchor.pub" "$TMP/goshisen-0.9.9-r1.apk" \
  >"$TMP/out" 2>&1 || rc=$?
[ "$rc" = 2 ] || { cat "$TMP/out" >&2; fail "a missing apk tool must exit 2, got $rc"; }
grep -q 'ERROR: apk tool not found' "$TMP/out" || { cat "$TMP/out" >&2; fail "the missing apk tool was not reported"; }
if grep -q 'VERIFY-FAIL' "$TMP/out"; then cat "$TMP/out" >&2; fail "a missing apk tool must not be a VERIFY-FAIL"; fi

echo "APK-VERIFY-UNTRUSTED-TEST-PASS"