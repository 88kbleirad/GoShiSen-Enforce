#!/usr/bin/env bash
# build-apk-watchdog-kill-test.sh — the container disk watchdog must actually
# stop the build, with no external tool.
#
# Measured 2026-12-04 (v0.2.11 step 5): the watchdog called `pkill -x make`, but
# the OpenWrt SDK image has no `pkill`, so the abort printed a line, the build
# ran on and died later with the misleading "<apk>: File exists". This test runs
# the real, printed watchdog with a PATH that has NO pkill and an injected
# threshold so it fires at once, next to a long-running stand-in for `make`, and
# asserts the stand-in is stopped.
#
# What must hold:
#   1. `--print-watchdog` prints a syntactically valid snippet that signals its
#      process group (`kill -TERM 0`), does not mention pkill, has an injected
#      threshold, and has a loud failure path.
#   2. With pkill unreachable and a low threshold, the abort stops the
#      stand-in `make` and reports DISK-WATCHDOG-ABORT.
#   3. The host-side failure paths report a watchdog abort instead of a generic
#      "build failed".
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$ROOT/scripts/build-apk-release.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

[ -x "$SCRIPT" ] || fail "$SCRIPT is not executable"
command -v setsid >/dev/null 2>&1 || fail "setsid is required for this test"

# --- 1. the printed watchdog ------------------------------------------------
bash "$SCRIPT" --print-watchdog > "$TMP/watchdog.sh" || fail "--print-watchdog failed"
[ -s "$TMP/watchdog.sh" ] || fail "--print-watchdog printed nothing"
bash -n "$TMP/watchdog.sh" || fail "the printed watchdog is not valid bash"
grep -q 'kill -TERM 0' "$TMP/watchdog.sh" || fail "the watchdog does not signal its process group"
grep -q 'pkill' "$TMP/watchdog.sh" && fail "the watchdog still calls pkill (absent in the SDK image)"
grep -q 'DISK-WATCHDOG-FAIL' "$TMP/watchdog.sh" || fail "the watchdog has no loud failure path"
grep -q 'WATCHDOG_MIN_AVAIL_KB' "$TMP/watchdog.sh" || fail "the watchdog threshold is not injectable"

# --- 3. the host names a watchdog abort -------------------------------------
for step in build derive derive2; do
  grep -q "watchdog_failed \"\\\$OUT/logs/\\\$LABEL-$step\\.log\"" "$SCRIPT" \
    || fail "the $step failure path does not report a watchdog abort"
done

# --- 2. the abort really stops the build, with no pkill ---------------------
mkdir -p "$TMP/bin"
cat > "$TMP/bin/df" <<'EOF'
#!/bin/sh
# fake df: the watched filesystem is always below the injected threshold
echo 10
EOF
chmod +x "$TMP/bin/df"
for tool in sleep cat tail; do
  p="$(type -P "$tool")" || true
  [ -n "$p" ] || fail "cannot resolve $tool on PATH"
  ln -s "$p" "$TMP/bin/$tool"
done

alive() { # alive <pid> -> 0 while a non-zombie process exists
  local st
  st="$(ps -o stat= -p "$1" 2>/dev/null | tr -d '[:space:]')"
  [ -n "$st" ] && [ "${st#Z}" = "$st" ]
}

rm -f "$TMP/child.pid"
# own session (setsid) so `kill -TERM 0` inside the watchdog cannot reach this
# test; PATH holds only the fake df, sleep and cat — no pkill
setsid bash -c '
  export PATH="'"$TMP"'/bin"
  if command -v pkill >/dev/null 2>&1; then echo PKILL-PRESENT; else echo NO-PKILL; fi
  sleep 300 &
  echo $! > "'"$TMP"'/child.pid"
  export WATCHDOG_MIN_AVAIL_KB=409600
  eval "$(cat "'"$TMP"'/watchdog.sh")"
  wait
' > "$TMP/run.out" 2>&1 &
CASE_PID=$!

for _ in $(seq 1 100); do grep -q 'DISK-WATCHDOG-ABORT' "$TMP/run.out" 2>/dev/null && break; sleep 0.1; done
grep -q 'DISK-WATCHDOG-ABORT' "$TMP/run.out" || { cat "$TMP/run.out" >&2; fail "the watchdog did not report an abort"; }
grep -q 'PKILL-PRESENT' "$TMP/run.out" && fail "pkill was reachable in the sandbox — the test proves nothing"
grep -q 'NO-PKILL' "$TMP/run.out" || { cat "$TMP/run.out" >&2; fail "the sandbox did not report the missing pkill"; }
wait "$CASE_PID" 2>/dev/null || true

CHILD="$(cat "$TMP/child.pid")"
for _ in $(seq 1 50); do alive "$CHILD" || break; sleep 0.1; done
alive "$CHILD" && fail "the build process (pid $CHILD) survived the disk-watchdog abort"

echo "BUILD-APK-WATCHDOG-KILL-TEST-PASS"
