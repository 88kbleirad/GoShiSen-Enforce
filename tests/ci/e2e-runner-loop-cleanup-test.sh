#!/usr/bin/env bash
# e2e-runner-loop-cleanup-test.sh — issue #240.
#
# e2e-runner.sh's image-prep retry path "released the loop device" with
# `sudo losetup -D`, which detaches EVERY loop device on the host (unrelated
# labs, mounted images, snap mounts) — a host-wide side effect on the path
# that runs precisely when the run is already failing. The fix detaches only
# the devices backed by the run's own image. The retry helper is extracted
# verbatim and driven against a stub `losetup`, so the contract is behavioural:
# it detaches exactly the image-backed devices and never calls `-D`.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RUNNER="$ROOT/scripts/e2e-runner.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

[ -f "$RUNNER" ] || fail "runner missing: $RUNNER"

# Durable guard: the global teardown must never come back, anywhere in the
# file. Mentions in a comment (like the helper's rationale, or this line's
# subject) are not invocations, so only non-comment lines count.
if grep -n 'losetup -D' "$RUNNER" | grep -vE '^[0-9]+:[[:space:]]*#' > "$TMP/global" 2>&1; then
  cat "$TMP/global" >&2
  fail "e2e-runner.sh invokes the host-wide 'losetup -D'"
fi

# Extract release_image_loops() verbatim (issue: never re-implement it here).
awk '/^release_image_loops\(\) \{/ {on=1} on {print} on && /^\}/ {exit}' "$RUNNER" > "$TMP/loops.sh"
grep -q 'losetup -j' "$TMP/loops.sh" || fail "the extracted helper does not enumerate this image's loop devices"
grep -q 'losetup -d' "$TMP/loops.sh" || fail "the extracted helper does not detach a device"

# Stub `losetup`: record every invocation, answer `-j` with a controlled list.
mkdir -p "$TMP/bin"
cat > "$TMP/bin/losetup" <<'LS'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$LOSETUP_LOG"
case "${1:-}" in
  -j)
    [ "${LOSETUP_EMPTY:-}" = 1 ] && exit 0
    printf '%s\n' '/dev/loop7: []: (/tmp/run.img)' '/dev/loop12: []: (/tmp/run.img)'
    ;;
esac
exit 0
LS
chmod +x "$TMP/bin/losetup"

cat > "$TMP/drive.sh" <<'DRIVE'
set -euo pipefail
IMAGE=/tmp/run.img
say() { printf '%s\n' "$*" >> "$SAY_LOG"; }
sudo() { "$@"; }
# shellcheck source=/dev/null
. "$BLOCK"
release_image_loops
DRIVE

run_helper() { # run_helper <losetup-empty 0|1>
  : > "$TMP/losetup.log"
  : > "$TMP/say.log"
  PATH="$TMP/bin:$PATH" \
    LOSETUP_LOG="$TMP/losetup.log" SAY_LOG="$TMP/say.log" \
    LOSETUP_EMPTY="$1" BLOCK="$TMP/loops.sh" bash "$TMP/drive.sh"
}

# 1) both image-backed devices are detached, never `-D`
run_helper 0 || fail "helper failed with devices present"
grep -q -- '-d /dev/loop7' "$TMP/losetup.log" || fail "loop7 (backing the image) was not detached"
grep -q -- '-d /dev/loop12' "$TMP/losetup.log" || fail "loop12 (backing the image) was not detached"
if grep -q -- '-D' "$TMP/losetup.log"; then
  fail "helper ran a global 'losetup -D'"
fi
grep -q 'releasing loop device /dev/loop7' "$TMP/say.log" || fail "helper did not report the device it released"

# 2) nothing backing the image -> nothing detached, still no `-D`
run_helper 1 || fail "helper failed with no devices"
if grep -q -- '-d ' "$TMP/losetup.log"; then
  cat "$TMP/losetup.log" >&2
  fail "helper detached a device although none backs the image"
fi

echo "ok: e2e-runner.sh retry detaches only its own image's loop devices"
