#!/usr/bin/env bash
# check-apk-build-pin-test.sh — fixtures for the pre-build source-pin guard
# (scripts/check-apk-build-pin.sh).
#
# The release flow tags T, then commits a Makefile-only pin F whose
# PKG_SOURCE_VERSION is T (a tag cannot contain its own hash). The apk A/B
# build must run at F; building at the tag commit T embeds the PREVIOUS
# release's daemon. Each case below is a scratch git repository:
#
#   C  initial commit; its Makefile pins 0000… (the "previous release")
#   T  tag-candidate commit; its Makefile pins C        <- the tag points here
#   F  post-tag pin commit; its Makefile pins T         <- the A/B build goes here
#
# The gate must PASS only for a commit whose Makefile pins T, and must fail for
# the right reason in every other case.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GATE="$ROOT/scripts/check-apk-build-pin.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# new_repo — builds C -> T (tag v0.2.7) -> F and prints "dir C T F".
new_repo() {
  local dir c t f
  dir="$TMP/repo-$(date +%s%N)-$RANDOM"
  mkdir -p "$dir/openwrt"
  git -C "$dir" init -q -b main
  git -C "$dir" config user.email test@example.com
  git -C "$dir" config user.name "Pin Guard Test"
  git -C "$dir" config commit.gpgsign false
  printf 'PKG_NAME:=goshisen\nPKG_VERSION:=0.2.7\nPKG_RELEASE:=1\nPKG_SOURCE_VERSION:=0000000000000000000000000000000000000000\n' \
    > "$dir/openwrt/Makefile"
  git -C "$dir" add -A && git -C "$dir" commit -qm initial
  c="$(git -C "$dir" rev-parse HEAD)"
  printf 'PKG_NAME:=goshisen\nPKG_VERSION:=0.2.7\nPKG_RELEASE:=1\nPKG_SOURCE_VERSION:=%s\n' "$c" \
    > "$dir/openwrt/Makefile"
  git -C "$dir" add -A && git -C "$dir" commit -qm tag-candidate
  t="$(git -C "$dir" rev-parse HEAD)"
  git -C "$dir" tag -a v0.2.7 -m v0.2.7
  printf 'PKG_NAME:=goshisen\nPKG_VERSION:=0.2.7\nPKG_RELEASE:=1\nPKG_SOURCE_VERSION:=%s\nPKG_MIRROR_HASH:=%s\n' \
    "$t" "$(printf 'a%.0s' $(seq 1 64))" > "$dir/openwrt/Makefile"
  git -C "$dir" add -A && git -C "$dir" commit -qm "pkg: pin v0.2.7 tag commit"
  f="$(git -C "$dir" rev-parse HEAD)"
  printf '%s %s %s %s\n' "$dir" "$c" "$t" "$f"
}

run_gate() { local repo="$1"; shift; (cd "$repo" && GATE_REPO="$repo" bash "$GATE" "$@"); }

read -r DIR C T F <<<"$(new_repo)"

# --- positive: the post-tag pin commit passes ---
OUT="$(run_gate "$DIR" --tag v0.2.7 --commit "$F" 2>&1)" || { printf '%s\n' "$OUT" >&2; fail "the pin commit was REJECTED"; }
case "$OUT" in *PIN-CHECK-PASS*) ;; *) printf '%s\n' "$OUT" >&2; fail "the pin commit passed without PIN-CHECK-PASS";; esac

# --- negative: the tagged commit must be refused (it pins the previous release) ---
if OUT="$(run_gate "$DIR" --tag v0.2.7 --commit "$T" 2>&1)"; then
  printf '%s\n' "$OUT" >&2; fail "the tag commit was ACCEPTED although it pins the previous release"
fi
case "$OUT" in *"not the v0.2.7 tag commit"*) ;; *) printf '%s\n' "$OUT" >&2; fail "tag commit: wrong failure message";; esac
case "$OUT" in *"the previous release in this history"*) ;; *) printf '%s\n' "$OUT" >&2; fail "tag commit: failure does not name what the pin points at";; esac
case "$OUT" in *"git log --oneline -1 -S\"$T\""*) ;; *) printf '%s\n' "$OUT" >&2; fail "tag commit: failure does not point at the pin commit";; esac

# --- negative: an older commit (its pin is not the tag) ---
if run_gate "$DIR" --tag v0.2.7 --commit "$C" >/dev/null 2>&1; then
  fail "the initial commit was ACCEPTED"
fi

# --- negative: an abbreviated pin is not a full commit id ---
printf 'PKG_NAME:=goshisen\nPKG_VERSION:=0.2.7\nPKG_RELEASE:=1\nPKG_SOURCE_VERSION=%s\n' "${T:0:7}" \
  > "$DIR/openwrt/Makefile"
git -C "$DIR" add -A && git -C "$DIR" commit -qm "abbreviated pin"
SHORT="$(git -C "$DIR" rev-parse HEAD)"
if OUT="$(run_gate "$DIR" --tag v0.2.7 --commit "$SHORT" 2>&1)"; then
  printf '%s\n' "$OUT" >&2; fail "an abbreviated PKG_SOURCE_VERSION was ACCEPTED"
fi
case "$OUT" in *"no PKG_SOURCE_VERSION"*) ;; *) printf '%s\n' "$OUT" >&2; fail "abbreviated pin: wrong failure message";; esac

# --- negative: an unknown tag ---
if OUT="$(run_gate "$DIR" --tag v9.9.9 --commit "$F" 2>&1)"; then
  printf '%s\n' "$OUT" >&2; fail "an unknown tag was ACCEPTED"
fi
case "$OUT" in *"tag v9.9.9 not found"*) ;; *) printf '%s\n' "$OUT" >&2; fail "unknown tag: wrong failure message";; esac

# --- negative: no openwrt/Makefile at the build commit ---
git -C "$DIR" rm -q openwrt/Makefile && git -C "$DIR" commit -qm "drop the recipe"
NOMK="$(git -C "$DIR" rev-parse HEAD)"
if OUT="$(run_gate "$DIR" --tag v0.2.7 --commit "$NOMK" 2>&1)"; then
  printf '%s\n' "$OUT" >&2; fail "a commit without openwrt/Makefile was ACCEPTED"
fi
case "$OUT" in *"openwrt/Makefile does not exist"*) ;; *) printf '%s\n' "$OUT" >&2; fail "missing recipe: wrong failure message";; esac

# --- usage: both inputs are required ---
set +e
run_gate "$DIR" --commit "$F" >/dev/null 2>&1; rc=$?
run_gate "$DIR" --tag v0.2.7 >/dev/null 2>&1; rc2=$?
set -e
[ "$rc" -eq 2 ] || fail "missing --tag exited $rc, want 2"
[ "$rc2" -eq 2 ] || fail "missing --commit exited $rc2, want 2"

echo "APK-BUILD-PIN-CHECK-TEST-PASS"