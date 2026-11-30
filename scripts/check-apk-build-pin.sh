#!/usr/bin/env bash
# GoShiSen-Enforce — pre-build source-pin guard for the apk A/B build (step 5).
#
# The package Makefile lives in the same repository as the source, so the
# release tag cannot contain its own hash: at the tag, `openwrt/Makefile`
# still pins the PREVIOUS release's tag commit, and the documented post-tag
# pin PR moves `PKG_SOURCE_VERSION` to the release tag commit itself.
#
# The A/B build must therefore run at that PIN COMMIT, not at the tag commit.
# Building at the tag commit silently embeds the previous daemon — v0.2.9
# survived that only because it changed no Go code (docs/release/v0.2.9-notes.md,
# "Build provenance"), while a release that changes Go code would publish an apk
# without its own fix. The gates that run later catch this only next to the
# build outputs, after ~25 minutes of container work
# (scripts/release-pin-gate.sh check 3; see also
# scripts/check-apk-build-manifest.sh `--recipe-commit`).
#
# This gate is the cheap, pre-build version of that claim, and is deliberately
# distinct from its two siblings:
#   - scripts/release-pretag-check.sh  (before the tag) PKG_VERSION == tag
#   - scripts/check-apk-build-pin.sh   (this one, before the build)
#                                      the recipe at --commit pins the TAG commit
#   - scripts/release-pin-gate.sh      (after the build) pin ancestor of the
#                                      tag + empty source diff pin..tag
#
# Usage:
#   scripts/check-apk-build-pin.sh --tag v0.2.10 --commit <pin commit>
#   scripts/check-apk-build-pin.sh --tag v0.2.10 --commit <pin> --repo DIR
#
# --commit accepts any ref/sha and is inspected as a COMMIT (working-tree edits
# are never read). Exit codes:
#   0  PASS
#   1  FAIL (one of the checks failed; the failing check is named)
#   2  usage
#   3  ENV (git unavailable)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# GATE_REPO overrides the repository the gate inspects (tests use a scratch git
# repo). --repo wins over it. Defaults to the checkout containing this script.
REPO="${GATE_REPO:-$ROOT}"
TAG=""
COMMIT=""

usage() {
  sed -n '/^# Usage:/,/^#   2  usage/p' "$0" | sed 's/^# \?//' >&2
  echo "usage: $0 --tag vX.Y.Z --commit <pin commit> [--repo DIR]" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --tag)      [ $# -ge 2 ] || usage; TAG="$2"; shift 2 ;;
    --tag=*)    TAG="${1#*=}"; shift ;;
    --commit)   [ $# -ge 2 ] || usage; COMMIT="$2"; shift 2 ;;
    --commit=*) COMMIT="${1#*=}"; shift ;;
    --repo)     [ $# -ge 2 ] || usage; REPO="$2"; shift 2 ;;
    --repo=*)   REPO="${1#*=}"; shift ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "OK: $*"; }

[ -n "$TAG" ] || { echo "missing --tag" >&2; usage; }
[ -n "$COMMIT" ] || { echo "missing --commit" >&2; usage; }
command -v git >/dev/null 2>&1 || { echo "ENV: git not available" >&2; exit 3; }

# ---------------------------------------------------------------------------
# 1. The tag and the commit the build will use.
# ---------------------------------------------------------------------------
TAG_COMMIT="$(git -C "$REPO" rev-parse --verify --quiet "$TAG^{commit}")" \
  || fail "tag $TAG not found in $REPO (the tag is created before the pin PR and the A/B build)"
BUILD_SHA="$(git -C "$REPO" rev-parse --verify --quiet "$COMMIT^{commit}")" \
  || fail "commit '$COMMIT' not found in $REPO"
ok "tag $TAG is $TAG_COMMIT; build commit $BUILD_SHA ($(git -C "$REPO" log -1 --format=%s "$BUILD_SHA"))"

# ---------------------------------------------------------------------------
# 2. The recipe at the build commit must exist and pin a full commit id.
# ---------------------------------------------------------------------------
git -C "$REPO" cat-file -e "$BUILD_SHA:openwrt/Makefile" 2>/dev/null \
  || fail "openwrt/Makefile does not exist at the build commit $BUILD_SHA"
PIN="$(git -C "$REPO" show "$BUILD_SHA:openwrt/Makefile" \
  | sed -nE 's/^PKG_SOURCE_VERSION[[:space:]]*:=?[[:space:]]*([0-9a-f]{40,64})[[:space:]]*$/\1/p' | head -n1)"
[ -n "$PIN" ] || fail "no PKG_SOURCE_VERSION=<full commit id> line in openwrt/Makefile at $BUILD_SHA"
ok "PKG_SOURCE_VERSION=$PIN at $BUILD_SHA"

# ---------------------------------------------------------------------------
# 3. The pin is the release tag commit — not the previous release's.
# ---------------------------------------------------------------------------
if [ "$PIN" != "$TAG_COMMIT" ]; then
  if git -C "$REPO" merge-base --is-ancestor "$PIN" "$TAG_COMMIT" 2>/dev/null; then
    REL="the previous release in this history"
  else
    REL="an unrelated commit"
  fi
  cat >&2 <<EOF
FAIL: build commit $BUILD_SHA pins PKG_SOURCE_VERSION=$PIN ($REL),
      not the $TAG tag commit $TAG_COMMIT.
      A tag cannot contain its own hash (openwrt/Makefile), so the tag's
      Makefile pins the previous release; the post-tag pin PR is the commit
      whose Makefile pins $TAG_COMMIT.
      Build at the pin commit (release step 4), e.g.:
        git log --oneline -1 -S"$TAG_COMMIT" -- openwrt/Makefile
      or pass --pkg-source-version to build-apk-release.sh for a labelled test build.
EOF
  exit 1
fi
ok "source pin is the $TAG tag commit ($TAG_COMMIT)"
echo "PIN-CHECK-PASS: build commit $BUILD_SHA pins PKG_SOURCE_VERSION == the $TAG tag commit"