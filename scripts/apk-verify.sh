#!/usr/bin/env bash
# GoShiSen-Enforce — verify OpenWrt .apk packages against a trust store.
#
# Fail-closed verification of v3 APK signatures using apk-tools `verify`
# with a keys directory (the package-manager trust store analogue of
# /etc/apk/keys). Unsigned or wrong-key packages are rejected.
#
# Exit codes:
#   0  all apks verified (trusted signature + optional sha256 match)
#   1  usage / missing trust anchor
#   2  an apk file missing, or the apk tool is not found
#   4  an apk is UNTRUSTED or fails the optional recorded-sha256 check
#
# `apk verify` validates the whole v3 package file: the embedded signature,
# the package's internal hashes, and the file format itself. Appended bytes
# fail its format check ("file format is invalid or inconsistent", exit 1)
# even without --sha256 (apk-tools 3.0.5; issue #241). It still does NOT
# compare the bytes against a recorded build hash, so a tamper that still
# parses passes it. When --sha256 is passed (release/provenance flow), the
# full-file hash comparison is enforced too: an independent end-to-end check
# that the bytes are the ones we published (fail-closed on any mismatch).
#
# Usage:
#   apk-verify.sh --keys-dir /etc/apk/keys goshisen-0.2.0-r5.apk [...]
#   apk-verify.sh --key ANCHOR.pub goshisen-0.2.0-r5.apk
#   apk-verify.sh --sha256 <file>=<hash> [...]  (repeatable)
set -euo pipefail

APK="${APK_TOOL:-apk}"
KEYS_DIR=""
KEY=""
APKS=()
declare -A EXPECT_SHA256

usage() {
  echo "usage: $0 (--keys-dir DIR|--key FILE) [--sha256 file=hash] FILE.apk [...]" >&2
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --keys-dir) KEYS_DIR="$2"; shift 2 ;;
    --key) KEY="$2"; shift 2 ;;
    --sha256)
      pair="$2"; f="${pair%%=*}"; h="${pair#*=}"
      [[ "$pair" == *=* && -n "$f" && "$h" =~ ^[0-9a-f]{64}$ ]] || usage
      EXPECT_SHA256["$f"]="$h"
      shift 2 ;;
    -*) usage ;;
    *) APKS+=("$1"); shift ;;
  esac
done

[ "${#APKS[@]}" -gt 0 ] || usage
# Reject misspelled paths rather than silently dropping an explicit byte pin.
for f in "${!EXPECT_SHA256[@]}"; do
  matched=0
  for a in "${APKS[@]}"; do
    if [ "$f" = "$a" ]; then matched=1; break; fi
  done
  [ "$matched" = 1 ] || { echo "ERROR: --sha256 names an unselected apk: $f" >&2; exit 1; }
done

tmpdir=""
if [ -n "$KEYS_DIR" ]; then
  [ -d "$KEYS_DIR" ] || { echo "ERROR: keys dir $KEYS_DIR missing" >&2; exit 1; }
  kd="$KEYS_DIR"
elif [ -n "$KEY" ]; then
  [ -f "$KEY" ] || { echo "ERROR: key $KEY missing" >&2; exit 1; }
  tmpdir="$(mktemp -d)"; trap 'rm -rf "$tmpdir"' EXIT
  cp "$KEY" "$tmpdir/anchor.pub"
  kd="$tmpdir"
else
  usage
fi

# The tool is an environment dependency, not part of the signature verdict:
# a missing binary must be exit 2, never the apk UNTRUSTED class (4).
if ! command -v "$APK" >/dev/null 2>&1; then
  echo "ERROR: apk tool not found: $APK (set APK_TOOL to an executable apk-tools v3 binary)" >&2
  exit 2
fi

rc=0
for a in "${APKS[@]}"; do
  [ -f "$a" ] || { echo "ERROR: apk $a not found" >&2; exit 2; }
  tool_rc=0
  out="$("$APK" verify --keys-dir "$kd" "$a" 2>&1)" || tool_rc=$?
  if [ "$tool_rc" -ne 0 ]; then
    echo "VERIFY-FAIL: $a: apk verify exited $tool_rc: $out" >&2
    rc=4
  elif grep -q "UNTRUSTED" <<<"$out"; then
    echo "VERIFY-FAIL: $a: $out" >&2
    rc=4
  elif grep -q ": OK" <<<"$out"; then
    if [ -n "${EXPECT_SHA256["$a"]:-}" ]; then
      got=$(sha256sum "$a" | awk '{print $1}')
      if [ "$got" != "${EXPECT_SHA256["$a"]}" ]; then
        echo "VERIFY-FAIL: $a: sha256 mismatch (recorded ${EXPECT_SHA256["$a"]}, got $got)" >&2
        rc=4
      else
        echo "OK: $a (trusted signature + sha256 match)"
      fi
    else
      echo "OK: $a (trusted signature)"
    fi
  else
    echo "VERIFY-FAIL: $a: unexpected output: $out" >&2
    rc=4
  fi
done
exit "$rc"
