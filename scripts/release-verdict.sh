#!/usr/bin/env bash
# release-verdict.sh — the step-10 (signed VM smoke) verdict that step 11 of
# scripts/release-run.sh requires before it will publish a release.
#
# The file is a key=value list, one field per line ('#' comments and blank
# lines ignored). Required fields:
#
#   verdict=PASS
#   tag=v0.2.10
#   apk=goshisen-0.2.10-r1.apk
#   apk_sha256=<64 lowercase hex — the signed apk file, i.e. what is published>
#   apk_created=<UTC ISO-8601, e.g. 2026-12-02T06:54:21Z>
#   smoke_started=<UTC ISO-8601>
#   recorded_at=<UTC ISO-8601 — must be later than apk_created>
#
# Optional fields: checks=48/48, probes_leaked=0/60.
#
#   scripts/release-verdict.sh write --file FILE --tag vX --apk SIGNED_APK \
#     [--apk-created ISO] [--smoke-started ISO] [--checks 48/48] \
#     [--probes-leaked 0/60]
#       Writes the file (mkdir -p its directory, atomic replace); prints the
#       recorded apk_sha256 on stdout.
#
#   scripts/release-verdict.sh check --file FILE --tag vX [--apk SIGNED_APK] \
#     [--apk-sha SHA]
#       Prints the recorded apk_sha256 on stdout and exits 0 only when the file
#       exists, verdict=PASS, the tag matches, apk_sha256 is 64 lowercase hex,
#       the apk file (when given) has that sha256, --apk-sha (when given)
#       matches, and recorded_at is later than apk_created. Otherwise exits 1
#       with RELEASE-VERDICT-FAIL on stderr.
#
# The lab harness writes this file at the end of a PASS when
# RELEASE_VERDICT_FILE (and RELEASE_VERDICT_TAG) are set:
# scripts/openwrt-upgrade-e2e.sh. Step 10 of the release-run plan writes it
# after attaching the signed apk. Path used by the plan:
#   <evidence-dir>/step10-verdict.txt
set -euo pipefail

die() { echo "RELEASE-VERDICT-FAIL: $*" >&2; exit 1; }
usage() {
  cat >&2 <<'U'
usage: release-verdict.sh write --file FILE --tag vX --apk SIGNED_APK
                                 [--apk-created ISO] [--smoke-started ISO]
                                 [--checks 48/48] [--probes-leaked 0/60]
       release-verdict.sh check --file FILE --tag vX [--apk SIGNED_APK]
                                 [--apk-sha SHA]
See the header of this script for the file format.
U
  exit 2
}
iso_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
iso_of_file() { date -u -r "$1" +%Y-%m-%dT%H:%M:%SZ; }
is_iso() { [[ "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; }

[ $# -ge 1 ] || usage
MODE=$1; shift
case "$MODE" in write|check) ;; *) usage ;; esac

FILE=""; TAG=""; APK=""; APK_CREATED=""; SMOKE_STARTED=""; CHECKS=""; PROBES=""; APK_SHA=""
while [ $# -gt 0 ]; do
  case "$1" in
    --file)          FILE=${2:?--file needs a value}; shift 2 ;;
    --tag)           TAG=${2:?--tag needs a value}; shift 2 ;;
    --apk)           APK=${2:?--apk needs a value}; shift 2 ;;
    --apk-created)   APK_CREATED=${2:?--apk-created needs a value}; shift 2 ;;
    --smoke-started) SMOKE_STARTED=${2:?--smoke-started needs a value}; shift 2 ;;
    --checks)        CHECKS=${2:?--checks needs a value}; shift 2 ;;
    --probes-leaked) PROBES=${2:?--probes-leaked needs a value}; shift 2 ;;
    --apk-sha)       APK_SHA=${2:?--apk-sha needs a value}; shift 2 ;;
    -h|--help)       usage ;;
    *)               die "unknown argument: $1" ;;
  esac
done
[ -n "$FILE" ] || die "--file is required"
[ -n "$TAG" ] || die "--tag is required"

if [ "$MODE" = write ]; then
  [ -n "$APK" ] || die "write needs --apk SIGNED_APK"
  [ -f "$APK" ] || die "no such apk: $APK"
  sha=$(sha256sum "$APK" | cut -d' ' -f1)
  if [ -n "$APK_CREATED" ]; then
    is_iso "$APK_CREATED" || die "--apk-created is not UTC ISO-8601: $APK_CREATED"
  else
    APK_CREATED=$(iso_of_file "$APK")
    is_iso "$APK_CREATED" || die "cannot read the apk's creation time: $APK"
  fi
  [ -n "$SMOKE_STARTED" ] || SMOKE_STARTED=$(iso_now)
  is_iso "$SMOKE_STARTED" || die "--smoke-started is not UTC ISO-8601: $SMOKE_STARTED"
  now=$(iso_now)
  # Lexicographic comparison is exact for this fixed-width UTC format.
  [ "$now" \> "$APK_CREATED" ] \
    || die "recorded_at ($now) is not later than the apk's creation ($APK_CREATED)"
  mkdir -p "$(dirname "$FILE")"
  tmp=$(mktemp "$FILE.XXXXXX")
  {
    echo "# release step-10 verdict — written by scripts/release-verdict.sh"
    echo "verdict=PASS"
    echo "tag=$TAG"
    echo "apk=$(basename "$APK")"
    echo "apk_sha256=$sha"
    echo "apk_created=$APK_CREATED"
    echo "smoke_started=$SMOKE_STARTED"
    echo "recorded_at=$now"
    if [ -n "$CHECKS" ]; then echo "checks=$CHECKS"; fi
    if [ -n "$PROBES" ]; then echo "probes_leaked=$PROBES"; fi
    true
  } > "$tmp"
  mv -f "$tmp" "$FILE"
  echo "RELEASE-VERDICT-WRITTEN: $FILE (tag $TAG, apk_sha256 $sha)" >&2
  echo "$sha"
  exit 0
fi

# check
[ -f "$FILE" ] || die "missing verdict file: $FILE (a PASSING step-10 smoke must record one first)"
declare -A kv=()
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) continue ;; esac
  case "$line" in *=*) ;; *) die "malformed line, want key=value: $line" ;; esac
  k=${line%%=*}; v=${line#*=}
  if [ -n "${kv[$k]+x}" ]; then die "duplicate field: $k"; fi
  kv[$k]=$v
done < "$FILE"

[ "${kv[verdict]:-}" = PASS ] || die "verdict is '${kv[verdict]:-missing}', not PASS"
[ "${kv[tag]:-}" = "$TAG" ] || die "verdict is for tag '${kv[tag]:-missing}', not $TAG"
sha=${kv[apk_sha256]:-}
[[ "$sha" =~ ^[0-9a-f]{64}$ ]] || die "apk_sha256 missing or not 64 lowercase hex"
created=${kv[apk_created]:-}
recorded=${kv[recorded_at]:-}
is_iso "$created" || die "apk_created missing or not UTC ISO-8601"
is_iso "$recorded" || die "recorded_at missing or not UTC ISO-8601"
[ "$recorded" \> "$created" ] \
  || die "verdict recorded_at ($recorded) is not later than the apk's creation ($created)"
if [ -n "$APK_SHA" ] && [ "$APK_SHA" != "$sha" ]; then
  die "verdict names apk_sha256 $sha, but $APK_SHA was given"
fi
if [ -n "$APK" ]; then
  [ -f "$APK" ] || die "no such apk: $APK"
  got=$(sha256sum "$APK" | cut -d' ' -f1)
  [ "$got" = "$sha" ] || die "apk $APK has sha256 $got, the verdict names $sha"
fi
echo "RELEASE-VERDICT-PASS: tag $TAG, apk_sha256 $sha, apk_created $created, recorded_at $recorded" >&2
echo "$sha"