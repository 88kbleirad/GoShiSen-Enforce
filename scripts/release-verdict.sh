#!/usr/bin/env bash
# release-verdict.sh — the signed-smoke verdict that step 11 of
# scripts/release-run.sh requires before it will publish a release.
#
# It is a guard against mistakes, NOT a security control: the file is written
# on the maintainer's host and anyone with access there can write one. What it
# buys is that the publish flip cannot happen by pasting printed blocks — the
# file is only produced by a lab run in which every check passed, and step 11
# refuses to publish when the recorded numbers disagree with that run.
#
# The ONLY writer is scripts/openwrt-upgrade-e2e.sh (at the end of a run in
# which every counted check passed). Nothing printed by release-run.sh writes
# it.
#
# File format: key=value, one field per line ('#' comments and blank lines
# ignored). Every field below is required by `check`:
#
#   verdict=PASS
#   tag=v0.2.10
#   apk=goshisen-0.2.10-r1.apk
#   apk_sha256=<64 lowercase hex — the signed apk file, i.e. what is published>
#   apk_created=<UTC ISO-8601>
#   checks_passed=<n>              # == checks_total, > 0
#   checks_total=<n>
#   probes_leaked=0                # must be 0
#   probes_total=<n>               # > 0
#   payload_crosscheck=done        # the harness ran its payload-vs-apk cross-check
#                                  # (a run that could not run it records `skipped`
#                                  # and is refused by `check`)
#   harness_sha256=<64 hex sha256 of scripts/openwrt-upgrade-e2e.sh>
#   evidence_sums_sha256=<64 hex sha256 of the evidence dir's SHA256SUMS>
#   signature_mode=trusted-anchor  # the apk was installed without --allow-untrusted
#   smoke_started=<UTC ISO-8601>
#   recorded_at=<UTC ISO-8601 — later than apk_created>
#
#   scripts/release-verdict.sh write --file FILE --tag vX --apk SIGNED_APK \
#     --checks-passed N --checks-total N --probes-leaked 0 --probes-total N \
#     --harness scripts/openwrt-upgrade-e2e.sh --evidence-sums DIR/SHA256SUMS \
#     --signature-mode trusted-anchor --payload-crosscheck done|skipped \
#     [--smoke-started ISO] [--apk-created ISO]
#       Writes the file (mkdir -p its directory, atomic replace); prints the
#       recorded apk_sha256 on stdout. Refuses to write an invalid record.
#
#   scripts/release-verdict.sh check --file FILE --tag vX [--apk SIGNED_APK] \
#     [--apk-sha SHA] [--harness FILE] [--evidence-sums FILE]
#       Prints the recorded apk_sha256 on stdout and exits 0 only when every
#       field is present and consistent (see the header of the file it reads).
#       Otherwise exits 1 with RELEASE-VERDICT-FAIL on stderr.
set -euo pipefail

die() { echo "RELEASE-VERDICT-FAIL: $*" >&2; exit 1; }
usage() {
  cat >&2 <<'U'
usage: release-verdict.sh write --file FILE --tag vX --apk SIGNED_APK
                                 --checks-passed N --checks-total N
                                 --probes-leaked N --probes-total N
                                 --harness FILE --evidence-sums FILE
                                 --signature-mode MODE
                                 [--smoke-started ISO] [--apk-created ISO]
       release-verdict.sh check --file FILE --tag vX [--apk SIGNED_APK]
                                 [--apk-sha SHA] [--harness FILE]
                                 [--evidence-sums FILE]
See the header of this script for the file format.
U
  exit 2
}
iso_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
iso_of_file() { date -u -r "$1" +%Y-%m-%dT%H:%M:%SZ; }
is_iso() {
  [[ "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] &&
    [ "$(date -u -d "$1" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)" = "$1" ]
}
is_sha() { [[ "$1" =~ ^[0-9a-f]{64}$ ]]; }
is_pos_int() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -gt 0 ]; }
sums_of() { sha256sum "$1" | cut -d' ' -f1; }

# Fields `check` requires, in the order the file lists them.
REQUIRED_FIELDS="verdict tag apk apk_sha256 apk_created checks_passed checks_total probes_leaked probes_total payload_crosscheck harness_sha256 evidence_sums_sha256 signature_mode smoke_started recorded_at"

[ $# -ge 1 ] || usage
MODE=$1; shift
case "$MODE" in write|check) ;; *) usage ;; esac

FILE=""; TAG=""; APK=""; APK_CREATED=""; SMOKE_STARTED=""; APK_SHA=""
CHECKS_PASSED=""; CHECKS_TOTAL=""; PROBES_LEAKED=""; PROBES_TOTAL=""
HARNESS=""; EVIDENCE_SUMS=""; SIGNATURE_MODE=""; PAYLOAD_CROSSCHECK=""
while [ $# -gt 0 ]; do
  case "$1" in
    --file)           FILE=${2:?--file needs a value}; shift 2 ;;
    --tag)            TAG=${2:?--tag needs a value}; shift 2 ;;
    --apk)            APK=${2:?--apk needs a value}; shift 2 ;;
    --apk-created)    APK_CREATED=${2:?--apk-created needs a value}; shift 2 ;;
    --smoke-started)  SMOKE_STARTED=${2:?--smoke-started needs a value}; shift 2 ;;
    --apk-sha)        APK_SHA=${2:?--apk-sha needs a value}; shift 2 ;;
    --checks-passed)  CHECKS_PASSED=${2:?--checks-passed needs a value}; shift 2 ;;
    --checks-total)   CHECKS_TOTAL=${2:?--checks-total needs a value}; shift 2 ;;
    --probes-leaked)  PROBES_LEAKED=${2:?--probes-leaked needs a value}; shift 2 ;;
    --probes-total)   PROBES_TOTAL=${2:?--probes-total needs a value}; shift 2 ;;
    --harness)        HARNESS=${2:?--harness needs a value}; shift 2 ;;
    --evidence-sums)  EVIDENCE_SUMS=${2:?--evidence-sums needs a value}; shift 2 ;;
    --signature-mode) SIGNATURE_MODE=${2:?--signature-mode needs a value}; shift 2 ;;
    --payload-crosscheck) PAYLOAD_CROSSCHECK=${2:?--payload-crosscheck needs a value}; shift 2 ;;
    -h|--help)        usage ;;
    *)                die "unknown argument: $1" ;;
  esac
done
[ -n "$FILE" ] || die "--file is required"
[ -n "$TAG" ] || die "--tag is required"

if [ "$MODE" = write ]; then
  [ -n "$APK" ] || die "write needs --apk SIGNED_APK"
  [ -f "$APK" ] || die "no such apk: $APK"
  [ -n "$HARNESS" ] || die "write needs --harness (the script that ran the checks)"
  [ -f "$HARNESS" ] || die "no such harness: $HARNESS"
  [ -n "$EVIDENCE_SUMS" ] || die "write needs --evidence-sums (the evidence dir's SHA256SUMS)"
  [ -f "$EVIDENCE_SUMS" ] || die "no such evidence SHA256SUMS: $EVIDENCE_SUMS"
  [ -n "$SIGNATURE_MODE" ] || die "write needs --signature-mode (trusted-anchor, or allow-untrusted)"
  [ -n "$PAYLOAD_CROSSCHECK" ] || die "write needs --payload-crosscheck (done, or skipped)"
  case "$PAYLOAD_CROSSCHECK" in done|skipped) ;; *) die "--payload-crosscheck must be done or skipped: $PAYLOAD_CROSSCHECK" ;; esac
  is_pos_int "$CHECKS_TOTAL" || die "--checks-total must be a positive integer"
  is_pos_int "$CHECKS_PASSED" || die "--checks-passed must be a positive integer"
  [ "$CHECKS_PASSED" = "$CHECKS_TOTAL" ] \
    || die "--checks-passed ($CHECKS_PASSED) != --checks-total ($CHECKS_TOTAL)"
  [ "$PROBES_LEAKED" = 0 ] || die "--probes-leaked must be 0 (a leaked deny probe is a fail-open)"
  is_pos_int "$PROBES_TOTAL" || die "--probes-total must be a positive integer"
  sha=$(sums_of "$APK")
  harness_sha=$(sums_of "$HARNESS")
  sums_sha=$(sums_of "$EVIDENCE_SUMS")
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
  [ "$SMOKE_STARTED" \> "$APK_CREATED" ] || [ "$SMOKE_STARTED" = "$APK_CREATED" ] \
    || die "smoke_started precedes apk_created"
  [ "$SMOKE_STARTED" \< "$now" ] || [ "$SMOKE_STARTED" = "$now" ] \
    || die "smoke_started is later than recorded_at"
  mkdir -p "$(dirname "$FILE")"
  tmp=$(mktemp "$FILE.XXXXXX")
  {
    echo "# release step-10 verdict — written by scripts/openwrt-upgrade-e2e.sh"
    echo "verdict=PASS"
    echo "tag=$TAG"
    echo "apk=$(basename "$APK")"
    echo "apk_sha256=$sha"
    echo "apk_created=$APK_CREATED"
    echo "checks_passed=$CHECKS_PASSED"
    echo "checks_total=$CHECKS_TOTAL"
    echo "probes_leaked=$PROBES_LEAKED"
    echo "probes_total=$PROBES_TOTAL"
    echo "payload_crosscheck=$PAYLOAD_CROSSCHECK"
    echo "harness_sha256=$harness_sha"
    echo "evidence_sums_sha256=$sums_sha"
    echo "signature_mode=$SIGNATURE_MODE"
    echo "smoke_started=$SMOKE_STARTED"
    echo "recorded_at=$now"
  } > "$tmp"
  mv -f "$tmp" "$FILE"
  echo "RELEASE-VERDICT-WRITTEN: $FILE (tag $TAG, apk_sha256 $sha, checks $CHECKS_PASSED/$CHECKS_TOTAL, payload_crosscheck $PAYLOAD_CROSSCHECK, signature_mode $SIGNATURE_MODE)" >&2
  echo "$sha"
  exit 0
fi

# check
[ -f "$FILE" ] || die "missing verdict file: $FILE (only a passing signed-smoke run writes one)"
declare -A kv=()
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) continue ;; esac
  case "$line" in *=*) ;; *) die "malformed line, want key=value: $line" ;; esac
  k=${line%%=*}; v=${line#*=}
  if [ -n "${kv[$k]+x}" ]; then die "duplicate field: $k"; fi
  kv[$k]=$v
done < "$FILE"

for f in $REQUIRED_FIELDS; do
  [ -n "${kv[$f]:-}" ] || die "field $f is missing or empty in $FILE"
done
[ "${kv[verdict]}" = PASS ] || die "verdict is '${kv[verdict]}', not PASS"
[ "${kv[tag]}" = "$TAG" ] || die "verdict is for tag '${kv[tag]}', not $TAG"
sha=${kv[apk_sha256]}
is_sha "$sha" || die "apk_sha256 is not 64 lowercase hex"
is_pos_int "${kv[checks_total]}" || die "checks_total is not a positive integer: ${kv[checks_total]}"
is_pos_int "${kv[checks_passed]}" || die "checks_passed is not a positive integer: ${kv[checks_passed]}"
[ "${kv[checks_passed]}" = "${kv[checks_total]}" ] \
  || die "checks_passed (${kv[checks_passed]}) != checks_total (${kv[checks_total]})"
[ "${kv[probes_leaked]}" = 0 ] || die "probes_leaked is ${kv[probes_leaked]}, must be 0"
is_pos_int "${kv[probes_total]}" || die "probes_total is not a positive integer: ${kv[probes_total]}"
[ "${kv[signature_mode]}" = trusted-anchor ] \
  || die "signature_mode is '${kv[signature_mode]}', not trusted-anchor (the apk must be installed without --allow-untrusted)"
# A skipped cross-check is not counted by the harness (its `ck` never runs), so
# checks_total alone cannot tell the two runs apart: require it to have run.
[ "${kv[payload_crosscheck]}" = done ] \
  || die "payload_crosscheck is '${kv[payload_crosscheck]}', not done (the harness must have run its payload-vs-apk cross-check)"
is_sha "${kv[harness_sha256]}" || die "harness_sha256 is not 64 lowercase hex"
is_sha "${kv[evidence_sums_sha256]}" || die "evidence_sums_sha256 is not 64 lowercase hex"
created=${kv[apk_created]}; recorded=${kv[recorded_at]}
is_iso "$created" || die "apk_created is not UTC ISO-8601"
is_iso "$recorded" || die "recorded_at is not UTC ISO-8601"
is_iso "${kv[smoke_started]}" || die "smoke_started is not UTC ISO-8601"
[ "$recorded" \> "$created" ] \
  || die "verdict recorded_at ($recorded) is not later than the apk's creation ($created)"
[ "${kv[smoke_started]}" \> "$created" ] || [ "${kv[smoke_started]}" = "$created" ] \
  || die "smoke_started precedes apk_created"
[ "${kv[smoke_started]}" \< "$recorded" ] || [ "${kv[smoke_started]}" = "$recorded" ] \
  || die "smoke_started is later than recorded_at"
now=$(iso_now)
[ "$recorded" \< "$now" ] || [ "$recorded" = "$now" ] \
  || die "recorded_at is in the future"
if [ -n "$HARNESS" ]; then
  [ -f "$HARNESS" ] || die "no such harness: $HARNESS"
  got=$(sums_of "$HARNESS")
  [ "$got" = "${kv[harness_sha256]}" ] \
    || die "$HARNESS has sha256 $got, the verdict recorded ${kv[harness_sha256]}"
fi
if [ -n "$EVIDENCE_SUMS" ]; then
  [ -f "$EVIDENCE_SUMS" ] || die "no such evidence SHA256SUMS: $EVIDENCE_SUMS"
  got=$(sums_of "$EVIDENCE_SUMS")
  [ "$got" = "${kv[evidence_sums_sha256]}" ] \
    || die "$EVIDENCE_SUMS has sha256 $got, the verdict recorded ${kv[evidence_sums_sha256]}"
fi
if [ -n "$APK_SHA" ] && [ "$APK_SHA" != "$sha" ]; then
  die "verdict names apk_sha256 $sha, but $APK_SHA was given"
fi
if [ -n "$APK" ]; then
  [ -f "$APK" ] || die "no such apk: $APK"
  got=$(sums_of "$APK")
  [ "$got" = "$sha" ] || die "apk $APK has sha256 $got, the verdict names $sha"
fi
echo "RELEASE-VERDICT-PASS: tag $TAG, apk_sha256 $sha, checks ${kv[checks_passed]}/${kv[checks_total]}, probes ${kv[probes_leaked]}/${kv[probes_total]}, signature_mode ${kv[signature_mode]}, apk_created $created, recorded_at $recorded" >&2
echo "$sha"