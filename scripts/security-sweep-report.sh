#!/usr/bin/env bash
# security-sweep-report.sh — build the weekly sweep's markdown report and its
# machine-readable verdict from the scanners' recorded exit statuses and output.
#
# Usage:
#   scripts/security-sweep-report.sh --dir DIR --report FILE --verdict FILE \
#     [--sha SHA] [--run-url URL]
#
#   --dir DIR       directory holding <scanner>.exit and <scanner>.txt for
#                   govulncheck, staticcheck and gosec
#   --report FILE   markdown report to write (its parent directory is created)
#   --verdict FILE  key=value verdict to write (status, findings,
#                   scanner_failure, sha, report, scanner_<name>)
#   --sha SHA       commit the sweep ran against, for the report header
#   --run-url URL   this run's URL, for the report header
#
# Exit codes:
#   0  report and verdict written (whatever the verdict says)
#   1  the report or the verdict could not be written
#   2  usage error
#
# The verdict is data, not the gate. The sweep applies it with
# scripts/security-sweep-enforce.sh after the report has been published, so a
# finding or a scanner failure can never prevent report generation.
# Scanner output is never embedded: the report carries allowlisted counts and
# identifiers extracted from it (see sweep_finding_metadata).

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib/security-sweep.sh
. "$ROOT/scripts/lib/security-sweep.sh"

DIR=""
REPORT=""
VERDICT=""
SHA=unknown
URL=""

usage() { sed -n '2,26p' "$0"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR=${2:-}; shift 2 ;;
    --report) REPORT=${2:-}; shift 2 ;;
    --verdict) VERDICT=${2:-}; shift 2 ;;
    --sha) SHA=${2:-}; shift 2 ;;
    --run-url) URL=${2:-}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "usage: $0 --dir DIR --report FILE --verdict FILE [--sha SHA] [--run-url URL]" >&2; exit 2 ;;
  esac
done

[ -n "$DIR" ] && [ -n "$REPORT" ] && [ -n "$VERDICT" ] ||
  { echo "usage: $0 --dir DIR --report FILE --verdict FILE [--sha SHA] [--run-url URL]" >&2; exit 2; }

sweep_build_report "$DIR" "$REPORT" "$VERDICT" "$SHA" "$URL" || exit 1

echo "status=$(sweep_verdict_get "$VERDICT" status) findings=$(sweep_verdict_get "$VERDICT" findings) scanner_failure=$(sweep_verdict_get "$VERDICT" scanner_failure)"
echo "wrote $REPORT and $VERDICT"
