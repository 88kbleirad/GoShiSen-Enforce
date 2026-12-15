#!/usr/bin/env bash
# security-sweep-enforce.sh — apply the weekly sweep's verdict to the job
# status, after the report has been published.
#
# Usage:
#   scripts/security-sweep-enforce.sh --verdict FILE
#
#   --verdict FILE  the key=value verdict scripts/security-sweep-report.sh wrote
#
# Exit codes:
#   0  every scanner completed and reported no findings
#   1  security findings, a scanner that did not complete, a verdict that is
#      missing/unreadable/unrecognised (fail closed: "no result" is never read
#      as "no findings")
#   2  usage error
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib/security-sweep.sh
. "$ROOT/scripts/lib/security-sweep.sh"

VERDICT=""

usage() { sed -n '2,17p' "$0"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --verdict) VERDICT=${2:-}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "usage: $0 --verdict FILE" >&2; exit 2 ;;
  esac
done

[ -n "$VERDICT" ] || { echo "usage: $0 --verdict FILE" >&2; exit 2; }

sweep_enforce "$VERDICT" || exit 1
