#!/usr/bin/env bash
# security-sweep-publish.sh — publish the weekly sweep report to its
# deduplicated triage issue.
#
# Usage:
#   scripts/security-sweep-publish.sh --report FILE --verdict FILE \
#     --repo OWNER/REPO [--marker MARKER] [--gh CMD]
#
#   --report FILE   the markdown report (scripts/security-sweep-report.sh)
#   --verdict FILE  the verdict that report was built with
#   --repo OWNER/REPO  repository to publish in (gh --repo)
#   --marker MARKER    issue-title marker that makes the issue deduplicated
#                      (default: [security-scan])
#   --gh CMD           GitHub CLI to call (default: gh; tests pass a stub)
#
# Exit codes:
#   0  published, or nothing to publish (a clean verdict)
#   1  NOT published: unreadable/missing report or verdict, a dedup lookup that
#      could not complete, or a failed gh call. An unreadable report never
#      opens an issue, and a failed lookup never opens a second one.
#   2  usage error
#
# Requires the GitHub CLI authenticated through GH_TOKEN in the environment;
# nothing here prints the environment or the token.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib/security-sweep.sh
. "$ROOT/scripts/lib/security-sweep.sh"

REPORT=""
VERDICT=""
REPO=""
MARKER="[security-scan]"
GH=gh

usage() { sed -n '2,25p' "$0"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --report) REPORT=${2:-}; shift 2 ;;
    --verdict) VERDICT=${2:-}; shift 2 ;;
    --repo) REPO=${2:-}; shift 2 ;;
    --marker) MARKER=${2:-}; shift 2 ;;
    --gh) GH=${2:-}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "usage: $0 --report FILE --verdict FILE --repo OWNER/REPO [--marker MARKER] [--gh CMD]" >&2; exit 2 ;;
  esac
done

[ -n "$REPORT" ] && [ -n "$VERDICT" ] && [ -n "$REPO" ] ||
  { echo "usage: $0 --report FILE --verdict FILE --repo OWNER/REPO [--marker MARKER] [--gh CMD]" >&2; exit 2; }

sweep_publish_issue "$REPORT" "$VERDICT" "$REPO" "$MARKER" "$GH" || exit 1
