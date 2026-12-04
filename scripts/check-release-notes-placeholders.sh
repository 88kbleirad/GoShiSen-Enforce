#!/usr/bin/env bash
# GoShiSen-Enforce — fail when release notes still contain a fill placeholder.
#
# Why: scripts/release-run.sh step 10 builds the published body from
# docs/release/<tag>-notes.md and `gh release edit --notes-file` writes it into
# the draft; step 11 then flips the draft to published, and the body of a
# published release in this repository is immutable. A leftover placeholder
# would therefore be copied into the operator-facing promise, and the wrapper
# does not reject leftovers by itself — this gate does.
#
# Definition of "placeholder" (deliberately narrow — see
# tests/ci/release-notes-placeholder-test.sh for the positive and negative
# cases):
#
#   * the literal ellipsis marker `<...>`, and
#   * the release-specific names `<tag commit>`, `<tag object>`,
#     `<pin commit>`, `<pin pr>`, `<pin merged>`, `<derived>`.
#
# Any other angle-bracket text is prose and allowed, so a filled file does not
# false-positive on:
#   * Markdown inline code with pseudo-syntax, e.g. `0:0:<IPv4 destination>::/64`
#     or `of the form <apk> <sha256>`;
#   * generic path labels used in examples, e.g. <out>, <dir>, <scratch-A>,
#     <label>, or a bare <tag>;
#   * anything inside an HTML comment (`<!-- ... -->`), the notes' own way of
#     documenting the marker.
#
# The gate scans line by line and prints FILE:LINE: text for every hit, so the
# maintainer sees exactly which values to fill.
#
# Usage:
#   scripts/check-release-notes-placeholders.sh FILE [FILE...]
#
# Exit codes:
#   0  no placeholder found
#   1  at least one placeholder found (every hit printed to stderr)
#   2  usage error, or a file cannot be read
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "usage: $0 FILE [FILE...]" >&2
  exit 2
fi

# The placeholder names, as a single ERE. The dots of `<...>` are matched with
# a character class ([.]) rather than an escaped `\.`: awk's `-v` assignment
# eats a backslash escape (`\.` becomes `.`, which then matches <abc>), so the
# regex carries no backslash at all.
PLACEHOLDER_RE='<([.][.][.]|tag commit|tag object|pin commit|pin pr|pin merged|derived)>'

files_with_hits=0
for f in "$@"; do
  [ -r "$f" ] || { echo "ERROR: cannot read $f" >&2; exit 2; }
  # Strip HTML comments (single-line and multi-line) before matching: a comment
  # may name a placeholder without the file still carrying a value to fill.
  hits="$(awk -v re="$PLACEHOLDER_RE" '
    {
      line = $0
      while (1) {
        if (incomment) {
          if (match(line, /-->/)) { line = substr(line, RSTART + 3); incomment = 0; continue }
          line = ""; break
        }
        if (match(line, /<!--/)) {
          pre = substr(line, 1, RSTART - 1)
          rest = substr(line, RSTART + 4)
          if (match(rest, /-->/)) { line = pre substr(rest, RSTART + 3); continue }
          line = pre; incomment = 1; break
        }
        break
      }
      if (line ~ re) printf "%s:%d: %s\n", FILENAME, FNR, line
    }
  ' "$f")"
  if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    files_with_hits=$((files_with_hits + 1))
  fi
done

if [ "$files_with_hits" -gt 0 ]; then
  echo "FAIL: release notes still contain fill placeholders (fill them from the build/sign artifacts; see the notes' \"Fill from the artifacts\" list)" >&2
  exit 1
fi
echo "PASS: no release-notes placeholders"
