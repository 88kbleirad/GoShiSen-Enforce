#!/usr/bin/env bash
# release-notes-placeholder-test.sh — regression tests for
# scripts/check-release-notes-placeholders.sh, the gate release-run.sh steps 10
# and 11 run before the body is written and before the publish flip.
#
# What must hold:
#   1. The gate fails (exit 1) on every fill placeholder the notes use: the
#      `<...>` marker and the named values <tag commit>, <tag object>,
#      <pin commit>, <pin pr>, <pin merged>, <derived>.
#   2. It does NOT false-positive on legitimate angle-bracket text: inline code
#      with pseudo-syntax, generic path/example labels (<out>, <dir>, <label>,
#      <tag>), or anything inside an HTML comment.
#   3. It is fail-closed on usage and on unreadable files (exit 2).
#   4. The published notes for the last two releases pass (the narrow
#      definition matches what a real, filled notes file looks like).
#   5. release-run.sh wires the gate into step 10 (before the body is built)
#      and into step 11 (before the flip).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GATE="$ROOT/scripts/check-release-notes-placeholders.sh"
RUNNER="$ROOT/scripts/release-run.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

[ -x "$GATE" ] || fail "$GATE is not executable"

# rc_of <file> — run the gate on one file, echo its exit code
rc_of() {
  local rc=0
  bash "$GATE" "$1" >"$TMP/out" 2>"$TMP/err" || rc=$?
  echo "$rc"
}

# --- 1. positive cases: each placeholder must be caught --------------------
mkdir -p "$TMP/pos"
cat > "$TMP/pos/ellipsis.md" <<'EOF'
| Artifact | size (bytes) | sha256 |
| --- | --- | --- |
| `goshisen-linux-amd64.tar.gz` | `<...>` | `<...>` |
EOF
cat > "$TMP/pos/named-prose.md" <<'EOF'
Tag `v0.2.11` points at `<tag commit>` (tag object `<tag object>`).
EOF
cat > "$TMP/pos/named-fenced.md" <<'EOF'
```sh
scripts/build-apk-release.sh --commit <pin commit> --tag v0.2.11 --label A
```
EOF
cat > "$TMP/pos/named-rest.md" <<'EOF'
The post-tag pin commit `<pin commit>` (PR `<pin pr>`, merged `<pin merged>`):
`PKG_MIRROR_HASH:=<derived>`.
EOF
for f in ellipsis named-prose named-fenced named-rest; do
  rc="$(rc_of "$TMP/pos/$f.md")"
  [ "$rc" -eq 1 ] || { cat "$TMP/err" >&2; fail "$f: exit $rc, expected 1"; }
  grep -q 'FAIL:' "$TMP/err" || fail "$f: failure not reported on stderr"
  grep -qE "[^ ]+:[0-9]+: " "$TMP/err" || fail "$f: no FILE:LINE: hit was printed"
done
# --- 2. negative cases: legitimate angle brackets must pass ----------------
mkdir -p "$TMP/neg"
# the marker must not match an arbitrary three-character name
printf 'a bare <abc> token\n' > "$TMP/neg/abc.md"
cat > "$TMP/neg/published-v0.2.10.md" <<'EOF'
the destination is `0:0:<IPv4 destination>::/64`, and the provenance record is
a one-line `provenance.txt` of the form `<apk> <sha256>`.
EOF
cat > "$TMP/neg/examples.md" <<'EOF'
```sh
scripts/build-apk-release.sh --out <out> --work <scratch-A>
scripts/verify-release-assets.sh --dir <dir> --cli-key <dir>/public_key.pem
# a manifest is build-manifest-<label>.json
# in `<tag>` examples this stays literal
```
EOF
cat > "$TMP/neg/comments.md" <<'EOF'
<!-- the marker <...> and <tag commit> are documented here, not filled -->
release body

<!-- a multi-line comment
     with <pin commit> and <derived>
-->
plain text
EOF
for f in abc published-v0.2.10 examples comments; do
  rc="$(rc_of "$TMP/neg/$f.md")"
  [ "$rc" -eq 0 ] || { cat "$TMP/err" >&2; fail "$f: exit $rc, expected 0 (false positive)"; }
  grep -q 'PASS:' "$TMP/out" || fail "$f: no PASS line on stdout"
done

# --- 3. fail-closed on usage and on an unreadable file ---------------------
rc_of_none() { local rc=0; bash "$GATE" >"$TMP/out" 2>"$TMP/err" || rc=$?; echo "$rc"; }
[ "$(rc_of_none)" -eq 2 ] || fail "no arguments exited non-2"
[ "$(rc_of "$TMP/does-not-exist.md")" -eq 2 ] || fail "missing file exited non-2"

# --- 4. real, published notes pass -----------------------------------------
for notes in "$ROOT/docs/release/v0.2.9-notes.md" "$ROOT/docs/release/v0.2.10-notes.md"; do
  [ -f "$notes" ] || fail "missing published notes $notes"
  rc="$(rc_of "$notes")"
  [ "$rc" -eq 0 ] || { cat "$TMP/err" >&2; fail "$(basename "$notes"): the gate flags a published notes file"; }
done
# A marker inside an inline code span is still a placeholder (the real notes
# put the value cells in backticks), so a published file with one must fail.
printf 'built at `%s`\n' '<pin commit>' > "$TMP/pos/backticked.md"
[ "$(rc_of "$TMP/pos/backticked.md")" -eq 1 ] || fail "a backticked named placeholder was not caught"

# --- 5. the runner wires the gate into steps 10 and 11 ---------------------
grep -q 'check-release-notes-placeholders.sh' "$RUNNER" \
  || fail "scripts/release-run.sh does not call the placeholder gate"
python3 - "$RUNNER" <<'PY' || fail "the gate is not wired into both steps 10 and 11 before their mutation"
import re, sys
src = open(sys.argv[1], encoding="utf-8").read()
def block(n):
    m = re.search(r'cmds_%d\(\) \{\n\s*cat <<EOF\n(.*?)\nEOF\n\}' % n, src, re.S)
    if not m:
        raise SystemExit("cannot find cmds_%d" % n)
    return m.group(1)
b10, b11 = block(10), block(11)
gate = "check-release-notes-placeholders.sh"
if gate not in b10:
    raise SystemExit("step 10 does not run the placeholder gate")
if gate not in b11:
    raise SystemExit("step 11 does not run the placeholder gate")
# order: the gate must precede the step's mutation
if b10.index(gate) > b10.index("gh release upload"):
    raise SystemExit("step 10 runs the gate after the upload")
if b11.index(gate) > b11.index("gh release edit $TAG --draft=false"):
    raise SystemExit("step 11 runs the gate after the flip")
PY

echo "RELEASE-NOTES-PLACEHOLDER-TEST-PASS"
