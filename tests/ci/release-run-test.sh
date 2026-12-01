#!/usr/bin/env bash
# release-run-test.sh — regression test for scripts/release-run.sh (P3.11).
#
# Contract, both modes:
#   --dry-run  prints every step with its exact commands and expected evidence,
#              validates the tag through the S-003 guard, and mutates nothing —
#              no tag, no directory, no working-tree change.
#   --execute  runs the `agent` steps, stops at the first `maintainer`/`manual`
#              step with the exact commands, refuses to run a step whose inputs
#              are missing, and writes one evidence file per run. A failing gate
#              stops the run (fail-closed) and never tags anything.
#
# Execution is exercised against scratch git fixtures (GATE_REPO/--repo), so no
# real release, tag, credential or lab is touched.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RUN="$ROOT/scripts/release-run.sh"
TAG="v9.9.9"
VER="${TAG#v}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# run <expected-exit> <args...> — captures stdout+stderr into $OUT
run() {
  local want="$1"; shift
  local rc=0
  OUT="$(bash "$RUN" "$@" 2>&1)" || rc=$?
  [ "$rc" -eq "$want" ] || { printf '%s\n' "$OUT" >&2; fail "exit $rc, want $want for: $*"; }
}

grep_out() { grep -qF -- "$1" <<<"$OUT" || { printf '%s\n' "$OUT" >&2; fail "output missing: $1"; }; }
deny_out() { ! grep -qF -- "$1" <<<"$OUT" || { printf '%s\n' "$OUT" >&2; fail "output must not contain: $1"; }; }

# A stub `gh` records every invocation: the paths this test drives (dry-run and
# the agent steps it can run) must execute no gh and no git mutation at all.
mkdir -p "$TMP/bin"
cat > "$TMP/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "gh $*" >> "${GH_LOG:-/dev/null}"
exit 1
STUB
chmod +x "$TMP/bin/gh"
GH_LOG="$TMP/gh-calls.log"; : > "$GH_LOG"; export GH_LOG
export PATH="$TMP/bin:$PATH"

# make_fixture <dir> <pkg-version> — a clean git repo on main (origin/main in
# sync) carrying openwrt/Makefile and a symlink to the real scripts, which is
# what step 1 (validate + F-01 gate) inspects.
make_fixture() {
  local fx="$1" ver="$2"
  rm -rf "$fx" "$fx.origin"
  mkdir -p "$fx/openwrt"
  git init -q -b main "$fx"
  git -C "$fx" config user.email t@example.com
  git -C "$fx" config user.name t
  printf 'PKG_VERSION:=%s\nPKG_RELEASE:=1\n' "$ver" > "$fx/openwrt/Makefile"
  ln -s "$ROOT/scripts" "$fx/scripts"
  git -C "$fx" add -A
  git -C "$fx" commit -qm "fixture $ver"
  git init -q --bare "$fx.origin"
  git -C "$fx" remote add origin "$fx.origin"
  git -C "$fx" push -q -u origin main
}

# ---- fail-closed argument handling -------------------------------------
run 2
grep_out "missing --tag"

run 2 --tag "$TAG"
grep_out "one of --dry-run / --execute is required"

run 2 --tag "$TAG" --dry-run --execute
grep_out "usage:"

run 2 --tag "$TAG" --frobnicate
run 2 --tag "$TAG" --dry-run --build-commit deadbeef
grep_out "invalid --build-commit"
run 2 --tag "$TAG" --dry-run --from-step 0
grep_out "1..12"

# S-003: the tag reaches shell commands later; it is rejected before use.
for bad in 'v1.0;touch /tmp/pwned' 'v1.0$(id)' 'v1.0`id`' 'v1.0|true' 'v1.0 0.2' 'v0.2' '1.2.3'; do
  run 4 --tag "$bad" --dry-run
  grep_out "does not match"
done

# ---- the dry-run plan ---------------------------------------------------
evidence_default="${RELEASE_RUN_EVIDENCE:-$HOME/release-evidence}/$TAG-"
before_status="$(git -C "$ROOT" status --porcelain)"
before_tags="$(git -C "$ROOT" tag -l "$TAG")"

run 0 --tag "$TAG" --dry-run

n=0
for title in \
  "Tag-name guard and F-01 pre-tag gate" \
  "Annotated tag and push" \
  "Release workflow: validate -> build -> sign (draft release)" \
  "Post-tag pin PR (openwrt/Makefile only)" \
  "apk build A/B (reproducibility)" \
  "Manifest + pin/version gates" \
  "Unsigned VM smoke (privileged QEMU lab)" \
  "Put the unsigned apk into the draft release" \
  "Production apk signing dispatch" \
  "Signed VM smoke and attach the signed apk" \
  "Publish flip" \
  "Post-publish sweep"
do
  n=$((n + 1))
  grep_out "── step $n — $title"
done
grep_out "DRY-RUN: 12 steps planned, 0 commands executed, 0 files written."
grep_out "Resume semantics of --execute"

# the commands are concrete, not hand-waving
grep_out "bash scripts/release-pretag-check.sh --tag $TAG"
grep_out "git tag -a $TAG"
grep_out "gh run watch"
grep_out 'bash scripts/check-apk-build-pin.sh --tag '"$TAG"' --commit "$BUILD_COMMIT"'
grep_out 'scripts/build-apk-release.sh --commit "$BUILD_COMMIT" --tag '"$TAG"
grep_out '--manifest "$OUT/build-manifest-A.json" --compare "$OUT/build-manifest-B.json"'
deny_out "import json"          # the A/B compare is the committed gate, not a snippet
grep_out "A/B mismatch on .artifacts.apk.sha256"
grep_out "check-apk-build-manifest.sh"
grep_out "GATE_S005_CHECKS=1 scripts/release-pin-gate.sh"
grep_out "-f mode=production"
grep_out "gh release upload $TAG"
grep_out "gh release edit $TAG --draft=false"
grep_out 'scripts/verify-release-assets.sh --dir "$ASSETS_DIR"'
grep_out "542bb7ae9058fee9b4d37ed30b0af44f234ea7cb8866daa1ffc71a7bc37c839d"
grep_out "release-evidence/$TAG-"

# D-4: every value the maintainer must supply is a guard, never an
# angle-bracket placeholder — an unset value aborts the block instead of
# running with a wrong literal.
for ph in '<pin-commit>' '<go-root>' '<out>' '<dir>' '<apk-sha256>' '<signed-apk>'; do
  deny_out "$ph"
done
if grep -nE '<[A-Za-z][A-Za-z0-9._-]*>' <<<"$OUT"; then
  fail "the dry-run output still prints an angle-bracket placeholder (D-4)"
fi
grep_out ': "${GO_ROOT:?set GO_ROOT'
grep_out ': "${OUT:?set OUT'
grep_out ': "${APK_TOOL:?set APK_TOOL'
grep_out ': "${BUILD_COMMIT:?set BUILD_COMMIT'
grep_out ': "${PIN:?set PIN'
grep_out ': "${ASSETS_DIR:?set ASSETS_DIR'
grep_out ': "${ENV_ID:?set ENV_ID'
grep_out ': "${SIGNED_APK:?set SIGNED_APK'
grep_out ': "${SIGNED_APK_SHA:?set SIGNED_APK_SHA'

# fail-closed chains: a failed command must stop the next one when the
# maintainer pastes a printed block (D-1..D-7). Steps 5, 6 and 10 carried the
# original defect.
grep_out '--go-root "$GO_ROOT" --out "$OUT" --work "$OUT/work-A" && \'
grep_out '--go-root "$GO_ROOT" --out "$OUT" --work "$OUT/work-B" && \'
grep_out '--payload "$OUT/daemon-A.bin" && \'
grep_out "gh release upload $TAG \"\$SIGNED_APK\" --clobber && \\"
grep_out "{ cat docs/release/$TAG-notes.md && printf '\\n' && bash scripts/release-notes-verification-key.sh; } > /tmp/$TAG-notes.md && \\"

# run_block <n> — the printed `run:` lines of step n, unindented.
run_block() {
  awk -v n="$1" '
    $0 ~ ("^── step " n " — ") { in_step=1; next }
    in_step && /^   run:$/ { in_run=1; next }
    in_run && /^   expect:$/ { exit }
    in_run { sub(/^     /, ""); print }
  ' <<<"$OUT"
}

# Every printed block must chain: all lines but the last end with a
# continuation, so a failing command stops the block. Step 7 is `manual`
# (sudo lab up/down around interactive guest work) and is deliberately not
# chained.
for n in 1 2 3 4 5 6 8 9 10 11 12; do
  lines=()
  while IFS= read -r line; do
    case "$line" in ''|\#*) continue ;; esac
    lines+=("$line")
  done < <(run_block "$n")
  [ "${#lines[@]}" -gt 0 ] || fail "step $n prints no commands"
  last=$(( ${#lines[@]} - 1 ))
  for i in "${!lines[@]}"; do
    [ "$i" -eq "$last" ] && break
    case "${lines[$i]}" in
      *'\') ;;
      *) fail "step $n: command is not chained to the next: ${lines[$i]}" ;;
    esac
  done
  case "${lines[$last]}" in
    *'\') fail "step $n: the last command line ends with a continuation" ;;
  esac
done

# D-3: step 2 runs the F-01 gate first, pinned to the same commit.
tag_block="$(run_block 2)"
gate_line="$(grep -n 'release-pretag-check.sh --tag '"$TAG"' --commit "\$SHA"' <<<"$tag_block" | cut -d: -f1 || true)"
tag_line="$(grep -n "git tag -a $TAG" <<<"$tag_block" | cut -d: -f1 || true)"
[ -n "$gate_line" ] || fail "step 2 does not run the pre-tag gate (D-3)"
[ -n "$tag_line" ] || fail "step 2 has no git tag command"
[ "$gate_line" -lt "$tag_line" ] || fail "step 2 tags before the pre-tag gate (D-3)"
grep -q 'git rev-parse origin/main' <<<"$tag_block" || fail "step 2 does not require HEAD == origin/main (D-3)"
grep -q 'git ls-remote origin refs/tags/'"$TAG" <<<"$tag_block" || fail "step 2 does not verify the pushed tag (D-3)"

# Step 5: the source-pin guard runs before the first build, so a wrong
# BUILD_COMMIT stops in seconds instead of after two container builds.
b5="$(run_block 5)"
pin_line="$(grep -n 'check-apk-build-pin.sh' <<<"$b5" | head -n1 | cut -d: -f1 || true)"
build_line="$(grep -n 'scripts/build-apk-release.sh' <<<"$b5" | head -n1 | cut -d: -f1 || true)"
[ -n "$pin_line" ] || fail "step 5 has no pre-build source-pin check"
[ -n "$build_line" ] || fail "step 5 has no build command"
[ "$pin_line" -lt "$build_line" ] || fail "step 5 builds before checking the source pin"

# D-1: step 11's flip is gated by the asset check in the same chain.
flip_block="$(run_block 11)"
grep -q 'jq -e' <<<"$flip_block" || fail "step 11 has no failing asset gate (D-1)"
grep -q 'public_key.pem' <<<"$flip_block" || fail "step 11 does not check the expected asset names (D-1)"
gate_col="$(grep -n '| jq -e' <<<"$flip_block" | cut -d: -f1 || true)"
flip_line="$(grep -n "gh release edit $TAG --draft=false" <<<"$flip_block" | cut -d: -f1 || true)"
[ -n "$gate_col" ] && [ -n "$flip_line" ] && [ "$gate_col" -lt "$flip_line" ] \
  || fail "step 11 flips the release without running its gate first (D-1)"

# D-5: step 9 watches the run the dispatch created, not the newest run.
grep -q -- '--created ">=$SINCE"' <<<"$(run_block 9)" || fail "step 9 does not filter the run by createdAt (D-5)"
grep -q 'gh run watch "\$RUN_ID"' <<<"$(run_block 9)" || fail "step 9 does not watch the captured run id (D-5)"

# D-6/D-7: step 12 chains verify into the API gate; step 4 refuses an empty commit.
grep -q "git diff --quiet -- openwrt/Makefile" <<<"$(run_block 4)" || fail "step 4 does not refuse an unedited Makefile (D-7)"
grep -q "jq -e '.draft == false" <<<"$(run_block 12)" || fail "step 12 does not gate on the published release (D-6)"

# ---- D-1 semantics: a short asset list fails the gate and never flips -----
cat > "$TMP/bin/jq" <<'STUB'
#!/usr/bin/env bash
exit 1   # the gate expression is false (short asset list)
STUB
chmod +x "$TMP/bin/jq"
flip_log="$TMP/gh-flip.log"; : > "$flip_log"
set +e
( GH_LOG="$flip_log" bash -c "$flip_block" ) >"$TMP/flip.out" 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "step 11's gate does not fail on a short asset list (D-1)"
! grep -q 'release edit' "$flip_log" || fail "step 11 flipped the release although the gate failed (D-1)"
rm -f "$TMP/bin/jq"

# ---- D-3 semantics: a failing F-01 gate creates no tag and pushes nothing -
make_fixture "$TMP/fx-gate" "0.0.1"
set +e
( cd "$TMP/fx-gate" && bash -c "$tag_block" ) >"$TMP/step2.out" 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "step 2 does not stop when the F-01 gate fails (D-3)"
grep -q 'PKG_VERSION=0.0.1 does not match' "$TMP/step2.out" || fail "step 2 did not run the pre-tag gate (D-3)"
[ "$(git -C "$TMP/fx-gate" tag -l | wc -l)" -eq 0 ] || fail "step 2 created a tag although the gate failed (D-3)"

# ---- D-4 semantics: an unset value aborts at the guard --------------------
set +e
( bash -c "$(run_block 5)" ) >"$TMP/step5.out" 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "step 5 runs with its inputs unset (D-4)"
grep -q 'set GO_ROOT' "$TMP/step5.out" || fail "step 5 does not abort on the GO_ROOT guard (D-4)"

# ... and the step-10 group really fails on a missing notes file, which is
# what makes the && before `gh release edit` load-bearing.
set +e
{ cat "docs/release/$TAG-notes.md" && printf '\n' && true; } > "$TMP/notes.md" 2>/dev/null
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "the step-10 notes group does not fail on a missing notes file"

# no unexpanded shell variable leaked into the printed commands
deny_out '$TAG'
deny_out '$VER'

# owners are labelled: 4 agent, 7 maintainer (credentials), 1 manual (lab)
[ "$(grep -c 'owner:   maintainer' <<<"$OUT")" -eq 7 ] || fail "maintainer steps not labelled"
[ "$(grep -c 'owner:   agent' <<<"$OUT")" -eq 4 ] || fail "agent steps not labelled"
[ "$(grep -c 'owner:   manual' <<<"$OUT")" -eq 1 ] || fail "manual step not labelled"
for stop in "step 1: pre-tag gate FAIL" "step 5: A/B hashes differ" "step 6: manifest or pin gate FAIL"; do
  grep_out "$stop"
done

# ---- dry-run mutates nothing --------------------------------------------
[ "$(git -C "$ROOT" tag -l "$TAG")" = "$before_tags" ] || fail "dry-run created tag $TAG"
[ "$(git -C "$ROOT" status --porcelain)" = "$before_status" ] || fail "dry-run changed the working tree"
if compgen -G "${evidence_default}*" >/dev/null; then
  fail "dry-run wrote evidence under evidence/release-run/"
fi
run 0 --tag "$TAG" --dry-run --evidence-dir "$TMP/never"
grep_out "$TMP/never"
[ ! -e "$TMP/never" ] || fail "dry-run created the evidence dir"

# ---- execute: preflight refuses a tree it must not work in ---------------
FX="$TMP/fx-ok"
make_fixture "$FX" "$VER"
echo dirty > "$FX/openwrt/untracked"
run 8 --tag "$TAG" --execute --repo "$FX" --evidence-dir "$TMP/ev1"
grep_out "working tree not clean"
[ ! -e "$TMP/ev1" ] || fail "refused run still wrote evidence"

# a detached/other branch is refused too
git -C "$FX" switch -q -c feature/x
rm -f "$FX/openwrt/untracked"
run 8 --tag "$TAG" --execute --repo "$FX" --evidence-dir "$TMP/ev1"
grep_out "not 'main'"
git -C "$FX" switch -q main

# ---- execute: F-01 gate failure stops the run, nothing is tagged ---------
make_fixture "$FX" "0.0.1"
run 1 --tag "$TAG" --execute --repo "$FX" --evidence-dir "$TMP/ev1"
grep_out "PKG_VERSION=0.0.1 does not match tag version"
grep_out "HALT (exit 1)"
[ "$(git -C "$FX" tag -l | wc -l)" -eq 0 ] || fail "a failing run created a tag"
grep -q '| 1 | agent | failed | 1 |' "$TMP/ev1/run.md" || fail "evidence lacks the failed step row"
[ -s "$TMP/ev1/outputs/01-step.log" ] || fail "no raw output for the failed step"

# ---- execute: pass step 1, then stop at the first maintainer step --------
make_fixture "$FX" "$VER"
run 5 --tag "$TAG" --execute --repo "$FX" --evidence-dir "$TMP/ev1"
grep_out "STOP — step 2 needs a maintainer"
grep_out "git tag -a $TAG"
grep_out "resume with --from-step 3"
grep_out "HALT (exit 5)"
grep -q '| 1 | agent | ok | 0 |' "$TMP/ev1/run.md" || fail "step 1 not recorded as ok"
grep -q '| 2 | maintainer | halted | - |' "$TMP/ev1/run.md" || fail "step 2 not recorded as halted"
grep -q "git tag -a $TAG" "$TMP/ev1/run.md" || fail "the halted step's commands are not recorded"
grep -q '^```$' "$TMP/ev1/run.md" || fail "evidence fences are broken"
[ -s "$TMP/ev1/outputs/01-step.log" ] || fail "no raw output for step 1"
[ "$(grep -c '^| 3 ' "$TMP/ev1/run.md" || true)" -eq 0 ] || fail "steps after the halt were recorded"
# the sha256 in the evidence is the sha256 of the captured output
want="$(sha256sum "$TMP/ev1/outputs/01-step.log" | cut -d' ' -f1)"
grep -q "$want" "$TMP/ev1/run.md" || fail "evidence sha256 does not match the output file"

# ---- execute: resume with --from-step records the skipped prefix ---------
rm -rf "$TMP/ev1"
run 5 --tag "$TAG" --execute --repo "$FX" --from-step 2 --evidence-dir "$TMP/ev1"
grep_out "HALT (exit 5)"
grep -q '| 1 | agent | skipped | - |' "$TMP/ev1/run.md" || fail "step 1 not recorded as skipped"
[ ! -e "$TMP/ev1/outputs/01-step.log" ] || fail "a skipped step produced output"

# ---- execute: a step whose inputs are missing never runs -----------------
run 7 --tag "$TAG" --execute --repo "$FX" --from-step 5 --evidence-dir "$TMP/ev2"
grep_out "needs input"
grep_out "GO_ROOT OUT BUILD_COMMIT"
grep -q '| 5 | agent | input-required | - |' "$TMP/ev2/run.md" || fail "missing-input step not recorded"
[ ! -e "$TMP/ev2/outputs/05-step.log" ] || fail "a missing-input step ran anyway"

# step 6 has its own required input: an executable apk-tools v3 binary. An
# apk v3 package is not a tar, so without it the gates fail only after the
# ~30 min A/B build.
run 7 --tag "$TAG" --execute --repo "$FX" --from-step 6 --out /tmp/out --evidence-dir "$TMP/ev2b"
grep_out "STOP — step 6 needs input"
grep_out "needs input: APK_TOOL"
grep -q '| 6 | agent | input-required | - |' "$TMP/ev2b/run.md" || fail "step 6 missing-input not recorded"
# a path that is not an executable is refused before anything runs
run 2 --tag "$TAG" --execute --repo "$FX" --from-step 6 --out /tmp/out \
  --apk-tool /nonexistent/apk --evidence-dir "$TMP/ev2c"
grep_out "invalid --apk-tool"
[ ! -e "$TMP/ev2c" ] || fail "an invalid --apk-tool still wrote evidence"

# ... and the same step prints concrete assignments when the inputs are given
# (dry-run shape check only: the real build needs the SDK image and ~30 min,
# so this asserts the guard/assignment, not a build).
run 0 --tag "$TAG" --dry-run --repo "$FX" --go-root /tmp/go --out /tmp/out --build-commit HEAD
grep_out "GO_ROOT='/tmp/go'"
grep_out "OUT='/tmp/out'"
grep_out "BUILD_COMMIT='$(git -C "$FX" rev-parse HEAD)'"
deny_out "<go-root>"

# ---- the signing dispatch's expected_sha256 comes from the build manifest --
OUTDIR="$TMP/out"; mkdir -p "$OUTDIR"
APKSHA=1111111111111111111111111111111111111111111111111111111111111111
cat > "$OUTDIR/build-manifest-A.json" <<JSON
{"artifacts":{"apk":{"sha256":"$APKSHA"},
              "payload":{"sha256":"2222222222222222222222222222222222222222222222222222222222222222"}}}
JSON
run 0 --tag "$TAG" --dry-run --repo "$FX" --out "$OUTDIR" --assets-dir "$TMP/assets" --go-root /tmp/go
grep_out "APK_SHA='$APKSHA'"
grep_out '-f expected_sha256="$APK_SHA"'
grep_out ': "${SIGNED_APK_SHA:?set SIGNED_APK_SHA'
deny_out "<apk-sha256>"
# step 12's --apk-sha256 is the PUBLISHED (signed) apk sha, not the unsigned
# build sha that step 9's expected_sha256 takes.
grep_out '--apk-sha256 "$SIGNED_APK_SHA"'
! grep -q -- '--apk-sha256 "$APK_SHA"' <<<"$OUT" || fail "step 12 uses the unsigned build sha (D-6)"

# ---- execute refuses an agent step whose inputs are unset ----------------
run 7 --tag "$TAG" --execute --repo "$FX" --from-step 12 --evidence-dir "$TMP/ev3"
grep_out "STOP — step 12 needs input"
grep_out "ASSETS_DIR PIN SIGNED_APK_SHA"

# ---- nothing this test drives executed a gh or a git mutation -----------
[ ! -s "$GH_LOG" ] || { cat "$GH_LOG" >&2; fail "the runner executed a gh command"; }

echo "RELEASE-RUN-TEST-PASS"