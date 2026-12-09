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

# --signed-apk-sha is step 12's --apk-sha256: its shape is checked before any
# step runs, like --build-commit's ref (a wrong string would verify the wrong
# artifact, or none).
run 2 --tag "$TAG" --dry-run --signed-apk-sha deadbeef
grep_out "invalid --signed-apk-sha"
run 2 --tag "$TAG" --dry-run --signed-apk-sha "$(printf 'A%.0s' {1..64})"
grep_out "invalid --signed-apk-sha"
run 2 --tag "$TAG" --dry-run --signed-apk-sha "$(printf '1%.0s' {1..63})"
grep_out "invalid --signed-apk-sha"
run 2 --tag "$TAG" --dry-run --signed-apk-sha ""
grep_out "invalid --signed-apk-sha"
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
grep_out "the dispatch run waits in the 'signing' environment's required review"
grep_out "the watch above blocks (printing nothing) until"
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

# D-1 + the verdict gate: step 11 checks the recorded step-10 verdict first,
# then the apk digest in the draft, then the 20-name asset list, then flips.
run 0 --tag "$TAG" --dry-run --evidence-dir "$TMP/ev-flip"
flip_block="$(run_block 11)"
grep -q 'release-verdict.sh check' <<<"$flip_block" || fail "step 11 does not check the step-10 verdict"
grep -q 'step10-verdict.txt' <<<"$flip_block" || fail "step 11 does not name the verdict file"
grep -q -- '--harness scripts/openwrt-upgrade-e2e.sh' <<<"$flip_block" || fail "step 11 does not bind the verdict to the harness"
grep -q -- '--evidence-sums' <<<"$flip_block" || fail "step 11 does not bind the verdict to the evidence sums"
# The only writer is the harness: a pasted step-10 block must not create one,
# or pasting step 10 then step 11 would open the gate with no smoke run.
block10="$(run_block 10)"
! grep -q 'release-verdict.sh' <<<"$block10" || fail "the printed step-10 block writes the step-10 verdict"
! grep -q 'step10-verdict.txt' <<<"$block10" || fail "the printed step-10 block names the verdict file"
grep -q -- '--rawfile' <<<"$flip_block" || fail "step 11 has no failing rawfile asset gate (D-1)"
grep -q 'public_key.pem' <<<"$flip_block" || fail "step 11 does not check the expected asset names (D-1)"
v_line="$(grep -n 'release-verdict.sh check' <<<"$flip_block" | cut -d: -f1 || true)"
d_line="$(grep -n 'jq -e --arg sha' <<<"$flip_block" | cut -d: -f1 || true)"
a_line="$(grep -n 'jq -e --rawfile' <<<"$flip_block" | cut -d: -f1 || true)"
flip_line="$(grep -n "gh release edit $TAG --draft=false" <<<"$flip_block" | cut -d: -f1 || true)"
[ -n "$v_line" ] && [ -n "$d_line" ] && [ -n "$a_line" ] && [ -n "$flip_line" ] \
  || fail "step 11 is missing the verdict gate, the digest gate, the asset gate or the flip"
[ "$v_line" -lt "$d_line" ] && [ "$d_line" -lt "$a_line" ] && [ "$a_line" -lt "$flip_line" ] \
  || fail "step 11 runs its gates out of order (verdict, digest, assets, flip)"
# the names are one per line, so a wrapped paste cannot shorten the list
[ "$(grep -cE '^[A-Za-z0-9._-]+ \\$' <<<"$flip_block")" -ge 19 ] \
  || fail "step 11's asset names are not one per line"


# D-6/D-7: step 12 chains verify into the API gate; step 4 refuses an empty commit.
grep -q "git diff --quiet -- openwrt/Makefile" <<<"$(run_block 4)" || fail "step 4 does not refuse an unedited Makefile (D-7)"
grep -q "jq -e '.draft == false" <<<"$(run_block 12)" || fail "step 12 does not gate on the published release (D-6)"

# Step 12 runs the full-release verifier, which checks the published apk too:
# its block guards and exports the same APK_TOOL as step 6, before the verifier
# runs, or a pasted block on a host without `apk` fails at the apk.
b12="$(run_block 12)"
grep -qF ': "${APK_TOOL:?set APK_TOOL' <<<"$b12" || fail "step 12 has no APK_TOOL guard"
apk_line="$(grep -nF 'export APK_TOOL' <<<"$b12" | head -n1 | cut -d: -f1 || true)"
verify_line="$(grep -nF 'verify-release-assets.sh --dir' <<<"$b12" | head -n1 | cut -d: -f1 || true)"
[ -n "$apk_line" ] && [ -n "$verify_line" ] && [ "$apk_line" -lt "$verify_line" ] \
  || fail "step 12 does not export APK_TOOL before the full-release verifier"

# ---- step 11 semantics: the verdict gate, the digest gate, the asset gate --
# A stub `gh` serves `release view` from a fixture and records `release edit`;
# the real verdict checker and the real jq run against it.
mkdir -p "$TMP/flipbin"
cat > "$TMP/flipbin/gh" <<'STUB'
#!/usr/bin/env bash
echo "gh $*" >> "${GH_FLIP_LOG:?}"
case "$1:$2" in
  release:view) cat "${GH_DRAFT_JSON:?}"; exit 0 ;;
  release:edit) exit 0 ;;
esac
exit 1
STUB
chmod +x "$TMP/flipbin/gh"

FLIP_EV="$TMP/ev-flip"
mkdir -p "$FLIP_EV"
# The printed step-11 block reads docs/release/<tag>-notes.md and runs
# scripts/check-release-notes-placeholders.sh; run it from a scratch dir with
# scripts/ symlinked and a filled (placeholder-free) notes file present.
mkdir -p "$TMP/flipws/docs/release"
ln -s "$ROOT/scripts" "$TMP/flipws/scripts"
printf '# %s release notes\n\nNothing left to fill.\n' "$TAG" > "$TMP/flipws/docs/release/$TAG-notes.md"
SIGNED_APK="$TMP/signed.apk"; printf 'fake signed apk bytes' > "$SIGNED_APK"
touch -d '2026-12-02T06:54:21Z' "$SIGNED_APK"
GOOD_SHA="$(sha256sum "$SIGNED_APK" | cut -d' ' -f1)"

# the 20 expected names, one per line (the contract step 11's block prints)
cat > "$TMP/names.txt" <<'NAMES'
checksums.txt
checksums.txt.provenance.json
checksums.txt.provenance.json.sig
checksums.txt.sig
goshisen-9.9.9-r1.apk
goshisen-linux-amd64.tar.gz
goshisen-linux-amd64.tar.gz.provenance.json
goshisen-linux-amd64.tar.gz.provenance.json.sig
goshisen-linux-amd64.tar.gz.sig
goshisen-linux-arm64.tar.gz
goshisen-linux-arm64.tar.gz.provenance.json
goshisen-linux-arm64.tar.gz.provenance.json.sig
goshisen-linux-arm64.tar.gz.sig
provenance-index.txt
provenance-index.txt.sig
public_key.pem
sbom.spdx.json
sbom.spdx.json.provenance.json
sbom.spdx.json.provenance.json.sig
sbom.spdx.json.sig
NAMES

draft_json() { # draft_json <out> <apk-digest> [names-file]
  local out="$1" apkdigest="$2" names="${3:-$TMP/names.txt}" first=1 n
  { printf '{"isDraft":true,"assets":['
    while read -r n; do
      [ -n "$n" ] || continue
      [ "$first" -eq 1 ] || printf ','
      first=0
      if [ "$n" = "goshisen-$VER-r1.apk" ]; then
        printf '{"name":"%s","digest":"sha256:%s"}' "$n" "$apkdigest"
      else
        printf '{"name":"%s","digest":"sha256:%s"}' "$n" \
          "1111111111111111111111111111111111111111111111111111111111111111"
      fi
    done < "$names"
    printf ']}'
  } > "$out"
}
draft_json "$TMP/draft-good.json" "$GOOD_SHA"
head -1 "$TMP/names.txt" > "$TMP/names-short.txt"
draft_json "$TMP/draft-short.json" "$GOOD_SHA" "$TMP/names-short.txt"
draft_json "$TMP/draft-otherdigest.json" \
  "2222222222222222222222222222222222222222222222222222222222222222"

# The harness writes the verdict; the test stands in for it with the same
# fields. FLIP_EV/SHA256SUMS is what the block's --evidence-sums points at.
printf 'checks  step10.txt\n' > "$FLIP_EV/SHA256SUMS"
verdict_write() { # verdict_write [override args...] -> $TMP/verdict.txt
  bash "$ROOT/scripts/release-verdict.sh" write --file "$TMP/verdict.txt" --tag "$TAG" \
    --apk "$SIGNED_APK" --checks-passed 48 --checks-total 48 \
    --probes-leaked 0 --probes-total 60 \
    --harness "$ROOT/scripts/openwrt-upgrade-e2e.sh" \
    --evidence-sums "$FLIP_EV/SHA256SUMS" \
    --signature-mode trusted-anchor --payload-crosscheck done "$@"
}
# flip_rc <draft.json> <verdict-file|missing> — exit code of the printed block;
# it uses its own gh stub/log, so the main GH_LOG stays untouched.
flip_rc() {
  local json="$1" verdict="$2" log="$TMP/gh-flip.log" rc=0
  : > "$log"
  rm -f "$FLIP_EV/step10-verdict.txt"
  [ "$verdict" = missing ] || cp -f "$verdict" "$FLIP_EV/step10-verdict.txt"
  ( cd "$TMP/flipws" && PATH="$TMP/flipbin:$PATH" GH_FLIP_LOG="$log" GH_DRAFT_JSON="$json" \
      SIGNED_APK="$SIGNED_APK" bash -c "$flip_block" ) >"$TMP/flip.out" 2>&1 || rc=$?
  echo "$rc"
}
flips() { grep -c 'release edit' "$TMP/gh-flip.log" 2>/dev/null || true; }
fail_case() { # fail_case <what> <draft> <verdict>
  local rc; rc="$(flip_rc "$2" "$3")"
  [ "$rc" -ne 0 ] || { cat "$TMP/flip.out" >&2; fail "step 11 published with $1"; }
  [ "$(flips)" -eq 0 ] || fail "step 11 called gh release edit although $1"
}

# write refuses an invalid record instead of producing a passing file
for bad in "--checks-passed 47" "--checks-total 0" "--probes-leaked 1" "--probes-total 0"; do
  rm -f "$TMP/verdict.txt"
  rc=0; verdict_write $bad >"$TMP/vw.out" 2>&1 || rc=$?
  [ "$rc" -ne 0 ] || fail "release-verdict.sh write accepted: $bad"
  [ ! -e "$TMP/verdict.txt" ] || fail "a refused write still produced a verdict file: $bad"
done

verdict_write >/dev/null
cp -f "$TMP/verdict.txt" "$TMP/verdict-good.txt"
# a valid verdict + the correct draft: the only path that reaches the flip
rc="$(flip_rc "$TMP/draft-good.json" "$TMP/verdict-good.txt")"
[ "$rc" -eq 0 ] || { cat "$TMP/flip.out" >&2; fail "step 11 refused a valid verdict (rc=$rc)"; }
[ "$(flips)" -eq 1 ] || fail "step 11 did not flip the release with a valid verdict"
[ "$(git -C "$ROOT" tag -l "$TAG" | wc -l)" -eq 0 ] || fail "the flip block created a tag"

# a notes file that still carries a placeholder must not reach the flip
printf 'built at `%s`\n' '<pin commit>' > "$TMP/flipws/docs/release/$TAG-notes.md"
rc="$(flip_rc "$TMP/draft-good.json" "$TMP/verdict-good.txt")"
[ "$rc" -ne 0 ] || { cat "$TMP/flip.out" >&2; fail "step 11 flipped although the notes still carried a placeholder"; }
[ "$(flips)" -eq 0 ] || fail "step 11 called gh release edit although the notes carried a placeholder"
printf '# %s release notes\n\nNothing left to fill.\n' "$TAG" > "$TMP/flipws/docs/release/$TAG-notes.md"

# the four verdict mutations must each stop the block before any gh call
fail_case "a missing verdict file" "$TMP/draft-good.json" missing
sed 's/^verdict=PASS/verdict=FAIL/' "$TMP/verdict-good.txt" > "$TMP/verdict-fail.txt"
fail_case "verdict=FAIL" "$TMP/draft-good.json" "$TMP/verdict-fail.txt"
sed 's/^apk_sha256=.*/apk_sha256=0000000000000000000000000000000000000000000000000000000000000000/' \
  "$TMP/verdict-good.txt" > "$TMP/verdict-othersha.txt"
fail_case "a verdict naming another apk sha256" "$TMP/draft-good.json" "$TMP/verdict-othersha.txt"
sed 's/^recorded_at=.*/recorded_at=2026-12-02T06:00:00Z/' "$TMP/verdict-good.txt" > "$TMP/verdict-stale.txt"
fail_case "a verdict recorded before the apk was created" "$TMP/draft-good.json" "$TMP/verdict-stale.txt"
# the fields that prove a full run on a trusted install
sed 's/^checks_passed=48/checks_passed=47/' "$TMP/verdict-good.txt" > "$TMP/verdict-checks.txt"
fail_case "checks_passed < checks_total" "$TMP/draft-good.json" "$TMP/verdict-checks.txt"
sed 's/^probes_leaked=0/probes_leaked=1/' "$TMP/verdict-good.txt" > "$TMP/verdict-leak.txt"
fail_case "a leaked probe" "$TMP/draft-good.json" "$TMP/verdict-leak.txt"
grep -v '^harness_sha256=' "$TMP/verdict-good.txt" > "$TMP/verdict-noharness.txt"
fail_case "a missing harness_sha256" "$TMP/draft-good.json" "$TMP/verdict-noharness.txt"
grep -v '^evidence_sums_sha256=' "$TMP/verdict-good.txt" > "$TMP/verdict-nosums.txt"
fail_case "a missing evidence_sums_sha256" "$TMP/draft-good.json" "$TMP/verdict-nosums.txt"
grep -v '^signature_mode=' "$TMP/verdict-good.txt" > "$TMP/verdict-nosig.txt"
fail_case "a missing signature_mode" "$TMP/draft-good.json" "$TMP/verdict-nosig.txt"
sed 's/^signature_mode=trusted-anchor/signature_mode=allow-untrusted/' \
  "$TMP/verdict-good.txt" > "$TMP/verdict-untrusted.txt"
fail_case "an untrusted signature_mode" "$TMP/draft-good.json" "$TMP/verdict-untrusted.txt"
sed 's/^harness_sha256=.*/harness_sha256=0000000000000000000000000000000000000000000000000000000000000000/' \
  "$TMP/verdict-good.txt" > "$TMP/verdict-wrongharness.txt"
fail_case "a harness_sha256 that does not match the harness" "$TMP/draft-good.json" "$TMP/verdict-wrongharness.txt"
# the payload cross-check must have RUN: skipped and missing both fail closed
sed 's/^payload_crosscheck=done/payload_crosscheck=skipped/' \
  "$TMP/verdict-good.txt" > "$TMP/verdict-skippedx.txt"
fail_case "a skipped payload cross-check" "$TMP/draft-good.json" "$TMP/verdict-skippedx.txt"
grep -v '^payload_crosscheck=' "$TMP/verdict-good.txt" > "$TMP/verdict-noxcheck.txt"
fail_case "a missing payload_crosscheck" "$TMP/draft-good.json" "$TMP/verdict-noxcheck.txt"
# Each malformed record must fail before the release write, even where another
# required-field check would otherwise hide a missing validation layer.
for pair in \
  'tag=v8.8.8' \
  'smoke_started=2026-12-02T06:00:00Z' \
  'smoke_started=9999-12-31T00:00:00Z' \
  'smoke_started=2026-12-02T99:00:00Z' \
  'recorded_at=9999-12-31T00:00:00Z' \
  'apk_created=2026-02-30T00:00:00Z' \
  'apk_created=2026-12-02' \
  'checks_total=0' 'checks_passed=0' 'probes_total=0' \
  'checks_total=-1' 'checks_passed=-1' 'probes_total=-1' \
  'evidence_sums_sha256=0000000000000000000000000000000000000000000000000000000000000000'; do
  field=${pair%%=*}
  awk -v key="$field" -v replacement="$pair" 'index($0,key "=")==1 {$0=replacement} {print}' "$TMP/verdict-good.txt" > "$TMP/verdict-invalid.txt"
  fail_case "$pair" "$TMP/draft-good.json" "$TMP/verdict-invalid.txt"
done
for field in verdict tag apk apk_sha256 apk_created checks_passed checks_total probes_leaked probes_total payload_crosscheck harness_sha256 evidence_sums_sha256 signature_mode smoke_started recorded_at; do
  grep -v "^$field=" "$TMP/verdict-good.txt" > "$TMP/verdict-absent.txt"
  fail_case "missing $field" "$TMP/draft-good.json" "$TMP/verdict-absent.txt"
done
{ cat "$TMP/verdict-good.txt"; echo verdict=PASS; } > "$TMP/verdict-duplicate.txt"
fail_case "duplicate field" "$TMP/draft-good.json" "$TMP/verdict-duplicate.txt"
{ cat "$TMP/verdict-good.txt"; echo malformed; } > "$TMP/verdict-malformed.txt"
fail_case "malformed record" "$TMP/draft-good.json" "$TMP/verdict-malformed.txt"
# The standalone checker also validates digests without optional local files.
for field in apk_sha256 harness_sha256 evidence_sums_sha256; do
  awk -v key="$field" 'index($0,key "=")==1 {$0=key "=invalid"} {print}' "$TMP/verdict-good.txt" > "$TMP/verdict-invalid.txt"
  if bash "$ROOT/scripts/release-verdict.sh" check --file "$TMP/verdict-invalid.txt" --tag "$TAG" > "$TMP/check.out" 2>&1; then
    fail "standalone checker accepted malformed $field"
  fi
done
if bash "$ROOT/scripts/release-verdict.sh" check --file "$TMP/verdict-good.txt" --tag "$TAG" --apk-sha "$(printf '%064d' 0)" > "$TMP/check.out" 2>&1; then fail "explicit apk hash mismatch accepted"; fi
printf 'different apk\n' > "$TMP/different.apk"
if bash "$ROOT/scripts/release-verdict.sh" check --file "$TMP/verdict-good.txt" --tag "$TAG" --apk "$TMP/different.apk" > "$TMP/check.out" 2>&1; then fail "different local apk accepted"; fi
if verdict_write --apk-created 9999-12-31T00:00:00Z > "$TMP/write.out" 2>&1; then fail "future apk creation accepted"; fi
# Writer chronology is independently guarded, before replacing any verdict.
for started in 2026-12-02T06:00:00Z 9999-12-31T00:00:00Z 2026-12-02T99:00:00Z; do
  if verdict_write --smoke-started "$started" > "$TMP/write.out" 2>&1; then fail "writer accepted smoke_started=$started"; fi
done

# ... and the two gates that follow it
fail_case "a draft whose apk digest differs from the verdict" "$TMP/draft-otherdigest.json" "$TMP/verdict-good.txt"
fail_case "a short asset list" "$TMP/draft-short.json" "$TMP/verdict-good.txt"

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
# Round-trip supplied paths through real generated assignment lines. Local
# CLI input must remain data, including quotes, spaces and shell metacharacters.
odd="$TMP/owner's \$(touch $TMP/injected)"
run 0 --tag "$TAG" --dry-run --out "$odd" --go-root "$odd" --assets-dir "$odd"
assignments=$(run_block 5 | grep -E '^(OUT|GO_ROOT)=')
bash -c "$assignments"$'\n''printf "%s\n%s\n" "$OUT" "$GO_ROOT"' > "$TMP/quoted.out"
printf '%s\n%s\n' "$odd" "$odd" > "$TMP/quoted.want"
cmp "$TMP/quoted.want" "$TMP/quoted.out" || fail "printed assignments did not preserve paths"
[ ! -e "$TMP/injected" ] || fail "printed assignments executed path text"

# Approval uses this tag's run and must happen before watch. Everything is a
# PATH fixture: no real approval, dispatch, release write or network request.
run 0 --tag "$TAG" --dry-run
run_block 3 > "$TMP/approval.sh"
mkdir -p "$TMP/approval-bin"
cat > "$TMP/approval-bin/gh" <<'APPROVAL'
#!/usr/bin/env bash
case "$1:$2" in
  run:list)
    [[ " $* " == *" --branch v9.9.9 "* && " $* " == *" --event push "* ]] || exit 11
    printf '%s\n' "${FIXTURE_RUN_ID:-456}" ;;
  api:-X) touch "${APPROVED:?}" ;;
  api:*) [[ "$2" == */456/pending_deployments ]] ;;
  run:watch) [ -f "${APPROVED:?}" ] ;;
  *) exit 12 ;;
esac
APPROVAL
chmod +x "$TMP/approval-bin/gh"
env PATH="$TMP/approval-bin:$PATH" APPROVED="$TMP/approved" ENV_ID=123 bash "$TMP/approval.sh" || fail "approval must precede watch"
rm -f "$TMP/approved"
if env PATH="$TMP/approval-bin:$PATH" APPROVED="$TMP/approved" ENV_ID=123 FIXTURE_RUN_ID=null bash "$TMP/approval.sh"; then fail "missing run id accepted"; fi
[ ! -e "$TMP/approved" ] || fail "missing run id reached approval"
if env PATH="$TMP/approval-bin:$PATH" APPROVED="$TMP/approved" ENV_ID= bash "$TMP/approval.sh" 2>/dev/null; then fail "missing environment id accepted"; fi
[ ! -e "$TMP/approved" ] || fail "missing environment id reached approval"

# Execute the printed signing block with a local API fixture, never GitHub.
run_block 9 > "$TMP/signing.sh"
mkdir -p "$TMP/sign-bin"
cat > "$TMP/sign-bin/gh" <<'SIGN'
#!/usr/bin/env bash
case "$1:$2" in
  api:*/git/ref/heads/main) printf '%s\n' fixed-head ;;
  workflow:run) : ;;
  api:*/actions/runs/456) cat "$SIGN_JSON" ;;
  run:watch) touch "$WATCHED" ;;
  *) exit 1 ;;
esac
SIGN
chmod +x "$TMP/sign-bin/gh"
printf '%s\n' '{"display_title":"apk-sign production v9.9.9 pin sha","event":"workflow_dispatch","head_branch":"main","head_sha":"fixed-head","path":".github/workflows/apk-sign.yml"}' > "$TMP/sign-good.json"
for field in valid display_title event head_branch head_sha path; do
  if [ "$field" = valid ]; then cp "$TMP/sign-good.json" "$TMP/sign.json"; else jq --arg field "$field" '.[$field]="wrong"' "$TMP/sign-good.json" > "$TMP/sign.json"; fi
  rm -f "$TMP/watched"
  rc=0
  env PATH="$TMP/sign-bin:$PATH" PIN=pin APK_SHA=sha SIGN_RUN_ID=456 SIGN_JSON="$TMP/sign.json" WATCHED="$TMP/watched" bash "$TMP/signing.sh" > "$TMP/sign.out" 2>&1 || rc=$?
  if [ "$field" = valid ]; then [ "$rc" = 0 ] && [ -f "$TMP/watched" ] || fail "valid signing identity refused";
  else [ "$rc" != 0 ] && [ ! -f "$TMP/watched" ] || fail "wrong signing $field accepted"; fi
done


# Draft-only blocks must stop before upload/edit on a public or missing release.
mkdir -p "$TMP/draft-bin"
cat > "$TMP/draft-bin/gh" <<'DRAFT'
#!/usr/bin/env bash
case "$1:$2" in
  release:view) printf '%s\n' "${IS_DRAFT:-false}" ;;
  release:upload|release:edit) echo "$*" >> "${WRITES:?}" ;;
  *) exit 1 ;;
esac
DRAFT
chmod +x "$TMP/draft-bin/gh"
for step in 8 10; do
  run_block "$step" > "$TMP/draft-block.sh"
  for state in true false null; do
    : > "$TMP/draft-writes"
    rc=0
    (cd "$TMP/flipws" && env PATH="$TMP/draft-bin:$PATH" IS_DRAFT="$state" WRITES="$TMP/draft-writes" OUT="$TMP" SIGNED_APK="$TMP/signed.apk" bash "$TMP/draft-block.sh") > "$TMP/draft.out" 2>&1 || rc=$?
    if [ "$state" = true ]; then
      # Step 10 may stop at the absent key generator; upload must be reached.
      [ -s "$TMP/draft-writes" ] || fail "step $step failed before the draft upload"
    else
      [ "$rc" -ne 0 ] || fail "step $step accepted non-draft $state"
      [ ! -s "$TMP/draft-writes" ] || fail "step $step mutated non-draft $state"
    fi
  done
done
# Step 10's own notes guard must stop the upload, not only the later flip.
printf 'built at `<pin commit>`\n' > "$TMP/flipws/docs/release/$TAG-notes.md"
: > "$TMP/draft-writes"
if (cd "$TMP/flipws" && env PATH="$TMP/draft-bin:$PATH" IS_DRAFT=true WRITES="$TMP/draft-writes" SIGNED_APK="$TMP/signed.apk" bash "$TMP/draft-block.sh") > "$TMP/draft.out" 2>&1; then fail "step 10 accepted placeholder notes"; fi
[ ! -s "$TMP/draft-writes" ] || fail "step 10 uploaded before rejecting placeholders"
printf '# %s release notes\n\nNothing left to fill.\n' "$TAG" > "$TMP/flipws/docs/release/$TAG-notes.md"

# Execute mode must halt at every owner boundary, not merely step 2.
OWNER_FX="$TMP/owner-fx"
make_fixture "$OWNER_FX" "$VER"
for step in 2 3 4 7 8 9 10 11; do
  want=5; [ "$step" != 7 ] || want=6
  run "$want" --tag "$TAG" --execute --repo "$OWNER_FX" --from-step "$step" --evidence-dir "$TMP/owner-$step"
  [ ! -e "$TMP/owner-$step/outputs/$(printf '%02d' "$step")-step.log" ] || fail "owner step $step executed"
done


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

# Step 12 needs the same binary (the full-release verifier checks the published
# apk). A tagged fixture makes PIN known, so APK_TOOL is the only input left
# missing and the stop names exactly it.
make_fixture "$TMP/fx12" "$VER"
git -C "$TMP/fx12" tag -a "$TAG" -m "fixture tag"
run 7 --tag "$TAG" --execute --repo "$TMP/fx12" --from-step 12 \
  --assets-dir "$TMP/assets" --signed-apk-sha "$(printf '1%.0s' {1..64})" \
  --evidence-dir "$TMP/ev12"
grep_out "STOP — step 12 needs input"
grep_out "needs input: APK_TOOL"
grep -q '| 12 | agent | input-required | - |' "$TMP/ev12/run.md" || fail "step 12 missing-input not recorded"
[ ! -e "$TMP/ev12/outputs/12-step.log" ] || fail "the missing-input step 12 ran anyway"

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

# With --signed-apk-sha and --apk-tool the step is no longer input-blocked: the
# values reach the printed block as concrete assignments next to the commands
# that use them, and --execute actually runs the step. The tag must exist for
# PIN to resolve (step 12 requires ASSETS_DIR PIN SIGNED_APK_SHA APK_TOOL); the
# step then reaches verify-release-assets.sh and fails on the missing assets
# dir, so the run ends as a step failure (1) instead of input-required (7).
GOOD_SIGNED_SHA=3333333333333333333333333333333333333333333333333333333333333333
APK_STUB="$TMP/apk-tool-stub"
printf '#!/usr/bin/env bash\nexit 0\n' > "$APK_STUB"
chmod +x "$APK_STUB"
run 0 --tag "$TAG" --dry-run --repo "$FX" --assets-dir "$TMP/assets" \
  --signed-apk-sha "$GOOD_SIGNED_SHA" --apk-tool "$APK_STUB"
grep_out "SIGNED_APK_SHA='$GOOD_SIGNED_SHA'"
grep_out "APK_TOOL='$(realpath "$APK_STUB")'"
grep_out '--apk-sha256 "$SIGNED_APK_SHA"'
deny_out ': "${SIGNED_APK_SHA:?set SIGNED_APK_SHA'
deny_out ': "${APK_TOOL:?set APK_TOOL'
git -C "$FX" tag -a "$TAG" -m "test tag" 2>/dev/null || true
run 1 --tag "$TAG" --execute --repo "$FX" --from-step 12 --evidence-dir "$TMP/ev4" \
  --assets-dir "$TMP/no-such-assets" --signed-apk-sha "$GOOD_SIGNED_SHA" --apk-tool "$APK_STUB"
deny_out "needs input"

# ---- nothing this test drives executed a gh or a git mutation -----------
[ ! -s "$GH_LOG" ] || { cat "$GH_LOG" >&2; fail "the runner executed a gh command"; }

# Pin handoff must never commit unrelated tracked or pre-staged edits.
run 0 --tag "$TAG" --dry-run
run_block 4 > "$TMP/pin-block.sh"
for polluted in no yes; do
  pinfx="$TMP/pin-$polluted"
  make_fixture "$pinfx" "$VER"
  printf 'original\n' > "$pinfx/other"
  git -C "$pinfx" add other
  git -C "$pinfx" commit -qm other
  printf 'unrelated\n' >> "$pinfx/other"
  [ "$polluted" != yes ] || git -C "$pinfx" add other
  printf '# pin change\n' >> "$pinfx/openwrt/Makefile"
  (cd "$pinfx" && bash "$TMP/pin-block.sh") > "$TMP/pin.out" 2>&1 || true
  if [ "$polluted" = yes ]; then
    [ "$(git -C "$pinfx" log -1 --format=%s)" = other ] || fail "polluted index committed"
    git -C "$pinfx" diff --cached --quiet -- openwrt/Makefile || fail "polluted index staged Makefile"
  else
    [ "$(git -C "$pinfx" show --format= --name-only HEAD)" = openwrt/Makefile ] || fail "pin commit included unrelated changes"
  fi
done
: > "$GH_LOG"

# Equal timestamps are not strictly later: isolate this from chronology guards.
awk '/^apk_created=/ {$0="apk_created=2026-12-02T06:54:21Z"} /^smoke_started=/ {$0="smoke_started=2026-12-02T06:54:21Z"} /^recorded_at=/ {$0="recorded_at=2026-12-02T06:54:21Z"} {print}' "$TMP/verdict-good.txt" > "$TMP/equal-time.txt"
fail_case "recorded time equals creation" "$TMP/draft-good.json" "$TMP/equal-time.txt"


# Generated step5 must stop before building on pin failure and propagate the
# final manifest failure. All build commands are local executable fixtures.
run 0 --tag "$TAG" --dry-run
run_block 5 > "$TMP/build-block.sh"
mkdir -p "$TMP/build-fixture/scripts"
cat > "$TMP/build-fixture/scripts/check-apk-build-pin.sh" <<'PIN'
exit "${PIN_RC:-0}"
PIN
cat > "$TMP/build-fixture/scripts/build-apk-release.sh" <<'BUILD'
#!/usr/bin/env bash
echo build >> "$BUILDS"
BUILD
cat > "$TMP/build-fixture/scripts/check-apk-build-manifest.sh" <<'MANIFEST'
#!/usr/bin/env bash
exit "${MANIFEST_RC:-0}"
MANIFEST
chmod +x "$TMP/build-fixture/scripts/"*.sh
for bad in pin manifest valid; do
  pinrc=0; manrc=0
  case "$bad" in pin) pinrc=17;; manifest) manrc=18;; esac
  : > "$TMP/builds"
  rc=0
  (cd "$TMP/build-fixture" && env GO_ROOT=go OUT=out BUILD_COMMIT=commit PIN_RC="$pinrc" MANIFEST_RC="$manrc" BUILDS="$TMP/builds" bash "$TMP/build-block.sh") || rc=$?
  case "$bad" in pin) [ "$rc" = 17 ] && [ ! -s "$TMP/builds" ] || fail "failed pin reached build";; manifest) [ "$rc" = 18 ] || fail "manifest failure lost";; valid) [ "$rc" = 0 ] && [ "$(wc -l < "$TMP/builds")" = 2 ] || fail "valid A/B flow failed";; esac
done

# Step12 API predicates are independent: public, non-prerelease, exact count.
run_block 12 | tail -1 > "$TMP/public-block.sh"
mkdir -p "$TMP/public-bin"
printf '#!/usr/bin/env bash\ncat "$PUBLIC_JSON"\n' > "$TMP/public-bin/curl"
chmod +x "$TMP/public-bin/curl"
for bad in valid draft prerelease count; do
  jq -n --arg bad "$bad" '{draft:($bad=="draft"),prerelease:($bad=="prerelease"),assets:[range(if $bad=="count" then 19 else 20 end)|{name:(tostring)}]}' > "$TMP/public.json"
  rc=0
  env PATH="$TMP/public-bin:$PATH" PUBLIC_JSON="$TMP/public.json" bash "$TMP/public-block.sh" > "$TMP/public.out" || rc=$?
  if [ "$bad" = valid ]; then [ "$rc" = 0 ] || fail "public release rejected"; else [ "$rc" != 0 ] || fail "invalid public release accepted: $bad"; fi
done


# The tag target is the validated snapshot, even if HEAD advances meanwhile.
run 0 --tag "$TAG" --dry-run
run_block 2 > "$TMP/tag-snapshot.sh"
mkdir -p "$TMP/tag-bin" "$TMP/tag-work/scripts"
printf 'exit 0\n' > "$TMP/tag-work/scripts/release-pretag-check.sh"
cat > "$TMP/tag-bin/git" <<'TAG_GIT'
#!/usr/bin/env bash
case "$1" in
  rev-parse) echo checked-commit ;;
  tag) [ "$4" = checked-commit ] || exit 29; touch "$TAGGED" ;;
  push|ls-remote) : ;;
  *) exit 1 ;;
esac
TAG_GIT
chmod +x "$TMP/tag-bin/git"
(cd "$TMP/tag-work" && env PATH="$TMP/tag-bin:$PATH" TAGGED="$TMP/tagged" bash "$TMP/tag-snapshot.sh") || fail "tag command did not pin checked snapshot"
[ -f "$TMP/tagged" ] || fail "tag fixture not reached"


echo "RELEASE-RUN-TEST-PASS"