#!/usr/bin/env bash
# GoShiSen-Enforce — release-run wrapper (P3.11, issue #142).
#
# One script for a whole release run: pre-tag gate -> tag -> release workflow
# -> post-tag pin PR -> apk build A/B -> manifest + pin gates -> unsigned VM
# smoke -> draft upload -> production apk signing -> signed smoke/attach ->
# publish flip -> post-publish sweep.
#
#   --dry-run   print every step, its exact commands and its expected
#               evidence; execute nothing (no tag, build, sign, upload,
#               publish or file written).
#   --execute   run the steps whose owner is `agent`, then stop at the first
#               `maintainer` step (needs credentials) or `manual` step (needs
#               the QEMU lab console) with the exact commands to run. One
#               evidence file per run records step -> command -> output ->
#               sha256 (execute mode only). Resume after a gated step with
#               --from-step N.
#
# The plan is codified from the v0.2.9 run as recorded in
#   docs/release/v0.2.9-notes.md ("Reproduction"), docs/release/v0.2.9-apk-build-recipe.md
#   §9, docs/release/release-pin-gate.md, docs/release-checklist.md
#   §"Release mechanics" / "Post-release verification", and the dispatch inputs
#   of .github/workflows/{release,apk-sign}.yml.
# Where the last run used a driver that is NOT committed (the v0.2.9 VM smoke
# driver), step 7 says so instead of inventing a command.
#
# Usage:
#   scripts/release-run.sh --tag vX.Y.Z --dry-run
#   scripts/release-run.sh --tag vX.Y.Z --execute [--from-step N]
#     [--repo DIR] [--go-root DIR] [--apk-tool PATH] [--out DIR]
#     [--assets-dir DIR] [--evidence-dir DIR] [--repo-slug OWNER/NAME]
#
# Exit codes:
#   0  PASS (dry-run printed, or every agent step completed)
#   1  a step failed (fail-closed; later steps do not run)
#   2  usage (missing/conflicting arguments)
#   4  tag rejected by scripts/validate-release-tag.sh (S-003)
#   5  stopped at a `maintainer` step: run the printed commands, then re-run
#      with --from-step N (the step number in the STOP message)
#   6  stopped at a `manual` step (interactive lab/smoke), same resume rule
#   7  a step needs an input you did not pass; nothing was run for that step
#   8  preflight failed (dirty tree, not on main, main != origin/main, or
#      PKG_VERSION != the tag version)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VALIDATE_TAG="$ROOT/scripts/validate-release-tag.sh"

TAG=""
MODE=""
EVID=""
REPO=""
REPO_SLUG="88kbleirad/GoShiSen-Enforce"
FROM_STEP=1
GO_ROOT=""
OUT=""
ASSETS_DIR=""
BUILD_COMMIT=""
APK_TOOL=""
# Step 12's --apk-sha256: the PUBLISHED (signed) apk's sha256. The runner cannot
# derive it from the tree, so it is maintainer-supplied like --build-commit and
# is shape-checked after the parse loop (exit 2, fail-closed).
SIGNED_APK_SHA=""

die() { echo "FAIL: $*" >&2; exit 1; }

usage() {
  cat >&2 <<'EOF'
usage: scripts/release-run.sh --tag vX.Y.Z --dry-run [options]
       scripts/release-run.sh --tag vX.Y.Z --execute [--from-step N] [options]

  --tag vX.Y.Z          the release tag (^v<major>.<minor>.<patch>$)
  --dry-run             print every step, its exact commands and its expected
                        evidence; execute nothing
  --execute             run the `agent` steps, then stop at the first
                        `maintainer`/`manual` step with the exact commands
  --from-step N         start at step N (default 1); use it to resume after a
                        gated step
  --repo DIR            tree the run is performed in (default: this checkout)
  --go-root DIR         verified go1.27.4 tree for the apk build (step 5)
  --out DIR             build output dir (steps 5-6: manifests, apk, payload)
  --apk-tool PATH       executable apk-tools v3 binary for step 6's payload,
                        pin and S-005 gates and step 12's full-release
                        verifier. The host usually has no `apk` and the gates
                        cannot read an apk v3 package with tar; extract the SDK
                        image's (docs/release/release-run.md).
                        Required for --execute --from-step 6 or 12.
  --build-commit REF    step 5's BUILD_COMMIT: the post-tag pin commit from
                        step 4 (never the tag commit — a tag cannot contain its
                        own hash; scripts/check-apk-build-pin.sh proves it)
                        Required for --execute --from-step 5.
  --assets-dir DIR      dir holding the downloaded release assets (step 12)
  --signed-apk-sha SHA  the PUBLISHED signed apk's sha256, 64 lowercase hex:
                        step 12 passes it as --apk-sha256. Required for
                        --execute --from-step 12; a bad shape exits 2.
  --evidence-dir DIR    evidence dir (execute only; default
                        $HOME/release-evidence/<tag>-<UTC>, deliberately outside
                        the worktree so step 1's clean-tree gate still passes)
  --repo-slug O/N       GitHub slug used in the printed gh commands
                        (default: 88kbleirad/GoShiSen-Enforce)
  -h, --help            this text
EOF
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --tag)          [ $# -ge 2 ] || usage; TAG="$2"; shift 2 ;;
    --tag=*)        TAG="${1#*=}"; shift ;;
    --dry-run)      [ -z "$MODE" ] || [ "$MODE" = dry-run ] || usage; MODE="dry-run"; shift ;;
    --execute)      [ -z "$MODE" ] || [ "$MODE" = execute ] || usage; MODE="execute"; shift ;;
    --from-step)    [ $# -ge 2 ] || usage; FROM_STEP="$2"; shift 2 ;;
    --from-step=*)  FROM_STEP="${1#*=}"; shift ;;
    --repo)         [ $# -ge 2 ] || usage; REPO="$2"; shift 2 ;;
    --repo=*)       REPO="${1#*=}"; shift ;;
    --repo-slug)    [ $# -ge 2 ] || usage; REPO_SLUG="$2"; shift 2 ;;
    --repo-slug=*)  REPO_SLUG="${1#*=}"; shift ;;
    --go-root)      [ $# -ge 2 ] || usage; GO_ROOT="$2"; shift 2 ;;
    --go-root=*)    GO_ROOT="${1#*=}"; shift ;;
    --out)          [ $# -ge 2 ] || usage; OUT="$2"; shift 2 ;;
    --out=*)        OUT="${1#*=}"; shift ;;
    --apk-tool)     [ $# -ge 2 ] || usage; APK_TOOL="$2"; shift 2 ;;
    --apk-tool=*)   APK_TOOL="${1#*=}"; shift ;;
    --build-commit)   [ $# -ge 2 ] || usage; BUILD_COMMIT="$2"; shift 2 ;;
    --build-commit=*) BUILD_COMMIT="${1#*=}"; shift ;;
    --assets-dir)   [ $# -ge 2 ] || usage; ASSETS_DIR="$2"; shift 2 ;;
    --assets-dir=*) ASSETS_DIR="${1#*=}"; shift ;;
    --signed-apk-sha)   [ $# -ge 2 ] || usage; SIGNED_APK_SHA="$2"; SIGNED_APK_SHA_SET=1; shift 2 ;;
    --signed-apk-sha=*) SIGNED_APK_SHA="${1#*=}"; SIGNED_APK_SHA_SET=1; shift ;;
    --evidence-dir) [ $# -ge 2 ] || usage; EVID="$2"; shift 2 ;;
    --evidence-dir=*) EVID="${1#*=}"; shift ;;
    -h|--help)      usage ;;
    *)              echo "unknown argument: $1" >&2; usage ;;
  esac
done

[ -n "$TAG" ]  || { echo "missing --tag" >&2; usage; }
[ -n "$MODE" ] || { echo "one of --dry-run / --execute is required" >&2; usage; }
[ -x "$VALIDATE_TAG" ] || die "missing $VALIDATE_TAG"
case "$FROM_STEP" in ''|*[!0-9]*) echo "--from-step must be a number" >&2; usage ;; esac
[ "$FROM_STEP" -ge 1 ] && [ "$FROM_STEP" -le 12 ] || { echo "--from-step must be 1..12" >&2; usage; }

# S-003: the tag name reaches shell commands later; reject it before it is used.
bash "$VALIDATE_TAG" "$TAG" || exit 4

VER="${TAG#v}"
UTC="$(date -u +%Y%m%dT%H%M%SZ)"
[ -n "$REPO" ] || REPO="$ROOT"
[ -d "$REPO" ] || die "no such --repo: $REPO"
REPO="$(cd "$REPO" && pwd)"
# Evidence must live OUTSIDE the worktree: step 1's F-01 gate requires the tree
# to be exactly a commit, so a run that writes evidence into it could not tag.
[ -n "$EVID" ] || EVID="${RELEASE_RUN_EVIDENCE:-$HOME/release-evidence}/$TAG-$UTC"
EVIDRUN="$EVID/run.md"

git_repo() { git -C "$REPO" "$@"; }

# Values the runner knows are printed as concrete assignments; a value it does
# not know stays empty and the printed block opens with a guard
#   : "${VAR:?set VAR ...}"
# so a paste with the value unset aborts instead of running a wrong literal.
# --execute refuses such a step (exit 7) before it runs anything.
PIN=""
if git_repo rev-parse -q --verify "refs/tags/$TAG^{commit}" >/dev/null 2>&1; then
  PIN="$(git_repo rev-parse "$TAG^{commit}")"
fi
# BUILD_COMMIT is what step 5 must build at: the post-tag PIN COMMIT from step 4
# (the openwrt/Makefile-only commit whose PKG_SOURCE_VERSION is the TAG commit).
# It is NOT the tag commit: a tag cannot contain its own hash, so the tagged
# Makefile still pins the previous release, and building there would embed the
# previous daemon (v0.2.9 got away with that only because it changed no Go code).
# The runner never guesses it — being one commit off is exactly the defect this
# replaces — so it stays a guard unless the caller supplies it, and step 5's
# first command (scripts/check-apk-build-pin.sh) proves it before any build.
if [ -n "$BUILD_COMMIT" ]; then
  BUILD_COMMIT="$(git_repo rev-parse --verify --quiet "$BUILD_COMMIT^{commit}")" \
    || { echo "invalid --build-commit: not a commit in $REPO" >&2; exit 2; }
fi
# Step 6's gates extract the payload from the apk. An apk v3 package is not a
# tar, so they need an executable apk-tools v3 binary, and the host usually has
# no `apk`. Resolve it here so a bad path fails before any step runs.
if [ -n "$APK_TOOL" ]; then
  APK_TOOL="$(realpath "$APK_TOOL" 2>/dev/null)" \
    || { echo "invalid --apk-tool: cannot resolve the path" >&2; exit 2; }
  [ -x "$APK_TOOL" ] \
    || { echo "invalid --apk-tool: $APK_TOOL is not executable" >&2; exit 2; }
fi
APK_SHA=""        # unsigned build sha (step 9 expected_sha256), from the manifest
SIGNED_APK=""     # signed apk path (step 10), maintainer-supplied
# --signed-apk-sha reaches verify-release-assets.sh --apk-sha256, where a wrong
# string would verify a different artifact (or none). Its shape is checked
# before any step runs — fail-closed, exit 2 — like --build-commit's ref. An
# explicit empty value is refused too: the flag was given (SIGNED_APK_SHA_SET),
# so "0 characters" is a caller error, not an absent input.
if [ -n "${SIGNED_APK_SHA_SET:-}" ]; then
  case "$SIGNED_APK_SHA" in
    *[!0-9a-f]*) echo "invalid --signed-apk-sha: want 64 lowercase hex, got '${SIGNED_APK_SHA}'" >&2; exit 2 ;;
  esac
  [ "${#SIGNED_APK_SHA}" -eq 64 ] \
    || { echo "invalid --signed-apk-sha: want 64 lowercase hex, got ${#SIGNED_APK_SHA} characters" >&2; exit 2; }
fi

# A build manifest that already exists (a resumed run) supplies the apk hash.
if [ -n "$OUT" ] && [ -f "$OUT/build-manifest-A.json" ]; then
  APK_SHA="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["artifacts"]["apk"]["sha256"])' \
    "$OUT/build-manifest-A.json" 2>/dev/null || true)"
fi

# Inputs each agent step cannot run without. --execute stops (exit 7) naming
# them; the printed block's guard is the same rule for a hand-pasted step.
REQUIRES=()
REQUIRES[5]="GO_ROOT OUT BUILD_COMMIT"
REQUIRES[6]="OUT APK_TOOL"
REQUIRES[12]="ASSETS_DIR PIN SIGNED_APK_SHA APK_TOOL"

# prologue <VAR> <message> — the first line of a printed block: a concrete
# assignment when the runner knows the value, else an abort-if-unset guard.
shell_quote() { printf "'%s'" "${1//\'/\'\\\'\'}"; }
prologue() {
  local var="$1" msg="$2" val="${!1:-}"
  # One trailing backslash (a line continuation). The previous form emitted two,
  # so a pasted block ran a stray "\" command after the guard.
  if [ -n "$val" ]; then
    printf '%s=%s && %s\n' "$var" "$(shell_quote "$val")" '\'
  else
    printf ': "${%s:?%s}" && %s\n' "$var" "$msg" '\'
  fi
}

# Values still unset for this invocation, listed in the dry-run header.
UNSET_INPUTS=""
for _v in GO_ROOT OUT BUILD_COMMIT APK_TOOL ASSETS_DIR PIN APK_SHA SIGNED_APK SIGNED_APK_SHA; do
  [ -n "${!_v:-}" ] || UNSET_INPUTS="$UNSET_INPUTS $_v"
done
UNSET_INPUTS="${UNSET_INPUTS# }"

BLOCK=""   # command text of the step being rendered/executed

# ------------------------------------------------------------------ steps
TITLE=(); OWNER=(); MUTATES=(); GATE=()

TITLE[1]="Tag-name guard and F-01 pre-tag gate"
OWNER[1]=agent; MUTATES[1]=no
GATE[1]="the commit to be tagged already carries PKG_VERSION=$VER, PKG_RELEASE set, and the tree is exactly a commit"
cmds_1() {
  cat <<EOF
bash scripts/validate-release-tag.sh $TAG && \\
GATE_REPO=$(shell_quote "$REPO") bash scripts/release-pretag-check.sh --tag $TAG
EOF
}
expect_1() {
  cat <<EOF
OK: release tag '$TAG' matches ^v[0-9]+\\.[0-9]+\\.[0-9]+\$
PASS: pre-tag gate $TAG (PKG_VERSION=$VER, PKG_RELEASE set)
EOF
}
note_1() {
  cat <<'EOF'
refusal: either command non-zero -> STOP. No tag is created (this is the
v0.2.6 defect: the tag shipped PKG_VERSION:=0.2.5 and only a post-tag PR
fixed it).
EOF
}

TITLE[2]="Annotated tag and push"
OWNER[2]=maintainer; MUTATES[2]=yes
GATE[2]="step 1 green, preflight clean"
cmds_2() {
  cat <<EOF
# the F-01 gate runs first, on the commit that is tagged: HEAD must equal
# origin/main, and the gate is pinned to "\$SHA" (never to a re-read HEAD)
SHA="\$(git rev-parse HEAD)" && \\
[ "\$SHA" = "\$(git rev-parse origin/main)" ] && \\
bash scripts/release-pretag-check.sh --tag $TAG --commit "\$SHA" && \\
git tag -a $TAG "\$SHA" -m "GoShiSen-Enforce $TAG" && \\
git push origin $TAG && \\
git ls-remote origin refs/tags/$TAG
EOF
}
expect_2() {
  cat <<EOF
gh run list --workflow release.yml --limit 1 --json databaseId,headSha,status
# one run on the $TAG tag commit; 'validate' then 'build' go green,
# 'sign' pauses on environment 'signing' (required reviewer)
EOF
}
note_2() {
  cat <<'EOF'
mutating: creates the tag (remote + local). Nothing else in the plan runs
before step 1 passes.
EOF
}

TITLE[3]="Release workflow: validate -> build -> sign (draft release)"
OWNER[3]=maintainer; MUTATES[3]=yes
GATE[3]="the sign job is approved in environment 'signing'; the CLI key resolves from the environment secret only"
cmds_3() {
  cat <<EOF
# Select this tag's push run; approval must precede watching a blocked run.
RUN_ID="\$(gh run list --workflow release.yml --branch $TAG --event push --limit 1 --json databaseId --jq '.[0].databaseId')" && \\
[[ "\$RUN_ID" =~ ^[1-9][0-9]*\$ ]] && \\
gh api $(shell_quote "repos/$REPO_SLUG/actions/runs")/\$RUN_ID/pending_deployments && \\
: "\${ENV_ID:?set ENV_ID to the pending environment id printed above}" && \\
gh api -X POST $(shell_quote "repos/$REPO_SLUG/actions/runs")/\$RUN_ID/pending_deployments -F "environment_ids[]=\$ENV_ID" -F state=approved -F comment="release-run $TAG" && \\
gh run watch "\$RUN_ID" --exit-status
EOF
}
expect_3() {
  cat <<EOF
OK: trust anchor fingerprint verified e9b4bf11...
VERIFY-PASS
gh release view $TAG --json isDraft,assets    # isDraft=true, 19 CLI assets
EOF
}
note_3() {
  cat <<'EOF'
credential-gated: the wrapper never signs. The job is the only holder of
GH_RELEASE_SIGNING_KEY; the anchor is verified inside the workflow.
EOF
}

TITLE[4]="Post-tag pin PR (openwrt/Makefile only)"
OWNER[4]=maintainer; MUTATES[4]=yes
GATE[4]="step 3 produced the draft; the pin commit is a Makefile-only follow-up on main"
cmds_4() {
  cat <<EOF
# edit openwrt/Makefile first: PKG_VERSION stays $VER, PKG_RELEASE stays 1;
# set PKG_SOURCE_VERSION to the $TAG tag commit and PKG_MIRROR_HASH to the
# derived value; the guard below refuses an unedited Makefile
git switch -c pkg/pin-$TAG main && \\
{ ! git diff --quiet -- openwrt/Makefile || { echo "FAIL: openwrt/Makefile not edited"; exit 1; }; } && \\
git diff --cached --quiet -- . ':(exclude)openwrt/Makefile' && \\
git add -- openwrt/Makefile && \\
git commit -m "pkg: pin $TAG tag commit in openwrt Makefile" && \\
git push -u origin pkg/pin-$TAG && \\
gh pr create --base main --title "pkg: pin $TAG tag commit in openwrt Makefile" --body "Pin the $TAG source commit and derived mirror hash. Changes are limited to openwrt/Makefile; merge only after pin/build gates pass."
EOF
}
expect_4() {
  cat <<EOF
# required: PR CI green, in particular 'release-pretag-gate (F-01)'
git show $PIN --stat          # openwrt/Makefile only (docs allowed)
git ls-remote --tags origin $TAG      # tag object unchanged
EOF
}
note_4() {
  cat <<'EOF'
A tag cannot contain its own hash, so the pin is the documented post-tag
commit; the gate in step 6 proves source equivalence between pin and tag.
Merge is the maintainer's (repo convention: squash).
EOF
}

TITLE[5]="apk build A/B (reproducibility)"
OWNER[5]=agent; MUTATES[5]=yes
GATE[5]="pin commit from step 4 is on main; BUILD_COMMIT is that pin commit, and scripts/check-apk-build-pin.sh refuses the tag commit before any build; ~10-30 min per build; measured 2026-11-30 on /data with go1.27.4 (one build of d8c629d, --pkg-release 99, mirror hash derived): peak growth ~896 MiB, work scratch 822 MB (dl 585 + tmp 193 + bin 44), 758 s; A/B ~1.7 GB — the second build's scratch is inferred from the first, shared --out/clone counted once; the 12 GB free-space figure is separate policy, not this measurement"
cmds_5() {
  cat <<EOF
$(prologue GO_ROOT "set GO_ROOT to the verified go1.27.4 tree first")
$(prologue OUT "set OUT to the build output dir first")
$(prologue BUILD_COMMIT "set BUILD_COMMIT to the post-tag pin commit from step 4 (the openwrt/Makefile-only commit that pins PKG_SOURCE_VERSION to $TAG), NOT the $TAG tag commit")
bash scripts/check-apk-build-pin.sh --tag $TAG --commit "\$BUILD_COMMIT" && \\
scripts/build-apk-release.sh --commit "\$BUILD_COMMIT" --tag $TAG \\
  --label A --canonical-name \\
  --go-root "\$GO_ROOT" --out "\$OUT" --work "\$OUT/work-A" && \\
scripts/build-apk-release.sh --commit "\$BUILD_COMMIT" --tag $TAG \\
  --label B \\
  --go-root "\$GO_ROOT" --out "\$OUT" --work "\$OUT/work-B" && \\
scripts/check-apk-build-manifest.sh \\
  --manifest "\$OUT/build-manifest-A.json" --compare "\$OUT/build-manifest-B.json"
EOF
}
expect_5() {
  cat <<EOF
PIN-CHECK-PASS: build commit \$BUILD_COMMIT pins PKG_SOURCE_VERSION == the $TAG tag commit
OK: A/B manifests agree on inputs and on apk + payload hashes (labels A/B)
APK-BUILD-MANIFEST-CHECK-PASS
\$OUT/goshisen-$VER-r1.apk  \$OUT/daemon-A.bin
\$OUT/build-manifest-A.json  \$OUT/build-manifest-B.json
EOF
}
note_5() {
  cat <<'EOF'
refusal: scripts/check-apk-build-pin.sh fails when BUILD_COMMIT is the tag
commit (or any commit whose Makefile pins another release) -> STOP before a
build starts. The builds themselves never publish or sign. The compare fails
("A/B mismatch on .artifacts.apk.sha256: ... vs ...", or "both manifests carry
label ...") -> STOP. Nothing is signed, uploaded or published from a
non-reproducible build.
EOF
}

TITLE[6]="Manifest + pin/version gates"
OWNER[6]=agent; MUTATES[6]=no
GATE[6]="step 5 produced byte-identical A/B outputs, and APK_TOOL is an executable apk-tools v3 binary (an apk v3 package is not a tar, so the gates cannot read it otherwise)"
cmds_6() {
  cat <<EOF
$(prologue OUT "set OUT to the build output dir first")
$(prologue APK_TOOL "set APK_TOOL to an executable apk-tools v3 binary (the host has no apk; see docs/release/release-run.md)")
export APK_TOOL && \\
scripts/check-apk-build-manifest.sh \\
  --manifest "\$OUT/build-manifest-A.json" --compare "\$OUT/build-manifest-B.json" \\
  --apk "\$OUT/goshisen-$VER-r1.apk" --payload "\$OUT/daemon-A.bin" && \\
GATE_S005_CHECKS=1 scripts/release-pin-gate.sh \\
  --apk "\$OUT/goshisen-$VER-r1.apk" --tag $TAG \\
  --payload "\$OUT/daemon-A.bin" --manifest "\$OUT/build-manifest-A.json"
EOF
}
expect_6() {
  cat <<EOF
PASS (manifest: self-consistent, recipe == the $TAG recipe, hashes match)
PASS ($TAG: pin ancestor/equal, empty runtime diff, payload --version == $VER,
       filename == $VER-\$PKG_RELEASE (PKG_RELEASE from the Makefile), S-005 clean)
EOF
}
note_6() {
  cat <<'EOF'
refusal: either gate non-zero -> STOP. No apk is uploaded, no signing run is
dispatched. This is the third hard stop named in issue #142.
EOF
}

TITLE[7]="Unsigned VM smoke (privileged QEMU lab)"
OWNER[7]=manual; MUTATES[7]=yes
GATE[7]="step 6 green; a pristine no-daemon image with the v0.2.9 lab profile"
cmds_7() {
  cat <<EOF
sudo scripts/openwrt-lab.sh up
# guest, from the lab console (scripts/openwrt-lab.sh console):
#   apk add --no-network --allow-untrusted /tmp/goshisen-$VER-r1.apk
#   goshisen --version ; sha256sum /usr/sbin/goshisen
#   nft list ruleset | grep -E 'queue (to|num) 10[01]'
#   DROP default: 3 probes blocked ; paired ACCEPT/DROP controls
#   kill -9 "$(pidof goshisen)" -> procd respawn, queues rebound, ACCEPT still passes
#   apk del goshisen      -> no 'inet goshisen' table, no queue left
sudo scripts/openwrt-lab.sh down
EOF
}
expect_7() {
  cat <<EOF
installed goshisen-$VER; guest payload sha256 == \$OUT/daemon-A.bin sha256
queues 100 and 101 bound to the daemon pid; teardown leaves no QEMU/netns/TAP
EOF
}
note_7() {
  cat <<'EOF'
the v0.2.9 run drove this with `run-029-smoke.sh`, a handoff script that is
NOT in the repo (docs/release/v0.2.9-apk-build-recipe.md §9 says so). Step 7 is
therefore `manual`: the wrapper waits for you instead of pretending a committed
driver exists.
EOF
}

TITLE[8]="Put the unsigned apk into the draft release"
OWNER[8]=maintainer; MUTATES[8]=yes
GATE[8]="step 6 green; the workflow fetches the asset by name from the draft, so it must exist first"
cmds_8() {
  cat <<EOF
$(prologue OUT "set OUT to the step-5 build output dir first")
gh release view $TAG --json isDraft --jq .isDraft | grep -qx true && \\
gh release upload $TAG "\$OUT/goshisen-$VER-r1.apk" && \\
gh release view $TAG --json assets --jq '.assets[].name'
EOF
}
expect_8() {
  cat <<EOF
goshisen-$VER-r1.apk listed on the draft $TAG
EOF
}
note_8() {
  cat <<'EOF'
credential-gated (needs a token with write access). This is why the unsigned
artifact reaches the draft: apk-sign.yml's production mode fetches the asset by
name from THIS repository's draft release (scripts/fetch-release-asset.py).
EOF
}

TITLE[9]="Production apk signing dispatch"
OWNER[9]=maintainer; MUTATES[9]=yes
GATE[9]="unsigned apk sha256 known; anchor fingerprint is the APK key (542bb7ae..., never rotated)"
cmds_9() {
  cat <<EOF
$(prologue PIN "set PIN to the $TAG tag commit (step 4) first")
$(prologue APK_SHA "set APK_SHA to the unsigned apk sha256 from the step-5 manifest first")
# the dispatch run waits in the 'signing' environment's required review;
# approve it from the run page — the watch below blocks until then
SIGN_HEAD="\$(gh api $(shell_quote "repos/$REPO_SLUG/git/ref/heads/main") --jq .object.sha)" && \\
gh workflow run apk-sign.yml --ref main \\
  -f mode=production \\
  -f release_tag=$TAG \\
  -f apk_release_asset=goshisen-$VER-r1.apk \\
  -f expected_sha256="\$APK_SHA" \\
  -f fingerprint=542bb7ae9058fee9b4d37ed30b0af44f234ea7cb8866daa1ffc71a7bc37c839d \\
  -f commit_sha="\$PIN" && \\
: "\${SIGN_RUN_ID:?set SIGN_RUN_ID to this dispatch run id; never select the newest run}" && \\
[[ "\$SIGN_RUN_ID" =~ ^[1-9][0-9]*\$ ]] && \\
gh api $(shell_quote "repos/$REPO_SLUG/actions/runs")/\$SIGN_RUN_ID | jq -e --arg title "apk-sign production $TAG \$PIN \$APK_SHA" --arg head "\$SIGN_HEAD" '.display_title == \$title and .event == "workflow_dispatch" and .head_branch == "main" and .head_sha == \$head and .path == ".github/workflows/apk-sign.yml"' && \\
gh run watch "\$SIGN_RUN_ID" --exit-status
EOF
}
expect_9() {
  cat <<'EOF'
run success; the signed apk + provenance are uploaded as the workflow
artifact 'signed-apks' (the workflow never publishes a release)
EOF
}
note_9() {
  cat <<'EOF'
credential-gated (environment 'signing' holds GH_RELEASE_APK_SIGNING_KEY) and
review-gated: the 'sign' job needs a deployment approval, so the dispatched run
sits in "Waiting for review" and the watch above blocks (printing nothing) until
a maintainer approves it from the run page. expected_sha256 is mandatory in
production: a mismatch fails closed.
EOF
}

TITLE[10]="Signed VM smoke and attach the signed apk"
OWNER[10]=maintainer; MUTATES[10]=yes
GATE[10]="signed apk from step 9; the same lab profile as step 7"
cmds_10() {
  cat <<EOF
# guest: install the anchor, then the SIGNED apk without --allow-untrusted
#   install -m 0644 goshisen-apk.pub.pem /etc/apk/keys/
#   apk add --no-network ./goshisen-$VER-r1.apk      # signature verified
#   upgrade over the previous release; probes must never pass while stopping
# Replacing the body would drop the release workflow's "Verification key"
# block, which prints the CLI key fingerprint + key ID a user can check;
# re-append it with the same generator the workflow uses. Chained with &&:
# a missing docs/release/$TAG-notes.md must abort BEFORE the release edit,
# never publish a body that lost the notes.
$(prologue SIGNED_APK "set SIGNED_APK to the signed apk path from step 9 first")
bash scripts/check-release-notes-placeholders.sh docs/release/$TAG-notes.md && \\
gh release view $TAG --json isDraft --jq .isDraft | grep -qx true && \\
gh release upload $TAG "\$SIGNED_APK" --clobber && \\
{ cat docs/release/$TAG-notes.md && printf '\n' && bash scripts/release-notes-verification-key.sh; } > /tmp/$TAG-notes.md && \\
gh release edit $TAG --notes-file /tmp/$TAG-notes.md
EOF
}
expect_10() {
  cat <<EOF
apk verify --keys-dir /etc/apk/keys -> OK
PASS: no release-notes placeholders
published draft carries the signed goshisen-$VER-r1.apk and the notes
the published body prints the CLI signing key fingerprint + key ID (## Verification key)
step 11 refuses to publish until the lab harness has written the step-10 verdict
EOF
}
note_10() {
  cat <<EOF
the signed artifact is attached by hand: apk-sign.yml deliberately cannot
publish, so the wrapper prints the upload instead of doing it.
The verdict file is NOT written by this block and not by any printed block:
the only writer is scripts/openwrt-upgrade-e2e.sh, at the end of a run in which
every check passed. Export RELEASE_VERDICT_FILE=$EVID/step10-verdict.txt and
RELEASE_VERDICT_TAG=$TAG to that lab run (RELEASE_VERDICT_SUMS defaults to the
SHA256SUMS next to the verdict file). Format: scripts/release-verdict.sh.
EOF
}

TITLE[11]="Publish flip"
OWNER[11]=maintainer; MUTATES[11]=yes
GATE[11]="a recorded step-10 PASS verdict for the signed apk being published, the apk's digest in the draft and the 20-name asset list; steps 3-10 all green"
cmds_11() {
  cat <<EOF
# Refuses to publish unless step 10 recorded a verdict for THIS tag: a PASS
# naming the sha256 of the signed apk being published, recorded later than the
# apk's creation. Order matters: verdict check, then the apk digest in the
# draft, then the asset list, then the irreversible flip. Every command is
# chained with && so a failure never reaches the flip.
$(prologue SIGNED_APK "set SIGNED_APK to the signed apk path from step 9 first")
RECORDED_SHA="\$(scripts/release-verdict.sh check --file $(shell_quote "$EVID/step10-verdict.txt") --tag $TAG --apk "\$SIGNED_APK" --harness scripts/openwrt-upgrade-e2e.sh --evidence-sums $(shell_quote "$EVID/SHA256SUMS"))" && \\
DRAFT_JSON="\$(mktemp)" && ASSET_NAMES="\$(mktemp)" && \\
gh release view $TAG --json isDraft,assets > "\$DRAFT_JSON" && \\
printf '%s\n' \\
checksums.txt \\
checksums.txt.provenance.json \\
checksums.txt.provenance.json.sig \\
checksums.txt.sig \\
goshisen-$VER-r1.apk \\
goshisen-linux-amd64.tar.gz \\
goshisen-linux-amd64.tar.gz.provenance.json \\
goshisen-linux-amd64.tar.gz.provenance.json.sig \\
goshisen-linux-amd64.tar.gz.sig \\
goshisen-linux-arm64.tar.gz \\
goshisen-linux-arm64.tar.gz.provenance.json \\
goshisen-linux-arm64.tar.gz.provenance.json.sig \\
goshisen-linux-arm64.tar.gz.sig \\
provenance-index.txt \\
provenance-index.txt.sig \\
public_key.pem \\
sbom.spdx.json \\
sbom.spdx.json.provenance.json \\
sbom.spdx.json.provenance.json.sig \\
sbom.spdx.json.sig > "\$ASSET_NAMES" && \\
jq -e --arg sha "\$RECORDED_SHA" '[.assets[] | select(.name == "goshisen-$VER-r1.apk") | .digest] | .[0] == "sha256:" + \$sha' "\$DRAFT_JSON" && \\
jq -e --rawfile want "\$ASSET_NAMES" '.isDraft == true and (([.assets[].name] | sort) == (\$want | split("\n") | map(select(length > 0)) | sort))' "\$DRAFT_JSON" && \\
bash scripts/check-release-notes-placeholders.sh docs/release/$TAG-notes.md && \\
gh release edit $TAG --draft=false
EOF
}
expect_11() {
  cat <<EOF
verdict PASS naming the published apk sha256, recorded after that apk existed
draft=true with the 20 expected assets and that digest before the flip; published after it
EOF
}
note_11() {
  cat <<EOF
without the recorded verdict the block cannot reach the flip: a missing field,
verdict=FAIL, another tag, a different apk sha256, checks_passed !=
checks_total, any leaked probe, signature_mode != trusted-anchor,
payload_crosscheck != done (a run whose payload-vs-apk cross-check could not
run, e.g. no SDK apk tool, is not counted at all and must not pass the gate), a
harness_sha256 or evidence_sums_sha256 that does not match the files, or an
invalid timestamp or chronology (apk_created <= smoke_started <= recorded_at
<= now, with recorded_at strictly later than apk_created) exits non-zero first.
The verdict file is $EVID/step10-verdict.txt (the lab harness writes it;
format in scripts/release-verdict.sh). The asset list is one name per line in a
temp file. This is a guard against mistakes, not independent attestation: a
host writer can forge the record and a write-token holder can bypass the runner.
The block also refuses to flip while docs/release/$TAG-notes.md still carries a
fill placeholder (scripts/check-release-notes-placeholders.sh), so an unfilled
body can never become the immutable published body.
EOF
}

TITLE[12]="Post-publish sweep"
OWNER[12]=agent; MUTATES[12]=no
GATE[12]="the release is public; no credential needed"
cmds_12() {
  cat <<EOF
$(prologue ASSETS_DIR "set ASSETS_DIR to the downloaded-assets dir first")
$(prologue PIN "set PIN to the $TAG tag commit (step 4) first")
$(prologue SIGNED_APK_SHA "set SIGNED_APK_SHA to the published signed apk sha256 from step 9 first")
$(prologue APK_TOOL "set APK_TOOL to an executable apk-tools v3 binary (the host has no apk; see docs/release/release-run.md)")
export APK_TOOL && \\
scripts/verify-release-assets.sh --dir "\$ASSETS_DIR" \\
  --cli-key "\$ASSETS_DIR/public_key.pem" \\
  --apk-anchor keys/goshisen-apk.pub.pem --commit "\$PIN" \\
  --apk-sha256 "\$SIGNED_APK_SHA" && \\
curl -fsSL $(shell_quote "https://api.github.com/repos/$REPO_SLUG/releases/tags/$TAG") | jq -e '.draft == false and .prerelease == false and ([.assets[].name] | length) == 20'
EOF
}
expect_12() {
  cat <<EOF
VERIFY-PASS (exit 0)
draft=false, prerelease=false, 20 assets, tag peel == \$PIN
EOF
}
note_12() {
  cat <<'EOF'
refusal: verify-release-assets.sh non-zero (3-8) -> the release is not done;
investigate before touching anything. The API line must show draft=false.
EOF
}

STEPS=12

# --------------------------------------------------------------- rendering
print_step() { # n
  local n="$1"
  printf '\n── step %s — %s\n' "$n" "${TITLE[$n]}"
  printf '   owner:   %s\n' "${OWNER[$n]}"
  printf '   mutates: %s\n' "${MUTATES[$n]}"
  printf '   gate:    %s\n' "${GATE[$n]}"
  printf '   run:\n';    "cmds_$n"   | sed 's/^/     /'
  printf '   expect:\n'; "expect_$n" | sed 's/^/     /'
  printf '   note:\n';   "note_$n"   | sed 's/^/     /'
}

# --------------------------------------------------------------- preflight
preflight_problems() {
  git_repo rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "not a git work tree: $REPO"; return; }
  local st; st="$(git_repo status --porcelain)"
  [ -z "$st" ] || echo "working tree not clean: $(printf '%s' "$st" | head -3 | tr '\n' ' ')"
  local br; br="$(git_repo rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
  [ "$br" = "main" ] || echo "HEAD is '$br', not 'main'"
  local m o; m="$(git_repo rev-parse -q --verify refs/heads/main || true)"
  o="$(git_repo rev-parse -q --verify refs/remotes/origin/main || true)"
  if [ -z "$m" ] || [ -z "$o" ]; then echo "cannot resolve main and origin/main"; 
  elif [ "$m" != "$o" ]; then echo "main ($m) != origin/main ($o)"; fi
}

# ----------------------------------------------------------------- evidence
EV_ROWS=0
EVIDROWS=""
EVIDDET=""
ev_start() {
  mkdir -p "$EVID/outputs"
  EVIDROWS="$(mktemp)"; EVIDDET="$(mktemp)"
}
ev_row() { # step owner status exit sha
  printf '| %s | %s | %s | %s | %s |\n' "$1" "$2" "$3" "$4" "$5" >> "$EVIDROWS"
  EV_ROWS=$((EV_ROWS + 1))
}
ev_detail() { # step status "extra" [logfile]
  local n="$1" status="$2" extra="$3" log="${4:-}"
  {
    printf '\n### step %s — %s (%s%s)\n\ncommand:\n\n```\n' "$n" "${TITLE[$n]}" "$status" "$extra"
    printf '%s\n' "$(cmds_"$n")"
    printf '```\n'
    if [ -n "$log" ] && [ -s "$log" ]; then
      printf '\noutput (tail):\n\n```\n'
      tail -n 40 "$log"
      printf '```\n'
    fi
  } >> "$EVIDDET"
}
ev_output() { # step slug rc file -> sha256 on stdout, row + detail recorded
  local n="$1" slug="$2" rc="$3" file="$4" sha
  sha="$(sha256sum "$file" | cut -d' ' -f1)"
  ev_row "$n" "${OWNER[$n]}" "$slug" "$rc" "\`$sha\`"
  ev_detail "$n" "$slug" ", exit $rc, output sha256 $sha" "$file"
  echo "$sha"
}
ev_finish() {
  cat > "$EVIDRUN" <<EOF
# release-run $TAG — $UTC

- repo: \`$REPO\`
- mode: execute (from step $FROM_STEP), github: \`$REPO_SLUG\`
- result: ${halt_reason:-all $STEPS steps ran}${halt_code:+ (exit $halt_code)}
- raw step output: \`outputs/NN-step.log\` next to this file

| step | owner | status | exit | output sha256 |
| --- | --- | --- | --- | --- |
EOF
  cat "$EVIDROWS" >> "$EVIDRUN"
  cat "$EVIDDET" >> "$EVIDRUN"
  rm -f "$EVIDROWS" "$EVIDDET"
}

# ------------------------------------------------------------------ execute
halt_reason=""
halt_code=0
exec_step() { # n
  local n="$1" block log slug
  block="$("cmds_$n")"

  case "${OWNER[$n]}" in
    maintainer)
      printf '\nSTOP — step %s needs a maintainer (credentials / settings).\n' "$n"
      printf 'Run exactly this, then resume with --from-step %s:\n\n' "$((n + 1))"
      printf '%s\n' "$block" | sed 's/^/  /'
      ev_row "$n" maintainer halted - "-"
      ev_detail "$n" halted "" "$block"
      halt_reason="maintainer action required at step $n"; halt_code=5; return 1 ;;
    manual)
      printf '\nSTOP — step %s is manual (interactive lab/smoke).\n' "$n"
      printf 'Run it, then resume with --from-step %s:\n\n' "$((n + 1))"
      printf '%s\n' "$block" | sed 's/^/  /'
      ev_row "$n" manual halted - "-"
      ev_detail "$n" halted "" "$block"
      halt_reason="manual step required at step $n"; halt_code=6; return 1 ;;
  esac

  # An input the step cannot run without means it must not run: stop (7) and
  # name it. The block's own `: "${VAR:?}"` guard is the same rule for a paste.
  local req="${REQUIRES[$n]:-}" missing="" _v
  if [ -n "$req" ]; then
    for _v in $req; do [ -n "${!_v:-}" ] || missing="$missing $_v"; done
    missing="${missing# }"
  fi
  if [ -n "$missing" ]; then
    printf '\nSTOP — step %s needs input: %s\n' "$n" "$missing"
    printf 'set it (the matching flag is in --help), then --from-step %s.\n' "$n"
    ev_row "$n" agent input-required - "-"
    ev_detail "$n" input-required ", needs $missing" "$block"
    halt_reason="input required at step $n: $missing"; halt_code=7; return 1
  fi

  slug="$(printf '%02d' "$n")"
  log="$EVID/outputs/$slug-step.log"
  printf '\n── step %s — %s\n' "$n" "${TITLE[$n]}"
  set +e
  ( cd "$REPO" && export OUT GO_ROOT BUILD_COMMIT APK_TOOL PIN APK_SHA ASSETS_DIR SIGNED_APK SIGNED_APK_SHA && bash -euo pipefail -c "$block" ) >"$log" 2>&1
  local rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    sed 's/^/  /' "$log" | tail -n 25
    ev_output "$n" failed "$rc" "$log" >/dev/null
    halt_reason="step $n failed (exit $rc)"; halt_code=1; return 1
  fi
  ev_output "$n" ok "$rc" "$log" >/dev/null
  sed 's/^/  /' "$log" | tail -n 5
  return 0
}

# --------------------------------------------------------------------- main
if [ "$MODE" = "dry-run" ]; then
  cat <<EOF
release-run — $TAG (dry-run)
  repo:         $REPO
  github:       $REPO_SLUG
  evidence:     $EVID (would be created by --execute; nothing written now)
  unset inputs: ${UNSET_INPUTS:- none}   # each is printed with a : \${VAR:?...} guard
EOF
  printf '\npreflight (read-only; --execute refuses to start if any fails)\n'
  cat <<'EOF'
     git status --porcelain            # must be empty
     git rev-parse --abbrev-ref HEAD   # must be main
     git rev-parse main origin/main    # must be equal
   # PKG_VERSION == the tag version is step 1's own claim (F-01 gate)
EOF
  for n in $(seq 1 "$STEPS"); do print_step "$n"; done
  printf '\nhard stops (never crossed automatically)\n'
  cat <<'EOF'
   - step 1: pre-tag gate FAIL             -> no tag
   - step 5: A/B hashes differ             -> no gate, no upload, no signing
   - step 6: manifest or pin gate FAIL     -> no upload, no signing
   - any step: failure stops the run; a later step never "carries on"
EOF
  printf '\n'
  printf 'DRY-RUN: %s steps planned, 0 commands executed, 0 files written.\n' "$STEPS"
  printf 'Nothing was tagged, built, signed, uploaded, published or modified.\n'
  printf -- 'Resume semantics of --execute: it runs the `agent` steps and stops at the\n'
  printf -- 'first `maintainer`/`manual` one; re-invoke with --from-step N (the\n'
  printf -- 'step number in the STOP message).\n'
  exit 0
fi

# execute mode
problems="$(preflight_problems)"
if [ -n "$problems" ]; then
  printf 'FAIL: preflight (nothing was run)\n' >&2
  printf '%s\n' "$problems" | sed 's/^/  - /' >&2
  exit 8
fi

ev_start
printf 'release-run — %s (execute, from step %s)\n  evidence: %s\n' "$TAG" "$FROM_STEP" "$EVID"

for n in $(seq 1 "$STEPS"); do
  if [ "$n" -lt "$FROM_STEP" ]; then
    ev_row "$n" "${OWNER[$n]}" skipped - "-"
    continue
  fi
  exec_step "$n" || break
done

ev_finish

printf '\n'
if [ -n "$halt_reason" ]; then
  printf 'HALT (exit %s): %s\n' "$halt_code" "$halt_reason"
  printf 'Evidence: %s (%s step rows)\n' "$EVIDRUN" "$EV_ROWS"
  exit "$halt_code"
fi
printf 'RELEASE-RUN-COMPLETE: all %s steps ran.\n' "$STEPS"
printf 'Evidence: %s (%s step rows)\n' "$EVIDRUN" "$EV_ROWS"