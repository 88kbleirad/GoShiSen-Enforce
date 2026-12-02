#!/usr/bin/env bash
# release-notes-verification-key-test.sh — regression tests for the
# "## Verification key" block in the release notes (#168).
#
# What must hold:
#   1. scripts/release-notes-verification-key.sh computes the block from the
#      committed CLI anchor (keys/goshisen-release.pub.pem), and the numbers
#      agree with an independent recomputation — fingerprint (SHA-256 of the
#      DER SubjectPublicKeyInfo) and key ID (first 16 hex of the raw key).
#   2. The fingerprint the workflow gates on (`expected=` in release.yml) is
#      the anchor's fingerprint; drift between the two fails here, before a
#      tag run.
#   3. The script fails closed (exit 2) on a missing or malformed key, so a
#      release body can never carry a made-up fingerprint.
#   4. release.yml's step appends the block to the draft body from
#      dist/public_key.pem, is dry-run guarded, and is idempotent: a re-run
#      leaves ONE "## Verification key" heading.
#   5. scripts/release-run.sh step 10 reuses the same generator when the
#      maintainer replaces the body with docs/release/<tag>-notes.md.
#
# The step body is extracted with the structure checker's --print-step and
# executed against a stub `gh`, so the assertions cover the real workflow text,
# not a re-implementation.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$ROOT/scripts/release-notes-verification-key.sh"
RELEASE="$ROOT/.github/workflows/release.yml"
ANCHOR="$ROOT/keys/goshisen-release.pub.pem"
RUNNER="$ROOT/scripts/release-run.sh"
CHECK="$ROOT/scripts/check-release-workflow-structure.py"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

[ -x "$SCRIPT" ] || fail "$SCRIPT is not executable"
[ -f "$ANCHOR" ] || fail "missing committed CLI anchor $ANCHOR"

# --- independent expectations (do not reuse the script's own derivation) ----
FP="$(openssl pkey -pubin -in "$ANCHOR" -outform DER | sha256sum | cut -d' ' -f1)"
KEYID="$(openssl pkey -pubin -in "$ANCHOR" -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n' | cut -c1-16)"
[ "${#FP}" -eq 64 ] || fail "could not compute the anchor fingerprint"
[ -n "$KEYID" ] || fail "could not compute the anchor key ID"

# --- 1. the block, from the default path -----------------------------------
block="$(cd "$ROOT" && bash "$SCRIPT")" || fail "generator exited non-zero for the committed anchor"
case "$block" in
  '## Verification key'*) ;;
  *) fail "block does not start with the '## Verification key' heading: $block" ;;
esac
case "$block" in
  *"$FP"*) ;;
  *) fail "block does not carry the anchor fingerprint $FP" ;;
esac
case "$block" in
  *"$KEYID"*) ;;
  *) fail "block does not carry the anchor key ID $KEYID" ;;
esac

# The default path must be the committed anchor: a different key must produce
# a different block (this is what catches the generator being pointed at
# another file, e.g. the archived pre-rotation key).
openssl genpkey -algorithm ed25519 -out "$TMP/other.pem" 2>/dev/null
openssl pkey -in "$TMP/other.pem" -pubout -out "$TMP/other.pub.pem" 2>/dev/null
other_fp="$(openssl pkey -pubin -in "$TMP/other.pub.pem" -outform DER | sha256sum | cut -d' ' -f1)"
other_block="$(bash "$SCRIPT" "$TMP/other.pub.pem")" || fail "generator failed for a valid alternate key"
case "$other_block" in
  *"$other_fp"*) ;;
  *) fail "generator did not print the alternate key's fingerprint" ;;
esac
case "$other_block" in
  *"$FP"*) fail "generator printed the anchor fingerprint for a different key" ;;
esac

# --- 2. the workflow's expected fingerprint is the anchor's ----------------
expected="$(sed -nE 's/.*^[[:space:]]*expected=([0-9a-f]{64}).*/\1/p' "$RELEASE" | sed -n '1p')"
[ -n "$expected" ] || fail "release.yml has no expected=<64 hex> fingerprint gate to compare"
[ "$expected" = "$FP" ] || fail "release.yml expected=$expected but the anchor fingerprints as $FP"

# --- 3. fail-closed on a missing / malformed key ---------------------------
set +e
bash "$SCRIPT" "$TMP/does-not-exist.pem" >/dev/null 2>"$TMP/err-missing"
rc=$?
set -e
[ "$rc" -eq 2 ] || fail "missing key exited $rc, expected 2"
grep -q 'missing' "$TMP/err-missing" || fail "missing-key error does not say the key is missing"

printf 'this is not a pem key\n' > "$TMP/not-a-key.pem"
set +e
bash "$SCRIPT" "$TMP/not-a-key.pem" >/dev/null 2>"$TMP/err-malformed"
rc=$?
set -e
[ "$rc" -eq 2 ] || fail "malformed key exited $rc, expected 2"
grep -q 'not a PEM public key' "$TMP/err-malformed" || fail "malformed-key error is not diagnostic"

# --- 4. the workflow step, executed with a stub `gh` -----------------------
mkdir -p "$TMP/bin" "$TMP/ws" "$TMP/runner-temp"
ln -s "$ROOT/scripts" "$TMP/ws/scripts"
mkdir -p "$TMP/ws/dist"
cp "$ANCHOR" "$TMP/ws/dist/public_key.pem"
printf 'draft body\n' > "$TMP/body.md"

cat > "$TMP/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  release)
    case "${2:-}" in
      view)
        case "$*" in
          *"--json isDraft"*) echo "${STUB_ISDRAFT:-true}" ;;
          *) cat "$STUB_BODY" ;;
        esac
        ;;
      edit)
        shift 2
        while [ "$#" -gt 0 ]; do
          case "$1" in
            --notes-file) cp "${2:?}" "$STUB_BODY"; shift ;;
          esac
          shift
        done
        ;;
      *) echo "stub gh: unknown release subcommand '${2:-}'" >&2; exit 1 ;;
    esac
    ;;
  *) echo "stub gh: unknown command '${1:-}'" >&2; exit 1 ;;
esac
STUB
chmod +x "$TMP/bin/gh"

python3 "$CHECK" --release "$RELEASE" --print-step sign "Name the CLI signing key" > "$TMP/step.sh" \
  || fail "could not extract the release.yml step body"
grep -q 'dist/public_key.pem' "$TMP/step.sh" || fail "the step no longer reads dist/public_key.pem"
grep -q 'release-notes-verification-key.sh' "$TMP/step.sh" || fail "the step no longer calls the generator"

# The step must stay dry-run guarded: it edits a release.
python3 - "$RELEASE" <<'PY' || fail "the verification-key step is not dry-run guarded"
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1]))
steps = doc["jobs"]["sign"]["steps"]
step = [s for s in steps if str(s.get("name", "")).startswith("Name the CLI signing key")]
assert len(step) == 1, "expected exactly one verification-key step"
cond = str(step[0].get("if", ""))
assert "inputs.dry_run" in cond and "!" in cond, f"unexpected guard: {cond!r}"
PY

run_step() { # run_step [isDraft] — a draft release unless told otherwise
  ( cd "$TMP/ws" \
    && RELEASE_TAG=v0.2.10 RUNNER_TEMP="$TMP/runner-temp" STUB_BODY="$TMP/body.md" \
       STUB_ISDRAFT="${1:-true}" \
       PATH="$TMP/bin:$PATH" bash "$TMP/step.sh" > "$TMP/step.out" 2>&1 )
}

run_step || { cat "$TMP/step.out" >&2; fail "the workflow step failed on its first run"; }
headings="$(grep -c '^## Verification key$' "$TMP/body.md" || true)"
[ "$headings" -eq 1 ] || fail "first run produced $headings verification-key headings, want 1"
grep -qF "$FP" "$TMP/body.md" || fail "the draft body does not carry the anchor fingerprint after the first run"

run_step || { cat "$TMP/step.out" >&2; fail "the workflow step failed on its re-run"; }
headings="$(grep -c '^## Verification key$' "$TMP/body.md" || true)"
[ "$headings" -eq 1 ] || fail "re-run duplicated the block ($headings headings); it must be idempotent"

# A published release's body is frozen: the step must make no edit at all.
# The body deliberately lacks the fingerprint block, so a step without the
# isDraft guard would append it (and fail here).
printf 'published body without the block\n' > "$TMP/body.md"
cp "$TMP/body.md" "$TMP/body-before-published.md"
run_step false || { cat "$TMP/step.out" >&2; fail "the step failed on a published release"; }
cmp -s "$TMP/body-before-published.md" "$TMP/body.md" \
  || fail "the step rewrote the body of a published release"
grep -q 'leaving its body untouched' "$TMP/step.out" \
  || fail "the step did not report leaving a published release's body untouched"

# --- 5. release-run.sh step 10 reuses the same generator -------------------
grep -q 'release-notes-verification-key.sh' "$RUNNER" \
  || fail "scripts/release-run.sh step 10 no longer re-appends the verification-key block"

echo "RELEASE-NOTES-VERIFICATION-KEY-TEST-PASS"