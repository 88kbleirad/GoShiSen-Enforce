#!/usr/bin/env bash
# security-sweep-test.sh — deterministic fixtures for the weekly security
# sweep's reporting path (scripts/lib/security-sweep.sh and the three
# scripts/security-sweep-*.sh wrappers).
#
# Regression this pins: in run 49443934835 a scanner's non-zero exit — how all
# three report findings — failed its step under `set -o pipefail` before the
# exit status was recorded, and every later step without `if: always()` was
# skipped. A finding produced no report, no verdict and no triage issue.
#
# Hermetic: no network, no scanner download, no real GitHub CLI. `gh` is a stub
# in a private directory driven by environment variables, so no synthetic
# finding can reach a real issue, and the stub copies any `--body-file` out so
# the published text can be inspected. The structural block at the end reads
# .github/workflows/security-weekly.yml (PyYAML, no network).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=../../scripts/lib/security-sweep.sh
. "$ROOT/scripts/lib/security-sweep.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "  ok: $*"; }

# --- the stub GitHub CLI ---------------------------------------------------
GH="$TMP/bin/gh"
mkdir -p "$TMP/bin" "$TMP/bodies"
cat >"$GH" <<'STUB'
#!/usr/bin/env bash
# Deterministic stand-in for `gh`: records argv, replays canned responses, and
# copies any --body-file content out so the test can assert on published text.
printf '%s\n' "$*" >>"$GH_LOG"
seq="$(wc -l <"$GH_LOG" | tr -d '[:space:]')"
body=""
prev=""
for arg in "$@"; do
  [ "$prev" = "--body-file" ] && body="$arg"
  prev="$arg"
done
[ -n "$body" ] && [ -r "$body" ] && cp "$body" "$GH_BODIES/body.$seq"
case "${1:-} ${2:-}" in
  "issue list") printf '%s' "${GH_LIST_OUT:-}"; exit "${GH_LIST_RC:-0}" ;;
  "issue comment") exit "${GH_COMMENT_RC:-0}" ;;
  "issue create") printf '%s\n' "${GH_CREATE_OUT:-https://example.invalid/issues/1}"; exit "${GH_CREATE_RC:-0}" ;;
  *) echo "stub gh: unexpected call: $*" >&2; exit 64 ;;
esac
STUB
chmod +x "$GH"

GH_LOG="$TMP/gh.log"
GH_BODIES="$TMP/bodies"
: >"$GH_LOG"
export GH_LOG GH_BODIES
export PATH="$TMP/bin:$PATH"

# --- helpers ---------------------------------------------------------------
REPORT="$TMP/report.md"
VERDICT="$TMP/verdict.env"
CANARIES=(
  'hunter2-CANARY-1234'
  'AKIAIOSFODNN7EXAMPLE'
  'ghp_AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIII'
  'CANARYPRIVATEKEYBODY'
)

# `dir NAME` creates and prints a case directory; cast/text write into the last
# one printed (the `d=` global), which keeps each fixture one line per scanner.
dir() { local p="$TMP/$1"; mkdir -p "$p"; printf '%s' "$p"; }
cast() { printf '%s' "$1" >"$d/$2.exit"; }   # cast <exit-status> <scanner>
text() { printf '%s\n' "$1" >"$d/$2.txt"; }  # text <output> <scanner>

report() {
  rm -f "$REPORT" "$VERDICT"
  bash "$ROOT/scripts/security-sweep-report.sh" --dir "$1" --report "$REPORT" \
    --verdict "$VERDICT" --sha fixturecafe --run-url https://example.invalid/runs/1 >"$TMP/report.log"
}

verdict_is() {
  local got
  got="$(sweep_verdict_get "$VERDICT" "$1")"
  [ "$got" = "$2" ] || fail "verdict $1=$got, want $2 (verdict file below)\n$(cat "$VERDICT")"
}

enforce_rc() {
  local rc=0
  bash "$ROOT/scripts/security-sweep-enforce.sh" --verdict "$VERDICT" >"$TMP/enforce.log" 2>&1 || rc=$?
  printf '%s' "$rc"
}

publish_rc() { # publish_rc <report> <verdict>
  local rc=0
  GH_TOKEN=canary-env-token-value bash "$ROOT/scripts/security-sweep-publish.sh" \
    --report "$1" --verdict "$2" --repo acme/fixture --gh "$GH" >"$TMP/publish.log" 2>&1 || rc=$?
  printf '%s' "$rc"
}

# --- 1. all scanners clean -------------------------------------------------
d="$(dir clean)"
for s in $(sweep_scanners); do cast 0 "$s"; text "no findings" "$s"; done
report "$d"
verdict_is status clean
verdict_is findings 0
verdict_is scanner_failure 0
verdict_is scanner_gosec clean
[ "$(enforce_rc)" = 0 ] || fail "a clean sweep must enforce 0: $(cat "$TMP/enforce.log")"
grep -q 'Verdict: clean' "$REPORT" || fail "clean report lacks its verdict line"
ok "all scanners clean -> clean, enforce 0"

# --- 2. one scanner reports findings ---------------------------------------
d="$(dir one-finding)"
cast 0 govulncheck; text "no vulnerabilities found" govulncheck
cast 0 staticcheck; text "no problems" staticcheck
cast 1 gosec
  printf '%s\n' '[/src/y.go:459] - G115 (CWE-190): integer overflow conversion uint64 -> int64' '' \
  'Summary:' '  Gosec  : dev' '  Files  : 25' '  Issues : 3' >"$d/gosec.txt"
report "$d"
verdict_is status findings
verdict_is findings 1
verdict_is scanner_failure 0
verdict_is scanner_gosec findings
[ "$(enforce_rc)" = 1 ] || fail "a finding must enforce 1"
grep -q 'Verdict: findings' "$REPORT" || fail "findings report lacks its verdict line"
grep -q 'gosec | findings' "$REPORT" || fail "findings report does not name gosec"
grep -qE '\| failure \|' "$REPORT" && fail "a finding was classified as an execution failure"
ok "one scanner finding -> findings, enforce 1"

# --- 3. multiple scanners report findings ----------------------------------
d="$(dir many-findings)"
cast 3 govulncheck
printf '%s\n' 'Vulnerability #1: GO-2026-1111' '  More info: https://pkg.go.dev/vuln/GO-2026-1111' >"$d/govulncheck.txt"
cast 1 staticcheck; text 'internal/policy/engine.go:12:3: this value is never used (SA4006)' staticcheck
cast 0 gosec; text "no issues" gosec
report "$d"
verdict_is status findings
verdict_is findings 1
verdict_is scanner_govulncheck findings
verdict_is scanner_staticcheck findings
verdict_is scanner_gosec clean
[ "$(enforce_rc)" = 1 ] || fail "two findings must enforce 1"
grep -q 'govulncheck, staticcheck' "$REPORT" || fail "report does not name both finding scanners"
ok "multiple scanners with findings -> findings, both named"

# --- 4. scanner execution failures are not findings ------------------------
d="$(dir gosec-crash)"
cast 0 govulncheck; text "no vulnerabilities found" govulncheck
cast 0 staticcheck; text "no problems" staticcheck
cast 1 gosec
printf '%s\n' 'internal error: package "fmt" without types was imported from "command-line-arguments"' >"$d/gosec.txt"
report "$d"
verdict_is status failure
verdict_is findings 0
verdict_is scanner_failure 1
verdict_is scanner_gosec failure
[ "$(enforce_rc)" = 1 ] || fail "a scanner failure must enforce 1"
grep -q 'Verdict: scanner execution failure' "$REPORT" || fail "crash report lacks the failure verdict"
grep -q 'not a security finding' "$REPORT" || fail "crash report does not separate failure from findings"
ok "non-zero exit without findings -> failure, not findings"

d="$(dir no-status)"
for s in $(sweep_scanners); do text "no findings recorded at all" "$s"; done
report "$d"
verdict_is status failure
verdict_is scanner_failure 1
[ "$(enforce_rc)" = 1 ] || fail "an unrecorded exit status must enforce 1"
grep -q 'no exit status recorded' "$REPORT" || fail "report does not say the status was unrecorded"
ok "no exit status at all -> failure (never clean)"

d="$(dir bogus-status)"
for s in $(sweep_scanners); do cast 0 "$s"; text "ok" "$s"; done
cast abc gosec
report "$d"
verdict_is status failure
verdict_is scanner_gosec failure
ok "non-numeric exit status -> failure"

d="$(dir missing-scanner)"
for s in $(sweep_scanners); do cast 0 "$s"; text "ok" "$s"; done
cast 127 gosec; text "scanner 'gosec' not found on PATH" gosec
report "$d"
verdict_is status failure
grep -q 'could not be executed' "$REPORT" || fail "report does not flag an unrunnable scanner"
ok "exit 127 -> failure, reported as unrunnable"

# exit 0 with findings in the output is a finding, never a clean sweep
# (govulncheck's JSON mode exits 0 while reporting vulnerabilities).
d="$(dir exit0-findings)"
cast 0 govulncheck
printf '%s\n' 'Vulnerability #1: GO-2026-2222' >"$d/govulncheck.txt"
cast 0 staticcheck; text "no problems" staticcheck
cast 0 gosec; text "no issues" gosec
report "$d"
verdict_is status findings
verdict_is scanner_govulncheck findings
[ "$(enforce_rc)" = 1 ] || fail "findings with exit 0 must enforce 1"
ok "findings evidence wins over exit 0"

# --- 5. report generation failure -----------------------------------------
d="$(dir report-failure)"
for s in $(sweep_scanners); do cast 0 "$s"; text "ok" "$s"; done
printf 'not a directory\n' >"$TMP/blocker"
rc=0
bash "$ROOT/scripts/security-sweep-report.sh" --dir "$d" --report "$TMP/blocker/report.md" \
  --verdict "$TMP/blocker/verdict.env" >"$TMP/report-fail.log" 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "an unwritable report path must exit 1, got $rc"
grep -q 'cannot write the sweep report' "$TMP/report-fail.log" ||
  fail "report failure does not name the cause: $(cat "$TMP/report-fail.log")"
grep -q "$TMP/blocker/report.md" "$TMP/report-fail.log" || fail "report failure does not name the path"
[ -e "$TMP/blocker/report.md" ] && fail "a failed report left a file behind"
# and a missing verdict must fail closed rather than pass the gate
rc=0
bash "$ROOT/scripts/security-sweep-enforce.sh" --verdict "$TMP/blocker/verdict.env" >"$TMP/enforce-missing.log" 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "a missing verdict must enforce 1, got $rc"
grep -q 'did not report' "$TMP/enforce-missing.log" || fail "missing-verdict failure is not actionable"
ok "report generation failure exits 1 and the gate fails closed"

# --- 6/7. publishing: dedup, creation, and the failure paths ---------------
report "$TMP/one-finding" # a findings report + verdict to publish

: >"$GH_LOG"
rc="$(GH_LIST_OUT=42 publish_rc "$REPORT" "$VERDICT")"
[ "$rc" = 0 ] || fail "appending to an existing issue must exit 0, got $rc: $(cat "$TMP/publish.log")"
grep -q -- 'issue comment 42' "$GH_LOG" || fail "publish did not comment on the existing issue: $(cat "$GH_LOG")"
grep -q -- 'issue create' "$GH_LOG" && fail "publish opened a second issue while #42 was open"
grep -q 'appended the sweep report to issue #42' "$TMP/publish.log" || fail "publish did not report the append"
ok "existing deduplicated issue -> comment on it, never a second issue"

: >"$GH_LOG"
rc="$(GH_LIST_OUT= publish_rc "$REPORT" "$VERDICT")"
[ "$rc" = 0 ] || fail "opening the triage issue must exit 0, got $rc: $(cat "$TMP/publish.log")"
grep -q -- 'issue create' "$GH_LOG" || fail "publish did not create the triage issue: $(cat "$GH_LOG")"
grep -q -- '\[security-scan\] weekly security sweep reported findings' "$GH_LOG" ||
  fail "the created issue lost its dedup marker title"
ok "no existing issue -> create with the dedup marker title"

: >"$GH_LOG"
rc="$(GH_CREATE_RC=1 publish_rc "$REPORT" "$VERDICT")"
[ "$rc" = 1 ] || fail "a failed issue creation must exit 1, got $rc"
grep -q 'could not open the triage issue' "$TMP/publish.log" || fail "creation failure is not actionable"
[ -s "$REPORT" ] || fail "the report was destroyed by a publish failure"
ok "issue creation failure -> exit 1, report preserved"

: >"$GH_LOG"
rc="$(GH_LIST_RC=1 publish_rc "$REPORT" "$VERDICT")"
[ "$rc" = 1 ] || fail "a failed dedup lookup must exit 1, got $rc"
grep -q -- 'issue create' "$GH_LOG" && fail "publish created an issue without completing the dedup lookup"
grep -q 'could not look up the existing' "$TMP/publish.log" || fail "lookup failure is not actionable"
ok "dedup lookup failure -> exit 1, no duplicate issue"

: >"$GH_LOG"
rc="$(GH_COMMENT_RC=1 GH_LIST_OUT=42 publish_rc "$REPORT" "$VERDICT")"
[ "$rc" = 1 ] || fail "a failed comment must exit 1, got $rc"
grep -q 'could not append the report to issue #42' "$TMP/publish.log" || fail "comment failure is not actionable"
ok "comment failure -> exit 1"

: >"$GH_LOG"
rc="$(publish_rc "$REPORT" "$TMP/blocker/verdict.env")"
[ "$rc" = 1 ] || fail "publishing without a verdict must exit 1, got $rc"
[ -s "$GH_LOG" ] && fail "publishing without a verdict called gh: $(cat "$GH_LOG")"
ok "no verdict -> refuse to publish, no gh call"

: >"$GH_LOG"
rc="$(publish_rc "$TMP/blocker/report.md" "$VERDICT")"
[ "$rc" = 1 ] || fail "publishing an unreadable report must exit 1, got $rc"
[ -s "$GH_LOG" ] && fail "publishing an unreadable report called gh: $(cat "$GH_LOG")"
ok "unreadable report -> refuse to publish, no gh call"

report "$TMP/clean"   # a clean verdict
: >"$GH_LOG"
rc="$(publish_rc "$REPORT" "$VERDICT")"
[ "$rc" = 0 ] || fail "a clean verdict must publish nothing and exit 0, got $rc"
[ -s "$GH_LOG" ] && fail "a clean verdict called gh: $(cat "$GH_LOG")"
ok "clean verdict -> nothing published"

# --- 8. report privacy: allowlisted metadata, never raw scanner text ------
# The repository is public, so the issue body and the artifact are world
# readable and the scanner's own output must not travel with them. The fixture
# is a gosec G101 finding (the one that carries a credential literal) plus a
# staticcheck diagnostic and a govulncheck vulnerability.
d="$(dir canaries)"
cast 1 gosec
{
  echo '[/src/config.go:31] - G101 (CWE-798): Potential hardcoded credentials'
  echo '   31: 	password := "hunter2-CANARY-1234"'
  echo '   32: 	awsID = "AKIAIOSFODNN7EXAMPLE"'
  echo '   33: 	token: ghp_AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIII'
  echo '-----BEGIN PRIVATE KEY-----'
  echo 'CANARYPRIVATEKEYBODY'
  echo '-----END PRIVATE KEY-----'
  echo ''
  echo '[/src/y.go:459] - G115 (CWE-190): integer overflow conversion'
  echo ''
  echo 'Summary:'
  echo '  Gosec  : dev'
  echo '  Files  : 25'
  echo '  Lines  : 9210'
  echo '  Nosec  : 35'
  echo '  Issues : 2'
} >"$d/gosec.txt"
cast 1 staticcheck
printf '%s\n' 'internal/policy/engine.go:12:3: this value is never used (SA4006)' >"$d/staticcheck.txt"
cast 3 govulncheck
printf '%s\n' 'Vulnerability #1: GO-2026-1111' \
  '    A description that must not be published: hunter2-CANARY-1234' >"$d/govulncheck.txt"
report "$d"
verdict_is status findings

# The allowlisted metadata IS published: counts and identifiers only.
grep -q 'issues=2' "$REPORT" || fail "the report lost the gosec issue count: $(grep gosec "$REPORT")"
grep -q 'nosec=35' "$REPORT" || fail "the report lost the gosec suppressed count"
grep -q 'rules=G101,G115' "$REPORT" || fail "the report lost the gosec rule ids"
grep -q 'checks=SA4006' "$REPORT" || fail "the report lost the staticcheck id"
grep -q 'ids=GO-2026-1111' "$REPORT" || fail "the report lost the govulncheck id"

# No raw scanner text, no credential value, no code line reaches it.
for canary in "${CANARIES[@]}"; do
  grep -q -- "$canary" "$REPORT" && fail "the report leaked the credential value $canary"
done
for raw_line in 'password :=' 'Potential hardcoded credentials' 'A description that must not be published' \
  'this value is never used' 'integer overflow conversion' '-----BEGIN'; do
  grep -qF -- "$raw_line" "$REPORT" && fail "the report reproduced raw scanner text: $raw_line"
done
grep -q 'reproduced above by design' "$REPORT" || fail "the report does not state its no-raw-output contract"

# The published issue body is the same text: no raw output, no token.
: >"$GH_LOG"
rc="$(publish_rc "$REPORT" "$VERDICT")"
[ "$rc" = 0 ] || fail "publishing the privacy fixture must exit 0, got $rc"
mapfile -t bodies < <(ls "$TMP/bodies" 2>/dev/null)
[ "${#bodies[@]}" -ge 1 ] || fail "the stub gh recorded no published body"
for body in "${bodies[@]}"; do
  for canary in "${CANARIES[@]}"; do
    grep -q -- "$canary" "$TMP/bodies/$body" && fail "the published body leaked $canary"
  done
  grep -qF -- 'password :=' "$TMP/bodies/$body" && fail "the published body leaked a raw code line"
  grep -q 'canary-env-token-value' "$TMP/bodies/$body" && fail "the published body leaked the gh token"
done
grep -q 'canary-env-token-value' "$TMP/publish.log" && fail "publish logged the gh token"
ok "report and issue body carry allowlisted metadata only (no raw scanner text, no credential values)"

# A finding whose identifiers the allowlist cannot extract still reports what it
# could parse (the count), stays findings, and never claims ids it did not see.
d="$(dir partial-details)"
cast 1 gosec
printf '%s\n' 'a finding line with no rule identifier' \
  '' 'Summary:' '  Issues : 1' >"$d/gosec.txt"
cast 0 govulncheck; text "no vulnerabilities found" govulncheck
cast 0 staticcheck; text "no problems" staticcheck
report "$d"
verdict_is status findings
grep -qE 'gosec \| findings \| 1 \| issues=1 \|' "$REPORT" ||
  fail "the partial row is not the parsed count alone: $(grep gosec "$REPORT")"
grep -q 'rules=' "$REPORT" && fail "the report claimed rule ids it did not parse"
[ "$(enforce_rc)" = 1 ] || fail "a partial-details finding must still enforce 1"
ok "partial finding details -> count only, still findings"

# --- 9. missing vs empty scanner output ----------------------------------
d="$(dir empty-output)"
for s in $(sweep_scanners); do cast 0 "$s"; : >"$d/$s.txt"; done
report "$d"
verdict_is status clean
[ "$(enforce_rc)" = 0 ] || fail "legitimately empty output with exit 0 must stay clean"
ok "empty output with exit 0 -> clean (gosec -quiet and staticcheck are silent)"

d="$(dir missing-output)"
for s in $(sweep_scanners); do cast 0 "$s"; done
text "no findings" gosec
text "no problems" staticcheck
report "$d"
verdict_is status failure
verdict_is scanner_govulncheck failure
grep -q '| govulncheck | failure |' "$REPORT" || fail "a lost output file was not reported as a failure"
[ "$(enforce_rc)" = 1 ] || fail "a lost output file must enforce 1"
ok "missing output file with exit 0 -> failure (a lost result is never clean)"

# --- structural: the workflow must keep this shape -------------------------
python3 - "$ROOT/.github/workflows/security-weekly.yml" "$ROOT" <<'PY' || exit 1
import re
import sys

import yaml

path, root = sys.argv[1], sys.argv[2]
raw = open(path, encoding="utf-8").read()
wf = yaml.safe_load(raw)


def bad(msg):
    print("FAIL: security-weekly.yml: %s" % msg, file=sys.stderr)
    sys.exit(1)


def steps(job):
    return wf["jobs"][job].get("steps", [])


# Scanners the library accounts for, and the workflow must run.
sys.path.insert(0, root)
expect = {"govulncheck", "staticcheck", "gosec"}
for name in sorted(expect):
    if not re.search(r"\b%s\b" % name, raw):
        bad("no longer runs the scanner %s" % name)
for name in sorted({"security-sweep-report.sh", "security-sweep-publish.sh", "security-sweep-enforce.sh"}):
    if name not in raw:
        bad("no longer calls scripts/%s" % name)

# S-003 (same rule the repo-wide guard applies): no runner-side interpolation
# in a `run:` body.
for job, step in ((j, s) for j in wf["jobs"] for s in steps(j)):
    body = step.get("run", "")
    m = re.search(r"\$\{\{\s*(github|inputs)\.", body)
    if m:
        bad("job %r step %r interpolates %s into run:" % (job, step.get("name"), m.group(0)))

# Privacy: the scanning step must not print scanner output (these logs are as
# readable as the repository), and only the report directory may be uploaded.
scan_step = next(s for s in steps("scan") if s.get("name", "").startswith("Run the scanners"))
body = scan_step.get("run", "")
for leak in ("tail", "cat ", "head ", "tee "):
    if leak in body:
        bad("the scanner step pipes scanner output into the log (%r)" % leak.strip())
uploads = [s for s in steps("scan") if s.get("uses", "").startswith("actions/upload-artifact@")]
if not uploads:
    bad("the scanning job no longer uploads the report")
upload_path = str(uploads[0].get("with", {}).get("path", ""))
if "sweep-report" not in upload_path:
    bad("the upload path is not the report directory: %r" % upload_path)
if "sweep-results" in upload_path:
    bad("raw scanner results are being uploaded: %r" % upload_path)

# Pins: every action by full SHA with the version in a comment.
for ref in re.findall(r"uses:\s*(\S+)\s*(#.*)?", raw):
    uses, comment = ref[0], ref[1] or ""
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", uses):
        bad("action %s is not pinned to a full SHA" % uses)
    if not re.search(r"#\s*v[0-9]", comment):
        bad("action %s carries no version comment" % uses)

# Least privilege: read-only baseline, and issues:write only on the job that
# publishes the triage issue.
perms = wf.get("permissions")
if perms != {"contents": "read"}:
    bad("workflow permissions are %r, want exactly {contents: read}" % (perms,))
scan = wf["jobs"].get("scan", {})
if "write" in yaml.safe_dump(scan.get("permissions", {})):
    bad("the scanning job must not hold a write permission")
publish_job = wf["jobs"].get("report", {})
want = {"contents": "read", "issues": "write"}
if publish_job.get("permissions") != want:
    bad("the report job permissions are %r, want exactly %r" % (publish_job.get("permissions"), want))

# Every step that consumes the sweep results must run even when a scanner or
# the report step has already failed, and must run whether or not the scanning
# job succeeded.
always = ("Build the report", "Upload the sweep report", "Download the sweep report",
          "Publish the triage issue", "Enforce the sweep verdict")
found = set()
for job, step in ((j, s) for j in wf["jobs"] for s in steps(j)):
    if step.get("name") in always:
        found.add(step["name"])
        if str(step.get("if", "")).strip() != "always()":
            bad("job %r step %r must declare if: always()" % (job, step["name"]))
missing = set(always) - found
if missing:
    bad("missing steps: %s" % ", ".join(sorted(missing)))
if str(publish_job.get("if", "")).strip() != "always()":
    bad("the report job must run even when the scanning job fails (if: always())")

# The report job must consume the artifact the scanning job produced.
if not any(s.get("uses", "").startswith("actions/download-artifact@") for s in steps("report")):
    bad("the report job no longer downloads the report artifact")
if not any(s.get("uses", "").startswith("actions/upload-artifact@") for s in steps("scan")):
    bad("the scanning job no longer uploads the report artifact")
PY
ok "workflow stays pinned, least-privileged and always-reporting"

echo SECURITY-SWEEP-TEST-PASS
