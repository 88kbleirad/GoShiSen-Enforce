# shellcheck shell=bash
# scripts/lib/security-sweep.sh — shared logic for the weekly security sweep
# (.github/workflows/security-weekly.yml). This file is SOURCED, never
# executed: it defines functions, sets no shell options and exits nowhere.
#
# Why it exists: the sweep's earlier shape ran every scanner under
# `set -o pipefail` and let a scanner's non-zero exit fail its own step, so the
# `echo "…_exit=${PIPESTATUS[0]}"` line after the pipeline never ran, no exit
# code reached the report, and every later step (`if:` without `always()`) was
# skipped. All three scanners report findings with a non-zero exit, so a
# finding produced no report and no triage issue — only a red workflow
# (run 49443934835: gosec step `failure`, `Build the report` and
# `Report findings` `skipped`). The logic therefore lives here, with pinned
# regression fixtures in tests/ci/security-sweep-test.sh, and the workflow only
# collects results and applies the verdict.
#
# Scanner exit conventions (pins: .github/workflows/security-weekly.yml):
#   govulncheck v1.9.0  0 = no vulnerabilities, 3 = vulnerabilities reported,
#                       anything else = the scan itself failed
#   staticcheck v0.8.2  0 = clean, 1 = diagnostics reported, 2 = could not run
#   gosec v2.30.0       0 = clean, 1 = issues found AND/OR run failure — the
#                       exit code alone cannot separate those two
# so classification keys off the recorded output AND the exit code, with the
# output first: govulncheck's `-format json` mode exits 0 *with* findings, so
# an exit code alone would call a finding clean.
#   the output carries findings                -> findings
#   no findings and exit 0                     -> clean
#   no findings and exit != 0                  -> failure
#   no findings and no/invalid exit status     -> failure
# An unrecorded or non-numeric exit status, and a non-zero exit with no
# findings in the output, are both `failure` — never `clean`. Findings and
# execution failures are reported apart because they need different triage: a
# finding is triaged as a security finding, a failure is re-run first
# (tests/ci/security-sweep-test.sh pins both directions).

# sweep_scanners — the scanners the sweep always accounts for, in report order.
sweep_scanners() { printf '%s\n' govulncheck staticcheck gosec; }

sweep_fail() { echo "FAIL: $*" >&2; }

# sweep_list <words…> — comma-joined for prose ("a, b"). `"$*"` would join on
# the first character of IFS only, so the separator is built explicitly.
sweep_list() {
  local out="" word
  for word in "$@"; do
    out="${out:+$out, }$word"
  done
  echo "$out"
}

# sweep_exit_status <results-dir> <scanner>
# Prints the recorded exit status, or nothing when none was recorded.
sweep_exit_status() {
  local f="$1/$2.exit"
  [ -r "$f" ] || return 0
  tr -d '[:space:]' <"$f"
}

# sweep_output_has_findings <results-dir> <scanner>
# Returns 0 only when the recorded output carries a finding of that scanner.
sweep_output_has_findings() {
  local f="$1/$2.txt"
  [ -r "$f" ] || return 1
  case "$2" in
    govulncheck) grep -qE '^(Vulnerability #[0-9]+:|Found [0-9]+ vulnerabilit)' "$f" ;;
    staticcheck) grep -qE '^[^[:space:]].*\.go:[0-9]+:[0-9]+: ' "$f" ;;
    gosec)
      # gosec prints a `Issues : N` summary line on a completed run; the
      # `] - G115 (CWE-190)` form is the finding header itself.
      grep -qE '^[[:space:]]*Issues[[:space:]]*:[[:space:]]*[1-9][0-9]*[[:space:]]*$' "$f" ||
        grep -qE '\] - G[0-9]{3} \(CWE-[0-9]+\)' "$f"
      ;;
    *) return 1 ;;
  esac
}

# sweep_classify <results-dir> <scanner> — prints clean | findings | failure.
sweep_classify() {
  local rc
  rc="$(sweep_exit_status "$1" "$2")"
  if sweep_output_has_findings "$1" "$2"; then
    echo findings
    return 0
  fi
  case "$rc" in
    '') echo failure; return 0 ;;
    *[!0-9]*) echo failure; return 0 ;;
  esac
  if [ "$rc" -eq 0 ]; then
    echo clean
    return 0
  fi
  echo failure
}

# sweep_reason <results-dir> <scanner> <status> — one human line for the report.
sweep_reason() {
  local rc
  rc="$(sweep_exit_status "$1" "$2")"
  case "$3" in
    clean) echo "exit 0" ;;
    findings)
      if [ -z "$rc" ]; then
        echo "findings reported, no exit status recorded"
      else
        echo "exit ${rc}: findings reported"
      fi
      ;;
    failure)
      if [ -z "$rc" ]; then
        echo "no exit status recorded: treated as an execution failure"
      elif [ "$rc" = 126 ] || [ "$rc" = 127 ]; then
        echo "exit ${rc}: the scanner could not be executed"
      else
        echo "exit ${rc}: no findings in the output, so this is an execution failure"
      fi
      ;;
    *) echo "unrecognised status '$3'" ;;
  esac
}

# sweep_verdict_get <verdict-file> <key> — prints the first value, or nothing.
sweep_verdict_get() {
  [ -r "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | head -n1
}

# sweep_redact <in-file> <out-file>
# Masks credential-looking values in scanner output.
#
# Why: the report embeds verbatim scanner output, and a secret scanner's job is
# to print the code line it matched — gosec G101 findings carry the literal.
# A report is a durable artifact, an issue body and a log, so no scanner may
# put a matched credential value there. Assignment-shaped lines lose their
# value (over-masking is safe, under-masking is not); well-known provider token
# shapes and PEM bodies are masked whatever their context.
sweep_redact() {
  python3 - "$1" >"$2" <<'PY'
import re
import sys

ASSIGN = re.compile(
    r"(?i)(\b(?:pass(?:word|wd|phrase)?|secret|token|api[-_]?key|apikey"
    r"|credential|authorization|bearer|private[-_]?key)\b\s*[:=]{1,2}\s*)"
    r"[\"']?[^\s\"',]{8,}[\"']?"
)
SHAPES = [
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
MASK = "[redacted]"


def redact_line(line, in_pem):
    if in_pem:
        if "-----END" in line:
            return line, False
        return MASK, True
    for begin in SHAPES:
        if begin.search(line) and "BEGIN" in line:
            return line, True
    for shape in SHAPES:
        line = shape.sub(MASK, line)
    return ASSIGN.sub(r"\1" + MASK, line), False


def main(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError as exc:
        print("cannot read '%s': %s" % (path, exc), file=sys.stderr)
        return 1
    in_pem = False
    for line in lines:
        line, in_pem = redact_line(line, in_pem)
        print(line)
    return 0


sys.exit(main(sys.argv[1]))
PY
}

# sweep_build_report <results-dir> <report-file> <verdict-file> [sha] [run-url]
# Writes the markdown report and the machine-readable verdict. The verdict
# describes the sweep; it does not decide the workflow status — the caller
# applies it with sweep_enforce, so a report is always produced first.
# Returns non-zero only when the report or verdict could not be written.
sweep_build_report() {
  local dir="$1" report="$2" verdict="$3" sha="${4:-unknown}" url="${5:-}"
  local scanner overall rc findings="0" failure="0" report_tmp verdict_tmp redacted
  local -a finding_scanners=() failing_scanners=()

  for scanner in $(sweep_scanners); do
    case "$(sweep_classify "$dir" "$scanner")" in
      findings)
        findings=1
        finding_scanners+=("$scanner")
        ;;
      failure)
        failure=1
        failing_scanners+=("$scanner")
        ;;
    esac
  done

  if [ "$failure" = 1 ]; then
    overall=failure
  elif [ "$findings" = 1 ]; then
    overall=findings
  else
    overall=clean
  fi

  report_tmp="${report}.tmp.$$"
  verdict_tmp="${verdict}.tmp.$$"
  redacted="${report_tmp}.redacted"

  if ! mkdir -p "$(dirname "$report")" 2>/dev/null || ! : >"$report_tmp" 2>/dev/null; then
    sweep_fail "cannot write the sweep report to '$report' (create the parent directory and check permissions)"
    rm -f "$report_tmp"
    return 1
  fi
  if ! : >"$verdict_tmp" 2>/dev/null; then
    sweep_fail "cannot write the sweep verdict to '$verdict' (create the parent directory and check permissions)"
    rm -f "$report_tmp" "$verdict_tmp"
    return 1
  fi

  {
    echo "Weekly security sweep on \`${sha}\`${url:+ (run [${url}](${url}))}."
    echo
    case "$overall" in
      clean)
        echo "**Verdict: clean.** Every scanner completed with exit 0 and reported no findings."
        ;;
      findings)
        echo "**Verdict: findings.** Security findings reported by: $(sweep_list "${finding_scanners[@]}"). No scanner execution failures."
        ;;
      failure)
        echo "**Verdict: scanner execution failure.** Scanners that did not complete: $(sweep_list "${failing_scanners[@]}"). This is not a security finding: re-run the sweep before triage."
        if [ "$findings" = 1 ]; then
          echo "Scanners that did report security findings: $(sweep_list "${finding_scanners[@]}")."
        fi
        ;;
    esac
    echo
    echo "| Scanner | Result | Exit status | Detail |"
    echo "| --- | --- | --- | --- |"
    for scanner in $(sweep_scanners); do
      rc="$(sweep_exit_status "$dir" "$scanner")"
      printf '| %s | %s | %s | %s |\n' \
        "$scanner" "$(sweep_classify "$dir" "$scanner")" \
        "${rc:-not recorded}" "$(sweep_reason "$dir" "$scanner" "$(sweep_classify "$dir" "$scanner")")"
    done
    echo
    for scanner in $(sweep_scanners); do
      echo "<details><summary>${scanner} output (credential-redacted, last 80 lines)</summary>"
      echo
      echo '```text'
      if [ -r "$dir/$scanner.txt" ] && sweep_redact "$dir/$scanner.txt" "$redacted"; then
        tail -n 80 "$redacted"
      else
        echo "no output recorded for $scanner"
      fi
      echo '```'
      echo
      echo "</details>"
      echo
    done
  } >>"$report_tmp" || {
    sweep_fail "could not build the sweep report for '$report'"
    rm -f "$report_tmp" "$verdict_tmp" "$redacted"
    return 1
  }
  rm -f "$redacted"

  {
    printf 'status=%s\n' "$overall"
    printf 'findings=%s\n' "$findings"
    printf 'scanner_failure=%s\n' "$failure"
    printf 'sha=%s\n' "$sha"
    printf 'report=present\n'
    for scanner in $(sweep_scanners); do
      printf 'scanner_%s=%s\n' "$scanner" "$(sweep_classify "$dir" "$scanner")"
    done
  } >>"$verdict_tmp" || {
    sweep_fail "could not build the sweep verdict for '$verdict'"
    rm -f "$report_tmp" "$verdict_tmp"
    return 1
  }

  mv -f "$report_tmp" "$report" || { sweep_fail "could not move the report into place at '$report'"; rm -f "$report_tmp"; return 1; }
  mv -f "$verdict_tmp" "$verdict" || { sweep_fail "could not move the verdict into place at '$verdict'"; rm -f "$verdict_tmp"; return 1; }
  return 0
}

# sweep_publish_issue <report-file> <verdict-file> <repo> <marker> [gh-cmd]
# Publishes the report to the deduplicated `[security-scan]` issue: appends to
# the open issue carrying the marker, otherwise opens one. A clean verdict
# publishes nothing. Fails closed — a report it cannot read, a dedup lookup it
# cannot complete, or a failed `gh` call returns non-zero and never opens a
# second issue.
sweep_publish_issue() {
  local report="$1" verdict="$2" repo="$3" marker="$4" gh="${5:-gh}"
  local status number listed body title

  status="$(sweep_verdict_get "$verdict" status)"
  if [ -z "$status" ]; then
    sweep_fail "no verdict at '$verdict': refusing to publish a triage issue (fail closed)"
    return 1
  fi
  if [ "$status" = clean ]; then
    echo "OK: sweep verdict is clean; no triage issue needed"
    return 0
  fi
  if [ ! -s "$report" ]; then
    sweep_fail "no report at '$report': refusing to publish an empty triage issue"
    return 1
  fi
  if ! command -v "$gh" >/dev/null 2>&1; then
    sweep_fail "the GitHub CLI ('$gh') was not found"
    return 1
  fi

  if ! listed="$("$gh" issue list --repo "$repo" --state open \
    --search "in:title \"$marker\"" --json number --jq '.[0].number // empty' 2>&1)"; then
    sweep_fail "could not look up the existing '$marker' issue ('$gh issue list' failed): $listed"
    return 1
  fi
  number="$(printf '%s' "$listed" | tr -d '[:space:]')"

  body="$(mktemp)" || { sweep_fail "could not create a temporary body file"; return 1; }
  if [ -n "$number" ]; then
    {
      echo
      echo "---"
      echo
      cat "$report"
    } >"$body" || { sweep_fail "could not build the comment body"; rm -f "$body"; return 1; }
    if ! "$gh" issue comment "$number" --repo "$repo" --body-file "$body" >&2; then
      sweep_fail "could not append the report to issue #$number ('$gh issue comment' failed); the report is preserved as the run artifact"
      rm -f "$body"
      return 1
    fi
    rm -f "$body"
    echo "OK: appended the sweep report to issue #$number"
    return 0
  fi

  title="$marker weekly security sweep reported findings"
  {
    echo "The weekly security sweep reported a non-clean result. Advisory on pull requests (D2); blocking only in the release gates."
    echo
    cat "$report"
    echo
    echo "Close this issue when the result is triaged or fixed; the next sweep appends to the issue while it stays open."
  } >"$body" || { sweep_fail "could not build the issue body"; rm -f "$body"; return 1; }
  if ! "$gh" issue create --repo "$repo" --title "$title" --body-file "$body"; then
    sweep_fail "could not open the triage issue ('$gh issue create' failed); the report is preserved as the run artifact"
    rm -f "$body"
    return 1
  fi
  rm -f "$body"
  return 0
}

# sweep_enforce <verdict-file>
# Returns 0 only for a clean sweep. A verdict that is missing, unreadable or
# unrecognised fails closed: the sweep is a gate, so "no result" must never
# read as "no findings".
sweep_enforce() {
  local verdict="$1" status scanner state
  if [ ! -r "$verdict" ]; then
    sweep_fail "no sweep verdict at '$verdict': the sweep did not report (fail closed)"
    return 1
  fi
  status="$(sweep_verdict_get "$verdict" status)"
  case "$status" in
    clean)
      echo "OK: every scanner completed and reported no findings"
      return 0
      ;;
    findings)
      sweep_fail "the sweep reported security findings (status=findings)"
      ;;
    failure)
      sweep_fail "a scanner did not complete (status=failure): re-run the sweep before triage"
      ;;
    *)
      sweep_fail "unrecognised sweep verdict '${status:-<empty>}' in '$verdict'"
      return 1
      ;;
  esac
  for scanner in $(sweep_scanners); do
    state="$(sweep_verdict_get "$verdict" "scanner_$scanner")"
    if [ -n "$state" ] && [ "$state" != clean ]; then
      echo "  $scanner: $state" >&2
    fi
  done
  echo "  (the markdown report with per-scanner output is the run's artifact)" >&2
  return 1
}
