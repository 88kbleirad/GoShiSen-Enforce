#!/usr/bin/env bash
# harness-verdict-writer-test.sh — the lab harness's verdict writer, executed.
#
# The v0.2.10 publish audit named the harness's verdict writer as an untested
# gap: scripts/openwrt-upgrade-e2e.sh needs a QEMU/nftables lab, so its last
# block (the only writer of the step-10 verdict) was never run by CI. The block
# is delimited by explicit markers and executed here against a controlled
# environment and the real scripts/release-verdict.sh, so each refusal is a
# behavioural check instead of a grep. What stays lab-only: the counted `ck;`
# assertions themselves and the CHECKS_TOTAL they accumulate.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HARNESS="$ROOT/scripts/openwrt-upgrade-e2e.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

grep -q 'release-verdict writer (begin' "$HARNESS" || fail "the writer begin marker is gone from $HARNESS"
grep -q 'release-verdict writer (end' "$HARNESS" || fail "the writer end marker is gone from $HARNESS"
sed -n '/# --- release-verdict writer (begin/,/# --- release-verdict writer (end/p' "$HARNESS" > "$TMP/writer.sh"
[ -s "$TMP/writer.sh" ] || fail "the extracted writer block is empty"
[ "$(grep -c 'release-verdict.sh" write' "$TMP/writer.sh")" = 1 ] || fail "the extracted block does not call release-verdict.sh write exactly once"
[ "$(grep -c 'release-verdict.sh" write' "$HARNESS")" = 1 ] || fail "the harness calls release-verdict.sh write outside the marked block"

# The block expects these names from the harness; the driver supplies them.
DRIVE="$TMP/drive.sh"
cat > "$DRIVE" <<'DRIVE'
set -uo pipefail
ROOT="$HARNESS_ROOT"
note() { echo "note: $*"; }
CHECKS_TOTAL="${CT:-36}"
CHECKS_PASSED=0
PROBE_TOTAL="${PT:-60}"
PROBE_PASS="${PP:-0}"
ALLOW_UNTRUSTED="${AU:-0}"
PAYLOAD_CROSSCHECK="${PC:-done}"
NEW_APK="$FIXTURE_APK"
NEW_APK_SHA="${ORIGINAL_APK_SHA:-$(sha256sum "$NEW_APK" | awk '{print $1}')}"
STARTED="$FIXTURE_STARTED"
# shellcheck disable=SC1090
. "$BLOCK"
DRIVE

# A real fixture: the writer hashes the apk and the evidence SHA256SUMS.
mkdir -p "$TMP/apk" "$TMP/ev"
printf 'signed apk bytes\n' > "$TMP/apk/goshisen-9.9.9-r1.apk"
# apk_created is the file's mtime; recorded_at must be strictly later.
touch -d @$(( $(date +%s) - 60 )) "$TMP/apk/goshisen-9.9.9-r1.apk"
APK_SHA="$(sha256sum "$TMP/apk/goshisen-9.9.9-r1.apk" | awk '{print $1}')"
printf '%s  goshisen-9.9.9-r1.apk\n' "$APK_SHA" > "$TMP/ev/SHA256SUMS"

writer() { # writer <env...> — runs the extracted block with the fixture paths
  env BLOCK="$TMP/writer.sh" HARNESS_ROOT="$ROOT" \
      FIXTURE_APK="$TMP/apk/goshisen-9.9.9-r1.apk" FIXTURE_STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$@" \
      bash "$DRIVE" >"$TMP/out" 2>&1
}

# --- 1. all checks passed, trusted anchor, evidence present -> verdict written.
verdict="$TMP/ev/step10-verdict.txt"
rm -f "$verdict"
writer RELEASE_VERDICT_FILE="$verdict" RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" \
  || { cat "$TMP/out" >&2; fail "the writer reported failure on a complete trusted run"; }
[ -f "$verdict" ] || { cat "$TMP/out" >&2; fail "no verdict file was written"; }
grep -qx 'signature_mode=trusted-anchor' "$verdict" || fail "signature_mode is not trusted-anchor"
grep -qx 'checks_passed=36' "$verdict" || fail "checks_passed is not the counted total"
grep -qx "apk_sha256=$APK_SHA" "$verdict" || fail "the verdict does not record the apk hash"
bash "$ROOT/scripts/release-verdict.sh" check --file "$verdict" --tag v9.9.9 \
  --apk "$TMP/apk/goshisen-9.9.9-r1.apk" --harness "$HARNESS" --evidence-sums "$TMP/ev/SHA256SUMS" \
  >/dev/null 2>"$TMP/check.err" || { cat "$TMP/check.err" >&2; fail "the written verdict does not pass release-verdict.sh check"; }

# --- 2. every refusal writes nothing and leaves the harness exit status 0.
refuse() { # refuse <label> <env...>
  local label="$1"; shift
  rm -f "$verdict"
  writer RELEASE_VERDICT_FILE="$verdict" "$@" || { cat "$TMP/out" >&2; fail "$label: the writer returned non-zero"; }
  [ ! -f "$verdict" ] || fail "$label: a verdict was written"
  grep -q 'WARN:' "$TMP/out" || { cat "$TMP/out" >&2; fail "$label: no WARN was reported"; }
}
refuse "no RELEASE_VERDICT_TAG"     RELEASE_VERDICT_TAG="" RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS"
refuse "--allow-untrusted run"      RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" AU=1
refuse "zero counted checks"        RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" CT=0
refuse "a leaked probe"             RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" PP=1
refuse "missing evidence SHA256SUMS" RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/missing.txt"
refuse "changed signed apk" RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" ORIGINAL_APK_SHA="$(printf '%064d' 0)"

# --- 2b. the cross-check did not run: a verdict is written, but the gate must
# refuse it (payload_crosscheck=skipped is not `done`).
rm -f "$verdict"
writer RELEASE_VERDICT_FILE="$verdict" RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" PC=skipped \
  || { cat "$TMP/out" >&2; fail "the skipped-cross-check run failed"; }
[ -f "$verdict" ] || { cat "$TMP/out" >&2; fail "no verdict was written for the skipped cross-check"; }
grep -qx 'payload_crosscheck=skipped' "$verdict" || fail "payload_crosscheck is not skipped"
if bash "$ROOT/scripts/release-verdict.sh" check --file "$verdict" --tag v9.9.9 \
     --apk "$TMP/apk/goshisen-9.9.9-r1.apk" --harness "$HARNESS" --evidence-sums "$TMP/ev/SHA256SUMS" \
     >/dev/null 2>"$TMP/check.err"; then
  cat "$TMP/check.err" >&2; fail "check accepted a verdict whose payload cross-check was skipped"
fi
grep -q 'payload_crosscheck' "$TMP/check.err" || { cat "$TMP/check.err" >&2; fail "the refusal does not name payload_crosscheck"; }

# --- 3. no opt-in at all: the block must not run and nothing is written.
rm -f "$verdict"
writer RELEASE_VERDICT_TAG=v9.9.9 RELEASE_VERDICT_SUMS="$TMP/ev/SHA256SUMS" || fail "the no-opt-in run failed"
[ ! -f "$verdict" ] || fail "the no-opt-in run wrote a verdict"

# Execute the payload cross-check against the same www/new.apk layout used by
# the harness. The extractor fixture refuses any other input path.
sed -n '/^# The new apk.s payload daemon hash/,/^p100=/p' "$HARNESS" | sed '$d' > "$TMP/payload.sh"
mkdir -p "$TMP/payload-work/www"
printf 'payload fixture\n' > "$TMP/payload-work/www/new.apk"
cat > "$TMP/apk-tool" <<'APK'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" = 3 ] && [ "$1" = extract ] && [ "$2" = --allow-untrusted ]
[ "$3" = "$WORK/www/new.apk" ]
mkdir -p usr/sbin
cp "$3" usr/sbin/goshisen
APK
chmod +x "$TMP/apk-tool"
cat > "$TMP/payload-drive.sh" <<'PAYLOAD'
set -euo pipefail
ck() { CHECKS=$((CHECKS + 1)); }
fail() { echo "$*" >&2; exit 1; }
note() { :; }
CHECKS=0
source "$BLOCK"
[ "$PAYLOAD_CROSSCHECK" = "$EXPECTED" ]
if [ "$EXPECTED" = done ]; then [ "$CHECKS" = 1 ]; else [ "$CHECKS" = 0 ]; fi
PAYLOAD
payload_sha=$(sha256sum "$TMP/payload-work/www/new.apk" | awk '{print $1}')
payload() {
    env WORK="$TMP/payload-work" BLOCK="$TMP/payload.sh" APK_TOOL="$1" NEW_EXE="$2" EXPECTED="$3" bash "$TMP/payload-drive.sh"
}
payload "$TMP/apk-tool" "$payload_sha" done || fail "matching payload did not complete the cross-check"
if payload "$TMP/apk-tool" "$(printf '%064d' 0)" done > "$TMP/payload.err" 2>&1; then
    fail "mismatched running daemon was accepted"
fi
grep -q 'running binary sha' "$TMP/payload.err" || fail "mismatch failed for the wrong reason"
payload "$TMP/missing-apk-tool" "$payload_sha" skipped || fail "missing extractor did not record skipped"
printf '#!/usr/bin/env bash\nexit 1\n' > "$TMP/failing-apk-tool"
chmod +x "$TMP/failing-apk-tool"
payload "$TMP/failing-apk-tool" "$payload_sha" skipped || fail "failed extraction did not record skipped"

# A timed-out/killed probe producer must not turn a partial trace into PASS.
sed -n '/^# --- upgrade probe verdict (begin)/,/^# --- upgrade probe verdict (end)/p' "$HARNESS" > "$TMP/probes.sh"
cat > "$TMP/probes-drive.sh" <<'PROBES'
set -euo pipefail
ck() { :; }
note() { :; }
fail() { echo "$*" >&2; exit 1; }
count_probe_results() { awk -F'\t' -v r="$2" '$3==r{n++} END{print n+0}' "$WORK/$1.probes"; }
source "$BLOCK"
PROBES
probe_case() {
    local count="$1" result="$2" want="$3" rc=0
    : > "$TMP/upgrade.probes"
    for ((i=1; i<=count; i++)); do printf '%s\t0\t%s\n' "$i" "$result" >> "$TMP/upgrade.probes"; done
    env WORK="$TMP" UPGRADE_PROBES=60 BLOCK="$TMP/probes.sh" bash "$TMP/probes-drive.sh" > "$TMP/probes.out" 2>&1 || rc=$?
    [ "$rc" = "$want" ] || { cat "$TMP/probes.out" >&2; fail "probe case $count/$result returned $rc, want $want"; }
}
probe_case 60 BLOCKED 0
probe_case 0 BLOCKED 1
probe_case 59 BLOCKED 1
probe_case 61 BLOCKED 1
probe_case 60 UNKNOWN 1
probe_case 60 PASS 1
for sequence in duplicate reversed; do
    awk -v mode="$sequence" 'BEGIN {for (i=1;i<=60;i++) printf "%d\t0\tBLOCKED\n", mode=="duplicate" ? 1 : 61-i}' > "$TMP/upgrade.probes"
    if env WORK="$TMP" UPGRADE_PROBES=60 BLOCK="$TMP/probes.sh" bash "$TMP/probes-drive.sh" > "$TMP/probes.out" 2>&1; then fail "$sequence probe sequence accepted"; fi
done

# Exercise the guest-download digest and running-inode guards without a VM.
awk '/^ck; vm "sha256sum \/tmp\/new.apk"/ {print; getline; print}' "$HARNESS" > "$TMP/guest-hash.sh"
cat > "$TMP/guest-drive.sh" <<'GUEST'
set -euo pipefail
ck() { :; }
fail() { echo "$*" >&2; exit 1; }
vm() { printf '%s  /tmp/new.apk\n' "$GUEST_SHA"; }
source "$BLOCK"
GUEST
env NEW_APK_SHA="$APK_SHA" GUEST_SHA="$APK_SHA" BLOCK="$TMP/guest-hash.sh" bash "$TMP/guest-drive.sh" || fail "matching guest apk rejected"
if env NEW_APK_SHA="$APK_SHA" GUEST_SHA="$(printf '%064d' 0)" BLOCK="$TMP/guest-hash.sh" bash "$TMP/guest-drive.sh" > "$TMP/guest.out" 2>&1; then fail "wrong guest apk accepted"; fi
grep -F 'ck; [[ "$NEW_LINK"' "$HARNESS" > "$TMP/inode.sh"
for link in /usr/sbin/goshisen '/usr/sbin/goshisen (deleted)'; do
    rc=0
    env NEW_LINK="$link" BLOCK="$TMP/inode.sh" bash -c 'ck() { :; }; fail() { exit 1; }; source "$BLOCK"' || rc=$?
    case "$link" in *deleted*) [ "$rc" -ne 0 ] || fail "deleted executable inode accepted";; *) [ "$rc" -eq 0 ] || fail "current executable inode rejected";; esac
done

# Startup cleanup is installed before any server or guest operation.
awk '/^stop_pid\(\)/ {on=1} on {print} /^# VM must fetch/ {exit}' "$HARNESS" > "$TMP/startup.sh"
cat > "$TMP/startup-drive.sh" <<'STARTUP'
set -euo pipefail
ck() { :; }; fail() { exit 19; }
nohup() { exec /bin/sleep 60; }
sleep() { :; }
source "$BLOCK"
cat "$WORK/serve.pid" > "$CHILD"
exit 19
STARTUP
mkdir -p "$TMP/startup-work/www"
rc=0
env WORK="$TMP/startup-work" SERVE_PORT=12345 BLOCK="$TMP/startup.sh" CHILD="$TMP/child" bash "$TMP/startup-drive.sh" || rc=$?
[ "$rc" = 19 ] || fail "cleanup swallowed startup failure"
[ ! -d "$TMP/startup-work" ] || fail "startup work directory leaked"
if kill -0 "$(cat "$TMP/child")" 2>/dev/null; then fail "startup child leaked"; fi


# Execute running-daemon identity assertions against controlled VM replies.
awk '/^NEW_PID=\$\(daemon_pid\)/ {on=1} on {print} /^# The new apk.s payload/ {exit}' "$HARNESS" > "$TMP/identity.sh"
cat > "$TMP/identity-drive.sh" <<'IDENTITY'
set -euo pipefail
ck() { :; }; note() { :; }; fail() { exit 1; }
daemon_pid() { printf '%s' "$PID"; }
exe_sha() { printf '%s' "$EXE"; }
exe_link() { printf '%s' "$LINK"; }
vm() { case "$1" in sha256sum*) printf '%s  /usr/sbin/goshisen\n' "$DISK";; *) printf '%s\n' "$VERSION";; esac; }
source "$BLOCK"
IDENTITY
good=$(printf '%064d' 1); old=$(printf '%064d' 2)
for defect in valid no-pid old-pid no-exe both-empty deleted disk old-exe version; do
    pid=2; exe="$good"; disk="$good"; link=/usr/sbin/goshisen; version=9.9.9
    case "$defect" in no-pid) pid=;; old-pid) pid=1;; no-exe) exe=;; both-empty) exe=; disk=;; deleted) link='goshisen (deleted)';; disk) disk="$old";; old-exe) exe="$old"; disk="$old";; version) version=wrong;; esac
    rc=0
    env PID="$pid" EXE="$exe" DISK="$disk" LINK="$link" VERSION="$version" OLD_PID=1 OLD_EXE="$old" NEW_VERSION_BARE=9.9.9 BLOCK="$TMP/identity.sh" bash "$TMP/identity-drive.sh" || rc=$?
    if [ "$defect" = valid ]; then [ "$rc" = 0 ] || fail "valid daemon identity refused"; else [ "$rc" != 0 ] || fail "bad daemon identity accepted: $defect"; fi
done


# Each VM assertion executes with controlled replies. These are guard tests,
# not evidence that a real guest enforced packets or emitted these replies.
guard_case() {
    local label="$1" good_env="$2" bad_env="$3" expected_good="${4:-0}"
    awk -v label="$label" '
      /^[[:space:]]*ck;/ {statement=$0; while ($0 ~ /\\$/ && getline) statement=statement "\n" $0; if (index(statement,label)) {print statement; exit}}
    ' "$HARNESS" > "$TMP/assertion.sh"
    printf ':\n' >> "$TMP/assertion.sh"
    for outcome in good bad; do
        override="$good_env"; [ "$outcome" = good ] || override="$bad_env"
        rc=0
        env BLOCK="$TMP/assertion.sh" OLD_VER=9.8.7 NEW_VER=9.9.9-r1 NEW_VERSION_BARE=9.9.9 OLD_PID=1 NEW_PID=2 OLD_EXE=old NEW_EXE=new NEW_DISK=new NEW_LINK=/usr/sbin/goshisen p100=1 p101=1 MARKER=proof i=1 SRV_IP=127.0.0.1 SRV_PORT=1 file="$TMP/apk/goshisen-9.9.9-r1.apk" pid=1 "$override" bash "$TMP/assertion-drive.sh" > "$TMP/assertion.out" 2>&1 || rc=$?
        if [ "$outcome" = good ]; then [ "$rc" = "$expected_good" ] || { cat "$TMP/assertion.out" >&2; fail "valid $label rejected"; };
        else [ "$rc" != 0 ] || fail "invalid $label accepted"; fi
    done
}
cat > "$TMP/assertion-drive.sh" <<'ASSERTION'
export SERVE_PORT=1
set -euo pipefail
ck() { :; }; note() { :; }; fail() { exit 1; }
vm() { printf '%s\n' "${REPLY:-}"; }
probe_deny() { printf '%s\n' "${PROBE:-}"; }
source "$BLOCK"
ASSERTION
guard_case 'cannot parse version from old apk' OLD_VER=9.8.7 OLD_VER=
guard_case 'cannot parse version from new apk' NEW_VER=9.9.9 NEW_VER=
guard_case 'policy file missing' "file=$TMP/apk/goshisen-9.9.9-r1.apk" "file=$TMP/nonexistent"
guard_case 'no goshisen daemon process' pid=1 pid=
guard_case 'anchor install failed' REPLY=goshisen-apk.pub.pem REPLY=wrong
guard_case 'old apk signature verify failed' REPLY=OK REPLY=UNTRUSTED
guard_case 'old apk install failed' REPLY=APKRC=0 REPLY=APKRC=1
guard_case 'installed version is not' REPLY=9.8.7 REPLY=wrong
guard_case 'daemon start command failed' REPLY=STARTED REPLY=wrong
guard_case 'queue 100 not bound after start' p100=1 p100=0
guard_case 'queue 101 not bound after start' p101=1 p101=0
guard_case 'no running daemon after start' OLD_PID=1 OLD_PID=
guard_case 'marker server not reachable' REPLY=proof REPLY=wrong
guard_case 'baseline deny probe' PROBE=BLOCKED PROBE=PASS
guard_case 'baseline allow probe' PROBE=PASS PROBE=BLOCKED
guard_case 'apk add --no-network --allow-untrusted /tmp/new.apk' REPLY=APKRC=0 REPLY=APKRC=1
guard_case 'apk add --no-network /tmp/new.apk' REPLY=APKRC=0 REPLY=APKRC=1
guard_case 'post-upgrade errored' UP_OUT=normal 'UP_OUT=already exists'
guard_case 'VM cannot fetch files' 'REPLY=123 /tmp/new.apk' REPLY=wrong
guard_case 'new apk install output missing' UP_OUT=goshisen-9.9.9-r1 UP_OUT=wrong
guard_case 'post-upgrade script did not run' UP_OUT=post-upgrade UP_OUT=wrong
guard_case 'queue 100 not bound after upgrade' p100=1 p100=0
guard_case 'queue 101 not bound after upgrade' p101=1 p101=0
guard_case 'post-upgrade allow probe' PROBE=PASS PROBE=BLOCKED
guard_case 'post-upgrade deny probe' PROBE=BLOCKED PROBE=PASS


# A single leaked request among otherwise blocked rows must still fail.
awk 'BEGIN {for(i=1;i<=60;i++) printf "%d\t0\t%s\n", i, i==30 ? "PASS" : "BLOCKED"}' > "$TMP/upgrade.probes"
if env WORK="$TMP" UPGRADE_PROBES=60 BLOCK="$TMP/probes.sh" bash "$TMP/probes-drive.sh" > "$TMP/probes.out" 2>&1; then fail "one leaked probe accepted"; fi

# Real loopback bind collisions: a foreign listener must survive and neither
# startup path may claim success. No guest, sudo, or network access is needed.
python3 - "$HARNESS" "$TMP" <<'SERVERS'
import os, pathlib, socket, subprocess, sys
source = pathlib.Path(sys.argv[1]).read_text()
base = pathlib.Path(sys.argv[2])
cleanup = source[source.index('stop_pid() {'):source.index('# VM must fetch')]
marker = source[source.index('start_server() {'):source.index('# 3. Baseline:')]
for kind in ('file', 'marker'):
    work = base / ('collision-' + kind)
    (work / 'www').mkdir(parents=True)
    with socket.socket() as foreign:
        foreign.bind(('127.0.0.1', 0))
        foreign.listen()
        port = foreign.getsockname()[1]
        prelude = 'set -euo pipefail\nck() { :; }; fail() { exit 19; }; vm() { echo proof; };\n'
        if kind == 'file':
            block = cleanup
        else:
            block = cleanup[:cleanup.index('nohup python3')] + marker + '\nstart_server\n'
        result = subprocess.run(['bash', '-c', prelude + block], env={**os.environ, 'WORK':str(work), 'SERVE_PORT':str(port), 'SRV_PORT':str(port), 'SRV_HOST':'127.0.0.1', 'SRV_IP':'127.0.0.1', 'MARKER':'proof'}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        assert result.returncode == 19, (kind, result.returncode, result.stderr)
        with socket.create_connection(('127.0.0.1', port), timeout=1):
            peer, _ = foreign.accept()
            peer.close()
        assert not work.exists(), (kind, 'cleanup did not run')
SERVERS

echo "HARNESS-VERDICT-WRITER-TEST-PASS"