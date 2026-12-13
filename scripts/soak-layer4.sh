#!/usr/bin/env bash
# scripts/soak-layer4.sh — Phase 4 runtime-reliability soak harness (S0/S1).
#
# Drives the lab (scripts/lab.sh) with real IPv4/IPv6 TCP+UDP traffic through the
# daemon, cycling normal and saturated load, high-cardinality connection churn
# (one `log: true` rule, so the audit gate is exercised), periodic SIGHUP policy
# reloads and bursts of concurrent API reads, while sampling the daemon's
# process and metric state into a JSONL time series and recording what every
# traffic generator actually moved (workload.jsonl); nothing about a generator
# is inferred, and one that produces nothing fails the run.
#
# Runner-grade only: per §6 of docs/design/performance-phase3-layer-d.md a shared
# runner's resource numbers are relative to that runner, never performance
# evidence for a deployment.
#
# Usage:
#   sudo -E bash scripts/soak-layer4.sh --duration-minutes 15 --out DIR [--label TEXT]
#        [--idle-tail-minutes N]   (default 5; 0 disables the idle tail)
#
# Exit status: 0 = the soak ran to completion with every control passing, every
#              traffic generator producing traffic, and readiness never false;
#              1 = a control failed, a traffic generator produced nothing, a
#              phase never ran, the sampler or the daemon restarted, readiness
#              dropped, or the sample count fell below the completeness bound
#              (the run is still archived and the failing part is named in
#              summary.txt/manifest.txt); 2 = usage/setup error.
#
# Touches only: the lab namespaces gsh_{fw,client,server}, their veth pairs, the
# nftables table inside gsh_fw, and --out.
set -euo pipefail

PROG=soak-layer4
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=""
DURATION_MIN=15
LABEL=""
SAMPLE_SECONDS=10
IDLE_TAIL_MIN=5    # minutes of no load after the run: separates a leak from a heap watermark
DAEMON_BIN=""
PORT_CTL=8080     # allowed control listener
PORT_CHURN=8081   # allow + log: true (high cardinality audit)
PORT_MEASURE=9001 # iperf3 UDP/TCP measurement port
PORT_DENY=9999    # denied-port control listener

log() { printf '%s %s\n' "[$(date -u +%H:%M:%S)]" "$*" >&2; }
die() { printf '%s: error: %s\n' "$PROG" "$*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --duration-minutes) DURATION_MIN=${2:-}; shift 2 ;;
    --out) OUT=${2:-}; shift 2 ;;
    --label) LABEL=${2:-}; shift 2 ;;
    --sample-seconds) SAMPLE_SECONDS=${2:-}; shift 2 ;;
    --idle-tail-minutes) IDLE_TAIL_MIN=${2:-}; shift 2 ;;
    --bin) DAEMON_BIN=${2:-}; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ -n "$OUT" ] || die "--out is required"
case "$DURATION_MIN" in ''|*[!0-9]*) die "--duration-minutes must be a positive integer" ;; esac
[ "$DURATION_MIN" -ge 1 ] || die "--duration-minutes must be >= 1"
# The completeness gate divides the elapsed span by the cadence, so an invalid
# value must fail before a whole soak has run, not after it.
case "$SAMPLE_SECONDS" in ''|*[!0-9]*) die "--sample-seconds must be a positive integer" ;; esac
[ "$SAMPLE_SECONDS" -ge 1 ] || die "--sample-seconds must be >= 1"
case "$IDLE_TAIL_MIN" in ''|*[!0-9]*) die "--idle-tail-minutes must be a non-negative integer" ;; esac
[ "$(id -u)" = 0 ] || die "must run as root (CAP_NET_ADMIN)"
for t in ip nft iperf3 curl python3; do command -v "$t" >/dev/null || die "required tool missing: $t"; done

OUT=$(mkdir -p "$OUT" && cd "$OUT" && pwd)
NS_FW=gsh_fw
NS_C=gsh_client
NS_S=gsh_server
# The lab's veth pairs (scripts/lab.sh): the firewall namespace holds the
# router-side ends, the client and server namespaces the far ends.
VETH_FW_C=gsh-fw0
VETH_FW_S=gsh-fw1
VETH_C=gsh-c0
VETH_S=gsh-s0
S4=10.99.1.2
S6=fd00:99:1::2
API_PORT=8080
METRICS_PORT=9090
DURATION_S=$((DURATION_MIN * 60))

ns() { local netns=$1; shift; ip netns exec "$netns" "$@"; }
ns_bg() { local netns=$1; shift; ip netns exec "$netns" "$@" & }

# ---------------------------------------------------------------- policy ----

policy_write() { # $1 path
  cat >"$1" <<YAML
version: 1
default_action: DROP
rules:
  - id: soak-allow-http
    action: ACCEPT
    protocol: tcp
    src: 10.99.0.0/24
    dst: 10.99.1.0/24
    dst_port: $PORT_CTL
    state: [NEW]
  - id: soak-audit-churn
    action: ACCEPT
    protocol: tcp
    src: 10.99.0.0/24
    dst: 10.99.1.0/24
    dst_port: $PORT_CHURN
    state: [NEW]
    log: true
  # The measurement port carries both L4 protocols and both families (the
  # stable window runs iperf3 over tcp+udp and v4+v6); no state clause, so the
  # rules match NEW and ESTABLISHED alike, as in scripts/bench-layer-d.sh.
  - id: soak-allow-measure-udp4
    action: ACCEPT
    protocol: udp
    src: 10.99.0.0/24
    dst: 10.99.1.0/24
    dst_port: $PORT_MEASURE
  - id: soak-allow-measure-tcp4
    action: ACCEPT
    protocol: tcp
    src: 10.99.0.0/24
    dst: 10.99.1.0/24
    dst_port: $PORT_MEASURE
  - id: soak-allow-measure-udp6
    action: ACCEPT
    protocol: udp
    src: fd00:99::/64
    dst: fd00:99:1::/64
    dst_port: $PORT_MEASURE
  - id: soak-allow-measure-tcp6
    action: ACCEPT
    protocol: tcp
    src: fd00:99::/64
    dst: fd00:99:1::/64
    dst_port: $PORT_MEASURE
  - id: soak-allow-estab
    action: ACCEPT
    protocol: tcp
    state: [ESTABLISHED]
  - id: soak-allow-estab-udp
    action: ACCEPT
    protocol: udp
    state: [ESTABLISHED]
YAML
}

# ------------------------------------------------------------ processes ----

DAEMON_PID=""
SAMPLER_PID=""
SERVER_PIDS=()
LISTENER_PIDS=()
WSEQ=0             # window sequence; makes every per-window artifact unique
WORKLOAD_FAILURES=0
EMPTY_WINDOWS=0    # load windows that produced no generator record (completeness gate)
CUR_PHASE=0        # phase of the window being executed (recorded in every sample)
PHASES_DONE=""     # phases that actually ran, for the completeness gate
WINDOWS_FILE=""
IDLE_TAIL_STARTED=0

cleanup() {
  set +e
  [ -n "$SAMPLER_PID" ] && kill "$SAMPLER_PID" 2>/dev/null
  for p in ${LISTENER_PIDS[@]+"${LISTENER_PIDS[@]}"}; do kill "$p" 2>/dev/null; done
  for p in ${SERVER_PIDS[@]+"${SERVER_PIDS[@]}"}; do kill "$p" 2>/dev/null; done
  [ -n "$DAEMON_PID" ] && kill -INT "$DAEMON_PID" 2>/dev/null
  sleep 0.5
  bash "$ROOT/scripts/lab.sh" down >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

start_daemon() { # $1 policy file, $2 store dir
  ns_bg "$NS_FW" "$DAEMON_BIN" \
    --interface "$VETH_FW_S" \
    --policy-file "$1" \
    --policy-dir "$2" \
    --api-port "$API_PORT" \
    --metrics-port "$METRICS_PORT" \
    --log-level debug >>"$OUT/daemon.log" 2>&1
  DAEMON_PID=$!
  local deadline=$((SECONDS + 30))
  while [ $SECONDS -lt $deadline ]; do
    grep -q 'NFQUEUE bound' "$OUT/daemon.log" 2>/dev/null && return 0
    kill -0 "$DAEMON_PID" 2>/dev/null || break
    sleep 0.2
  done
  tail -20 "$OUT/daemon.log" >&2 || true
  return 1
}

start_iperf_servers() {
  ns_bg "$NS_S" iperf3 -s -p "$PORT_MEASURE" -4 >>"$OUT/iperf-server-f4.log" 2>&1
  SERVER_PIDS+=("$!")
  ns_bg "$NS_S" iperf3 -s -p "$PORT_MEASURE" -6 >>"$OUT/iperf-server-f6.log" 2>&1
  SERVER_PIDS+=("$!")
  sleep 0.5
}

start_listeners() {
  ns_bg "$NS_S" "$PROBE" listen-echo tcp "$PORT_CTL" >>"$OUT/listen-ctl.log" 2>&1
  LISTENER_PIDS+=("$!")
  ns_bg "$NS_S" "$PROBE" listen-echo tcp "$PORT_CHURN" >>"$OUT/listen-churn.log" 2>&1
  LISTENER_PIDS+=("$!")
  ns_bg "$NS_S" "$PROBE" listen-echo tcp "$PORT_DENY" >>"$OUT/listen-deny.log" 2>&1
  LISTENER_PIDS+=("$!")
  sleep 0.5
}

# ------------------------------------------------------------- sampling ----

# proc_sample emits one JSONL line per sample: process state, daemon metrics
# (as raw values), queue rows, readiness, store size and the control outcomes.
sample_once() {
  local pid=$1 store=$2 outfile=$3
  local ts rss fds cpu verdicts accepted dropped overflow_k overflow_u qrows ready store_bytes
  local goroutines heap_alloc heap_inuse heap_sys gc_cycles gc_pause_ms
  local backend_receive backend_send backend_parse backend_panic
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  rss=0; fds=0; cpu=0
  if kill -0 "$pid" 2>/dev/null; then
    rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo 0)
    fds=$(ls "/proc/$pid/fd" 2>/dev/null | wc -l)
    cpu=$(awk '{print $14 + $15}' "/proc/$pid/stat" 2>/dev/null || echo 0)
  fi
  local metrics
  metrics=$(ns "$NS_FW" curl -s --max-time 5 "http://127.0.0.1:$METRICS_PORT/metrics" 2>/dev/null || true)
  mval() { # $1 = full line prefix
    printf '%s\n' "$metrics" | awk -v p="$1" 'index($0, p) == 1 {print $2; found=1; exit} END{if(!found) print 0}'
  }
  verdicts=$(printf '%s\n' "$metrics" | awk '/^goshisen_packets_total\{/{s+=$2} END{print s+0}')
  accepted=$(printf '%s\n' "$metrics" | awk '/^goshisen_packets_total\{action="accept"/{s+=$2} END{print s+0}')
  dropped=$(printf '%s\n' "$metrics" | awk '/^goshisen_packets_total\{action="drop"/{s+=$2} END{print s+0}')
  overflow_k=$(mval 'goshisen_queue_overflow_total{cause="kernel_drop"} ')
  overflow_u=$(mval 'goshisen_queue_overflow_total{cause="user_drop"} ')
  local backend backend_kinds
  backend=$(printf '%s\n' "$metrics" | awk '/^goshisen_backend_errors_total\{/{s+=$2} END{print s+0}')
  # Per kind, so a send or parse error cannot hide inside the receive count.
  backend_kinds=$(printf '%s\n' "$metrics" | awk '/^goshisen_backend_errors_total\{/{
      k="receive";
      if (index($0, "kind=\"send\"")) k="send";
      else if (index($0, "kind=\"parse\"")) k="parse";
      else if (index($0, "kind=\"panic\"")) k="panic";
      v[k]+=$2 }
    END{printf "%d %d %d %d", v["receive"]+0, v["send"]+0, v["parse"]+0, v["panic"]+0}')
  read -r backend_receive backend_send backend_parse backend_panic <<<"${backend_kinds:-0 0 0 0}"
  local stats_avail stats_err
  # -1 marks "this build does not export the gauge" (a pre-F2 daemon), which is
  # deliberately distinct from 0 ("the watcher is not collecting").
  stats_avail=$(printf '%s\n' "$metrics" | awk -v p='goshisen_queue_stats_available ' 'index($0, p) == 1 {print $2; found=1; exit} END{if(!found) print -1}')
  stats_err=$(printf '%s\n' "$metrics" | awk '/^goshisen_queue_stats_read_errors_total\{/{s+=$2} END{print s+0}')
  # Go runtime health, from the daemon's own metrics: without it a rising RSS
  # cannot be told apart from a heap the runtime has simply not returned yet.
  # -1 is the documented sentinel for "this build does not export the series".
  local runtime_vals
  runtime_vals=$(printf '%s\n' "$metrics" | awk -v p1='goshisen_runtime_goroutines ' \
      -v p2='goshisen_runtime_heap_alloc_bytes ' -v p3='goshisen_runtime_heap_inuse_bytes ' \
      -v p4='goshisen_runtime_heap_sys_bytes ' -v p5='goshisen_runtime_gc_cycles_total{} ' \
      -v p6='goshisen_runtime_gc_pause_millis_total{} ' '{
      for (i = 1; i <= 6; i++) {
        p = (i == 1 ? p1 : i == 2 ? p2 : i == 3 ? p3 : i == 4 ? p4 : i == 5 ? p5 : p6);
        if (index($0, p) == 1) v[i] = $2;
      }
    }
    END{ for (i = 1; i <= 6; i++) printf "%s ", (i in v ? v[i] : -1) }')
  read -r goroutines heap_alloc heap_inuse heap_sys gc_cycles gc_pause_ms <<<"${runtime_vals:-1 1 1 1 1 1}"
  # NFQUEUE rows: the kernel's own view of the bound queues (an S0/S1 series the
  # runtime-sampling revision must not lose).
  qrows=$(ns "$NS_FW" cat /proc/net/netfilter/nfnetlink_queue 2>/dev/null | awk 'NF>=7 {n++} END{print n+0}')
  qrows=${qrows:-0}
  # The sampler runs in a background subshell forked before the load loop, so a
  # variable the parent changes later is invisible here (bash copies at fork).
  # The phase and the idle tail therefore come from the run-state file the parent
  # rewrites whenever they change; the defaults cover the first sample.
  local sample_phase sample_idle
  sample_phase=0
  sample_idle=0
  if [ -r "$OUT/run-state" ]; then
    read -r sample_phase sample_idle <"$OUT/run-state" || true
  fi
  sample_phase=${sample_phase:-0}
  sample_idle=${sample_idle:-0}
  ready=$(ns "$NS_FW" "$PROBE" httpget tcp 127.0.0.1 "$API_PORT" /readyz 2>/dev/null | head -1 | awk '{print $2}')
  [ -n "$ready" ] || ready=0
  store_bytes=$(du -sb "$store" 2>/dev/null | awk '{print $1}')
  store_bytes=${store_bytes:-0}
  printf '{"ts":"%s","phase":%s,"idle":%s,"pid":%s,"rss_kib":%s,"fds":%s,"cpu_jiffies":%s,"goroutines":%s,"heap_alloc_bytes":%s,"heap_inuse_bytes":%s,"heap_sys_bytes":%s,"gc_cycles":%s,"gc_pause_ms":%s,"verdicts":%s,"accepted":%s,"dropped":%s,"overflow_kernel":%s,"overflow_user":%s,"backend_errors":%s,"backend_receive":%s,"backend_send":%s,"backend_parse":%s,"backend_panic":%s,"stats_available":%s,"stats_read_errors":%s,"queue_rows":%s,"ready":%s,"store_bytes":%s}\n' \
    "$ts" "$sample_phase" "$sample_idle" "${pid:-0}" "${rss:-0}" "${fds:-0}" "${cpu:-0}" "${goroutines:-1}" "${heap_alloc:-1}" \
    "${heap_inuse:-1}" "${heap_sys:-1}" "${gc_cycles:-1}" "${gc_pause_ms:-1}" "${verdicts:-0}" "${accepted:-0}" "${dropped:-0}" \
    "${overflow_k:-0}" "${overflow_u:-0}" "${backend:-0}" "${backend_receive:-0}" "${backend_send:-0}" "${backend_parse:-0}" "${backend_panic:-0}" \
    "${stats_avail:-0}" "${stats_err:-0}" "${qrows:-0}" "${ready:-0}" "${store_bytes:-0}" >>"$outfile"
}

# write_run_state publishes the phase the parent is executing and whether the
# idle tail is running, for the sampler (a forked subshell cannot see the
# parent's later variable changes).
write_run_state() {
  printf '%s %s\n' "$CUR_PHASE" "$IDLE_TAIL_STARTED" >"$OUT/run-state"
}

# The sampler is best-effort telemetry: the controls decide the run's verdict,
# so a transient /proc or metrics read failure must skip one sample, never stop
# collection (hence `set +e` inside the subshell).
sampler_start() { # $1 pid, $2 store, $3 outfile
  ( set +e
    while :; do
      sample_once "$1" "$2" "$3"
      sleep "$SAMPLE_SECONDS"
    done ) &
  SAMPLER_PID=$!
}

# -------------------------------------------------------------- controls ----

ctl_result() { # $1 name -> appends a control line and returns 0 when it held
  local name=$1 pos=0 neg_rc=1 neg_t0 neg_t1 neg_ms
  ns "$NS_C" "$PROBE" connect-echo tcp "$S4" "$PORT_CTL" >/dev/null 2>&1 && pos=1
  # The denied port has a live listener: a refusal therefore measures the
  # daemon's DROP (a closed port would answer instantly).
  neg_t0=$(date +%s%N)
  if ns "$NS_C" "$PROBE" connect tcp "$S4" "$PORT_DENY" >/dev/null 2>&1; then neg_rc=0; fi
  neg_t1=$(date +%s%N)
  neg_ms=$(( (neg_t1 - neg_t0) / 1000000 ))
  printf '{"ts":"%s","control":"%s","allowed":%s,"denied_refused":%s,"denied_ms":%s}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$name" "$pos" "$neg_rc" "$neg_ms" >>"$OUT/controls.jsonl"
  [ "$pos" = 1 ] && [ "$neg_rc" = 1 ] && [ "$neg_ms" -ge 1000 ]
}

# ------------------------------------------------------------- generators ---

# Every traffic generator is accounted for: its exit status and what it actually
# moved are parsed out of iperf3's own JSON (and the probe's own report) into
# workload.jsonl, and a generator that produced nothing is counted in
# WORKLOAD_FAILURES. The window functions never return nonzero, so a failed
# generator can never abort the run through `set -e`; it fails the run only at
# the end, visibly, with its record in the evidence.

workload_record() { # window label rc sent recv seconds error failed unit
  local err
  err=$(printf '%s' "$6" | tr -d '"\\' | tr -s ' \t\n' '_' | cut -c1-120)
  printf '{"ts":"%s","window":%s,"label":"%s","unit":"%s","rc":%s,"sent":%s,"recv":%s,"seconds":%s,"error":"%s","failed":%s}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$WSEQ" "$1" "${8:-bytes}" "$2" "$3" "$4" "$5" "${err:--}" "$7" >>"$WORKLOAD_FILE"
}

# window_record appends the executed load profile: one row per window (phase,
# wall-clock boundaries, how many generator records it produced). This is the
# auditable "did the workload match the documented profile" record; the per-sample
# phase field exists for convenience, this file is the truth.
window_record() { # $1 phase (-1 = idle tail), $2 label, $3 start epoch, $4 start ts
  local end_epoch gens fails
  end_epoch=$(date +%s)
  gens=0
  fails=0
  if [ -s "$WORKLOAD_FILE" ]; then
    gens=$(awk -v w="$WSEQ" 'index($0, "\"window\":" w ",") > 0' "$WORKLOAD_FILE" | wc -l)
    fails=$(awk -v w="$WSEQ" 'index($0, "\"window\":" w ",") > 0 && /"failed":1/' "$WORKLOAD_FILE" | wc -l)
  fi
  printf '{"window":%s,"phase":%s,"label":"%s","start":"%s","end":"%s","seconds":%s,"generator_records":%s,"generator_failures":%s}\n' \
    "$WSEQ" "$1" "$2" "$4" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$((end_epoch - $3))" "$gens" "$fails" >>"$WINDOWS_FILE"
  if [ "$1" -ge 0 ] && [ "$gens" = 0 ]; then
    EMPTY_WINDOWS=$((EMPTY_WINDOWS + 1))
  fi
}

# iperf_summary prints "sent recv seconds error" for the last run in $1. The
# generator must finish on its own (iperf_run's timeout is seconds+10), otherwise
# the JSON is truncated and the server's report is lost.
iperf_summary() { # $1 logfile
  python3 - "$1" <<'PYEOF'
import json
import sys

try:
    txt = open(sys.argv[1]).read()
except OSError:
    print("0 0 0 missing-logfile")
    sys.exit(0)

objs, i = [], 0
while i < len(txt):
    while i < len(txt) and txt[i] in " \t\r\n":
        i += 1
    if i >= len(txt):
        break
    try:
        obj, i = dec = json.JSONDecoder().raw_decode(txt, i)
    except ValueError:
        break
    objs.append(obj)
if not objs:
    print("0 0 0 unparsable-logfile")
    sys.exit(0)

end = objs[-1].get("end") or {}
# iperf3 writes end.sum_sent/end.sum_received for TCP and additionally end.sum
# for UDP; reading only end.sum reports 0 bytes for every TCP run.
sent = end.get("sum_sent") or end.get("sum") or {}
recv = end.get("sum_received") or {}
error = str(objs[-1].get("error", "")).replace(" ", "_").replace('"', "") or "-"
print(f"{int(sent.get('bytes', 0))} {int(recv.get('bytes', 0))} {float(sent.get('seconds', 0)):.3f} {error}")
PYEOF
}

iperf_run() { # $1 label, $2 seconds, rest: iperf3 client args
  local label=$1 secs=$2 rc=0 sent recv dur err moved failed=0
  shift 2
  local log="$IPERF_DIR/w-$(printf '%03d' "$WSEQ")-$label.json"
  ns "$NS_C" timeout $((secs + 10)) iperf3 -J --logfile "$log" "$@" >/dev/null 2>&1 || rc=$?
  read -r sent recv dur err < <(iperf_summary "$log")
  moved=$(( ${sent:-0} + ${recv:-0} ))
  if [ "$rc" != 0 ] || [ "${err:-X}" != "-" ] || [ "$moved" -le 0 ]; then failed=1; fi
  workload_record "$label" "$rc" "${sent:-0}" "${recv:-0}" "${dur:-0}" "${err:-unknown}" "$failed" bytes
  [ "$failed" = 0 ] || WORKLOAD_FAILURES=$((WORKLOAD_FAILURES + 1))
}

# --------------------------------------------------------------- workload ---

window_stable() { # stable TCP+UDP v4+v6 for $1 seconds, bounded
  local secs=$1
  iperf_run tcp4 "$secs" -c "$S4" -4 -t "$secs" -p "$PORT_MEASURE"
  iperf_run tcp6 "$secs" -c "$S6" -6 -t "$secs" -p "$PORT_MEASURE"
  iperf_run udp4 "$secs" -c "$S4" -4 -u -b 100M -l 512 -t "$secs" -p "$PORT_MEASURE" -w 2M
  iperf_run udp6 "$secs" -c "$S6" -6 -u -b 100M -l 512 -t "$secs" -p "$PORT_MEASURE" -w 2M
}

window_saturated() { # saturated UDP + denied-port flood for $1 seconds
  local secs=$1 rc=0 sent=0 out failed=0
  iperf_run sat-udp4 "$secs" -c "$S4" -4 -u -b 1000M -l 64 -t "$secs" -p "$PORT_MEASURE" -w 2M
  out=$(ns "$NS_C" timeout $((secs + 10)) "$PROBE" flood udp "$S4" "$PORT_DENY" 20000 2>&1) || rc=$?
  sent=$(printf '%s\n' "$out" | awk '/^FLOODED/ {print $2}')
  if [ "$rc" != 0 ] || [ -z "$sent" ] || [ "$sent" -le 0 ]; then failed=1; fi
  workload_record flood-deny-udp "$rc" "${sent:-0}" 0 "$secs" "${out:-no-output}" "$failed" packets
  [ "$failed" = 0 ] || WORKLOAD_FAILURES=$((WORKLOAD_FAILURES + 1))
}

window_churn() { # high-cardinality accepted flows through the log:true rule
  local secs=$1 i=0 ok=0 refused=0 failed=0
  local deadline=$((SECONDS + secs))
  while [ $SECONDS -lt $deadline ]; do
    if ns "$NS_C" timeout 3 "$PROBE" connect-echo tcp "$S4" "$PORT_CHURN" >/dev/null 2>&1; then
      ok=$((ok + 1))
    else
      refused=$((refused + 1))
    fi
    i=$((i + 1))
    [ $((i % 50)) -eq 0 ] && printf '%s\n' "$i" >"$OUT/churn.count"
  done
  printf '%s\n' "$i" >"$OUT/churn.count"
  [ "$refused" = 0 ] || failed=1
  workload_record churn-connect-echo 0 "$i" "$ok" "$secs" "refused:$refused" "$failed" connections
  [ "$failed" = 0 ] || WORKLOAD_FAILURES=$((WORKLOAD_FAILURES + 1))
}

window_api() { # bursts of concurrent API reads plus one policy reload
  local i before after ok=0 failed=0
  local reads=()
  for i in $(seq 1 20); do
    ns "$NS_FW" "$PROBE" httpget tcp 127.0.0.1 "$API_PORT" /healthz >/dev/null 2>&1 &
    reads+=("$!")
    ns "$NS_FW" "$PROBE" httpget tcp 127.0.0.1 "$API_PORT" /readyz >/dev/null 2>&1 &
    reads+=("$!")
  done
  # Transport-level success only (the probe exits nonzero on a transport error);
  # the status code is asserted by the per-window readiness check in the loop.
  for p in ${reads[@]+"${reads[@]}"}; do wait "$p" 2>/dev/null && ok=$((ok + 1)); done
  [ "$ok" = "${#reads[@]}" ] || failed=1
  workload_record api-reads 0 "${#reads[@]}" "$ok" 0 "transport-failures:$(( ${#reads[@]} - ok ))" "$failed" requests
  [ "$failed" = 0 ] || WORKLOAD_FAILURES=$((WORKLOAD_FAILURES + 1))
  # SIGHUP is the documented file-reload pipeline: the same policy is compiled
  # and swapped, and enforcement must continue across it.
  before=$(grep -c 'policy reload requested' "$OUT/daemon.log" 2>/dev/null || true)
  before=${before:-0}
  kill -HUP "$DAEMON_PID" 2>/dev/null || true
  local deadline=$((SECONDS + 5))
  while [ $SECONDS -lt $deadline ]; do
    after=$(grep -c 'policy reload requested' "$OUT/daemon.log" 2>/dev/null || true)
    if [ "${after:-0}" -gt "$before" ]; then
      RELOADS=$((RELOADS + 1))
      return 0
    fi
    sleep 0.2
  done
  RELOAD_FAILURES=$((RELOAD_FAILURES + 1))
}

# ------------------------------------------------------------------- main ---

PROBE=""
if [ -x /tmp/soak-probe ]; then
  PROBE=/tmp/soak-probe
else
  ( cd "$ROOT" && go build -o /tmp/soak-probe ./tests/integration/probe ) || die "cannot build probe"
  PROBE=/tmp/soak-probe
fi

if [ -z "$DAEMON_BIN" ]; then
  DAEMON_BIN=/tmp/soak-goshisen
  ( cd "$ROOT" && go build -o "$DAEMON_BIN" ./cmd/goshisen ) || die "cannot build daemon"
fi
DAEMON_BIN=$(readlink -f "$DAEMON_BIN")

mkdir -p "$OUT"
WORKLOAD_FILE="$OUT/workload.jsonl"
WINDOWS_FILE="$OUT/windows.jsonl"
IPERF_DIR="$OUT/iperf"
mkdir -p "$IPERF_DIR"
: >"$OUT/timeseries.jsonl"
: >"$OUT/controls.jsonl"
: >"$OUT/workload.jsonl"
: >"$OUT/windows.jsonl"
: >"$OUT/daemon.log"

log "soak: ${DURATION_MIN}m out=$OUT label=${LABEL:-none}"
bash "$ROOT/scripts/lab.sh" up >"$OUT/lab-up.log" 2>&1 || die "lab up failed"

# scripts/lab.sh builds the IPv4 lab only; the soak also drives IPv6, so add
# the v6 addresses, forwarding and routes here (the topology of
# scripts/bench-layer-d.sh's topo_up). The daemon installs one queue per
# nfproto (internal/hook), so both families are policed once it is up.
ns "$NS_FW" ip -6 addr add fd00:99::1/64 dev "$VETH_FW_C"
ns "$NS_FW" ip -6 addr add fd00:99:1::1/64 dev "$VETH_FW_S"
ns "$NS_FW" sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
ns "$NS_C" ip -6 addr add fd00:99::2/64 dev "$VETH_C"
ns "$NS_C" ip -6 route add default via fd00:99::1
ns "$NS_S" ip -6 addr add "$S6/64" dev "$VETH_S"
ns "$NS_S" ip -6 route add default via fd00:99:1::1

POLICY_FILE="$OUT/policy.yaml"
policy_write "$POLICY_FILE"
STORE="$OUT/policy-store"
mkdir -p "$STORE"

start_iperf_servers
start_listeners
start_daemon "$POLICY_FILE" "$STORE" || die "daemon did not become ready"

# Remove the lab's own queueing fixture: in a deployment only the daemon's table
# filters, and the fixture would double-queue every packet.
ns "$NS_FW" nft delete table ip gsh_lab 2>/dev/null || true

CONTROL_FAILURES=0
READY_FALSE=0
RELOADS=0
RELOAD_FAILURES=0
ctl_result baseline || CONTROL_FAILURES=$((CONTROL_FAILURES + 1))
write_run_state
sampler_start "$DAEMON_PID" "$STORE" "$OUT/timeseries.jsonl"

START=$(date +%s)
LOAD_END=$((START + DURATION_S))
# Round-robin, not clock-bucketed: every cycle runs each of the four phases
# exactly once, so the executed profile matches the documented one for any
# duration (a window that overruns cannot skip or repeat its own phase).
PHASE=0
while [ "$(date +%s)" -lt "$LOAD_END" ]; do
  CUR_PHASE=$PHASE
  write_run_state
  WSEQ=$((WSEQ + 1))
  win_start=$(date +%s)
  win_started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  case "$PHASE" in
    0) log "window $WSEQ: stable";      window_label="stable";      window_stable 15 ;;
    1) log "window $WSEQ: saturated";   window_label="saturated";   window_saturated 15 ;;
    2) log "window $WSEQ: churn";       window_label="churn";       window_churn 12 ;;
    3) log "window $WSEQ: api+reload";  window_label="api+reload";  window_api ;;
  esac
  ctl_result "window-$CUR_PHASE" || CONTROL_FAILURES=$((CONTROL_FAILURES + 1))
  # Readiness must never be false while the queue is bound.
  if [ "$(ns "$NS_FW" "$PROBE" httpget tcp 127.0.0.1 "$API_PORT" /readyz 2>/dev/null | awk '{print $2}')" != "200" ]; then
    READY_FALSE=$((READY_FALSE + 1))
  fi
  window_record "$CUR_PHASE" "$window_label" "$win_start" "$win_started_at"
  PHASES_DONE="$PHASES_DONE $CUR_PHASE"
  PHASE=$(( (PHASE + 1) % 4 ))
  sleep 2
done

# Idle tail: the load stops, the daemon and the sampler keep running. Without
# it a slow retention trend cannot be told apart from a heap the runtime has not
# returned yet, which is exactly the open finding of the S0/S1 run.
if [ "$IDLE_TAIL_MIN" -gt 0 ]; then
  IDLE_TAIL_STARTED=1
  CUR_PHASE=-1
  write_run_state
  WSEQ=$((WSEQ + 1))
  win_start=$(date +%s)
  win_started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  log "idle tail: ${IDLE_TAIL_MIN}m with no workload"
  tail_end=$((win_start + IDLE_TAIL_MIN * 60))
  while [ "$(date +%s)" -lt "$tail_end" ]; do
    sleep 5
  done
  window_record -1 "idle" "$win_start" "$win_started_at"
  IDLE_TAIL_STARTED=0
  write_run_state
fi

kill "$SAMPLER_PID" 2>/dev/null || true
wait "$SAMPLER_PID" 2>/dev/null || true
SAMPLER_PID=""

# Completeness gates, computed BEFORE the manifest: the manifest records their
# outcome, and under `set -u` reading a variable before its first assignment
# aborts the whole run (which is what the first revision of this harness did).
# These gates are what keep "the run completed" from being a statement about the
# harness's intentions: the sample series must cover the elapsed time, every
# phase must have run, every load window must have produced at least one
# generator record, and the daemon must not have restarted (a restart would make
# the resource trend two processes, not one).
SPAN_S=$(( $(date +%s) - START ))
SAMPLES=$(wc -l <"$OUT/timeseries.jsonl")
EXPECTED_SAMPLES=$(( SPAN_S / SAMPLE_SECONDS ))
DAEMON_STARTS=$(grep -c 'goshisen starting' "$OUT/daemon.log" 2>/dev/null || true)
DAEMON_STARTS=${DAEMON_STARTS:-0}
MISSING_PHASES=""
for ph in 0 1 2 3; do
  case " $PHASES_DONE " in
    *" $ph "*) ;;
    *) MISSING_PHASES="$MISSING_PHASES $ph" ;;
  esac
done
GATE_FAILURES=0
[ "$SAMPLES" -ge $(( EXPECTED_SAMPLES * 9 / 10 )) ] || GATE_FAILURES=$((GATE_FAILURES + 1))
[ -z "$MISSING_PHASES" ] || GATE_FAILURES=$((GATE_FAILURES + 1))
[ "$EMPTY_WINDOWS" = 0 ] || GATE_FAILURES=$((GATE_FAILURES + 1))
[ "$DAEMON_STARTS" -le 1 ] || GATE_FAILURES=$((GATE_FAILURES + 1))

{
  echo "label: ${LABEL:-none}"
  echo "date: $(date -u -Is)"
  echo "duration_minutes: $DURATION_MIN"
  echo "sample_seconds: $SAMPLE_SECONDS"
  echo "host: $(uname -srm)"
  echo "kernel_release: $(uname -r)"
  echo "kernel_nfqueue: $(grep -c NETFILTER_NETLINK_QUEUE /boot/config-$(uname -r) 2>/dev/null || echo unknown)"
  echo "cpus: $(nproc)"
  echo "memory_kib: $(awk '/MemTotal/ {print $2}' /proc/meminfo)"
  echo "uid: $(id -u)"
  echo "git_head: $(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "daemon_sha256: $(sha256sum "$DAEMON_BIN" | awk '{print $1}')"
  echo "probe_sha256: $(sha256sum "$PROBE" | awk '{print $1}')"
  echo "control_failures: $CONTROL_FAILURES"
  echo "readiness_false_samples: $READY_FALSE"
  echo "policy_reloads: $RELOADS"
  echo "policy_reload_failures: $RELOAD_FAILURES"
  echo "churn_connections_last_window: $(cat "$OUT/churn.count" 2>/dev/null || echo 0)"
  echo "churn_connections_total: $(python3 - "$WORKLOAD_FILE" <<'PY'
import json, sys
total = 0
for line in open(sys.argv[1]):
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get("label") == "churn-connect-echo":
        total += int(row.get("sent") or 0)
print(total)
PY
)"
  echo "workload_records: $(wc -l <"$WORKLOAD_FILE" 2>/dev/null || echo 0)"
  echo "workload_failures: $WORKLOAD_FAILURES"
  echo "idle_tail_minutes: $IDLE_TAIL_MIN"
  echo "samples: $SAMPLES"
  echo "expected_samples: $EXPECTED_SAMPLES"
  echo "runtime_metrics_available_samples: $(awk -F'"goroutines":' 'NF>1 {split($2, a, ","); if (a[1] != -1) n++} END{print n+0}' "$OUT/timeseries.jsonl")"
  echo "windows: $(wc -l <"$WINDOWS_FILE" 2>/dev/null || echo 0)"
  echo "empty_windows: $EMPTY_WINDOWS"
  echo "daemon_starts: $DAEMON_STARTS"
  echo "phases_executed:$PHASES_DONE"
  echo "missing_phases:$MISSING_PHASES"
  echo "completeness_gate_failures: $GATE_FAILURES"
  echo "runner_grade: relative to this host only; not production evidence"
} >"$OUT/manifest.txt"

python3 "$ROOT/scripts/soak-layer4-summarize.py" "$OUT" || true

log "soak done: out=$OUT control_failures=$CONTROL_FAILURES readiness_false=$READY_FALSE reload_failures=$RELOAD_FAILURES workload_failures=$WORKLOAD_FAILURES gate_failures=$GATE_FAILURES"
[ "$CONTROL_FAILURES" = 0 ] && [ "$READY_FALSE" = 0 ] && [ "$RELOAD_FAILURES" = 0 ] && [ "$WORKLOAD_FAILURES" = 0 ] && [ "$GATE_FAILURES" = 0 ] || exit 1
exit 0
