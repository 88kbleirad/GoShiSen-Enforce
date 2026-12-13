#!/usr/bin/env bash
# scripts/soak-layer4.sh — Phase 4 runtime-reliability soak harness (S0/S1).
#
# Drives the lab (scripts/lab.sh) with real IPv4/IPv6 TCP+UDP traffic through the
# daemon, cycling normal and saturated load, high-cardinality connection churn
# (one `log: true` rule, so the audit gate is exercised), periodic SIGHUP policy
# reloads and bursts of concurrent API reads, while sampling the daemon's
# process and metric state into a JSONL time series.
#
# Runner-grade only: per §6 of docs/design/performance-phase3-layer-d.md a shared
# runner's resource numbers are relative to that runner, never performance
# evidence for a deployment.
#
# Usage:
#   sudo -E bash scripts/soak-layer4.sh --duration-minutes 15 --out DIR [--label TEXT]
#
# Exit status: 0 = the soak ran to completion with every control passing and
#              readiness never false; 1 = a control failed or a security invariant
#              broke (the run is still archived); 2 = usage/setup error.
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
    --bin) DAEMON_BIN=${2:-}; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ -n "$OUT" ] || die "--out is required"
case "$DURATION_MIN" in ''|*[!0-9]*) die "--duration-minutes must be a positive integer" ;; esac
[ "$DURATION_MIN" -ge 1 ] || die "--duration-minutes must be >= 1"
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
  local backend
  backend=$(printf '%s\n' "$metrics" | awk '/^goshisen_backend_errors_total\{/{s+=$2} END{print s+0}')
  local stats_avail stats_err
  # -1 marks "this build does not export the gauge" (a pre-F2 daemon), which is
  # deliberately distinct from 0 ("the watcher is not collecting").
  stats_avail=$(printf '%s\n' "$metrics" | awk -v p='goshisen_queue_stats_available ' 'index($0, p) == 1 {print $2; found=1; exit} END{if(!found) print -1}')
  stats_err=$(printf '%s\n' "$metrics" | awk '/^goshisen_queue_stats_read_errors_total\{/{s+=$2} END{print s+0}')
  qrows=$(ns "$NS_FW" cat /proc/net/netfilter/nfnetlink_queue 2>/dev/null | awk 'NF>=7 {n++} END{print n+0}')
  qrows=${qrows:-0}
  ready=$(ns "$NS_FW" "$PROBE" httpget tcp 127.0.0.1 "$API_PORT" /readyz 2>/dev/null | head -1 | awk '{print $2}')
  [ -n "$ready" ] || ready=0
  store_bytes=$(du -sb "$store" 2>/dev/null | awk '{print $1}')
  store_bytes=${store_bytes:-0}
  printf '{"ts":"%s","pid":%s,"rss_kib":%s,"fds":%s,"cpu_jiffies":%s,"verdicts":%s,"accepted":%s,"dropped":%s,"overflow_kernel":%s,"overflow_user":%s,"backend_errors":%s,"stats_available":%s,"stats_read_errors":%s,"queue_rows":%s,"ready":%s,"store_bytes":%s}\n' \
    "$ts" "${pid:-0}" "${rss:-0}" "${fds:-0}" "${cpu:-0}" "${verdicts:-0}" "${accepted:-0}" "${dropped:-0}" \
    "${overflow_k:-0}" "${overflow_u:-0}" "${backend:-0}" "${stats_avail:-0}" "${stats_err:-0}" "${qrows:-0}" "${ready:-0}" \
    "${store_bytes:-0}" >>"$outfile"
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

# --------------------------------------------------------------- workload ---

window_stable() { # stable TCP+UDP v4+v6 for $1 seconds, bounded
  local secs=$1
  ns "$NS_C" timeout "$secs" iperf3 -c "$S4" -4 -t "$secs" -p "$PORT_MEASURE" -J --logfile "$OUT/w-tcp4.json" >/dev/null 2>&1 || true
  ns "$NS_C" timeout "$secs" iperf3 -c "$S4" -6 -t "$secs" -p "$PORT_MEASURE" -J --logfile "$OUT/w-tcp6.json" >/dev/null 2>&1 || true
  ns "$NS_C" timeout "$secs" iperf3 -c "$S4" -4 -u -b 100M -l 512 -t "$secs" -p "$PORT_MEASURE" -w 2M -J --logfile "$OUT/w-udp4.json" >/dev/null 2>&1 || true
  ns "$NS_C" timeout "$secs" iperf3 -c "$S6" -6 -u -b 100M -l 512 -t "$secs" -p "$PORT_MEASURE" -w 2M -J --logfile "$OUT/w-udp6.json" >/dev/null 2>&1 || true
}

window_saturated() { # saturated UDP + denied-port flood for $1 seconds
  local secs=$1
  ns "$NS_C" timeout "$secs" iperf3 -c "$S4" -4 -u -b 1000M -l 64 -t "$secs" -p "$PORT_MEASURE" -w 2M -J --logfile "$OUT/w-sat4.json" >/dev/null 2>&1 || true
  ns "$NS_C" timeout "$secs" "$PROBE" flood udp "$S4" "$PORT_DENY" 20000 >/dev/null 2>&1 || true
}

window_churn() { # high-cardinality accepted flows through the log:true rule
  local secs=$1 i=0
  local deadline=$((SECONDS + secs))
  while [ $SECONDS -lt $deadline ]; do
    ns "$NS_C" timeout 3 "$PROBE" connect-echo tcp "$S4" "$PORT_CHURN" >/dev/null 2>&1 || true
    i=$((i + 1))
    [ $((i % 50)) -eq 0 ] && printf '%s\n' "$i" >"$OUT/churn.count"
  done
  printf '%s\n' "$i" >"$OUT/churn.count"
}

window_api() { # bursts of concurrent API reads plus one policy reload
  local i before after
  local reads=()
  for i in $(seq 1 20); do
    ns "$NS_FW" "$PROBE" httpget tcp 127.0.0.1 "$API_PORT" /healthz >/dev/null 2>&1 &
    reads+=("$!")
    ns "$NS_FW" "$PROBE" httpget tcp 127.0.0.1 "$API_PORT" /readyz >/dev/null 2>&1 &
    reads+=("$!")
  done
  wait ${reads[@]+"${reads[@]}"} 2>/dev/null || true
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
  return 1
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
: >"$OUT/timeseries.jsonl"
: >"$OUT/controls.jsonl"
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
sampler_start "$DAEMON_PID" "$STORE" "$OUT/timeseries.jsonl"

START=$(date +%s)
WINDOW=60
while [ $(( $(date +%s) - START )) -lt "$DURATION_S" ]; do
  phase=$(( ( $(date +%s) - START ) / WINDOW % 4 ))
  case "$phase" in
    0) log "window: stable";      window_stable 15 ;;
    1) log "window: saturated";   window_saturated 15 ;;
    2) log "window: churn";       window_churn 12 ;;
    3) log "window: api+reload";  window_api || true ;; # a missed reload is counted in RELOAD_FAILURES, not fatal
  esac
  ctl_result "window-$phase" || CONTROL_FAILURES=$((CONTROL_FAILURES + 1))
  # Readiness must never be false while the queue is bound.
  if [ "$(ns "$NS_FW" "$PROBE" httpget tcp 127.0.0.1 "$API_PORT" /readyz 2>/dev/null | awk '{print $2}')" != "200" ]; then
    READY_FALSE=$((READY_FALSE + 1))
  fi
  sleep 5
done

kill "$SAMPLER_PID" 2>/dev/null || true
wait "$SAMPLER_PID" 2>/dev/null || true
SAMPLER_PID=""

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
  echo "churn_connections: $(cat "$OUT/churn.count" 2>/dev/null || echo 0)"
  echo "runner_grade: relative to this host only; not production evidence"
} >"$OUT/manifest.txt"

python3 "$ROOT/scripts/soak-layer4-summarize.py" "$OUT" || true

log "soak done: out=$OUT control_failures=$CONTROL_FAILURES readiness_false=$READY_FALSE"
[ "$CONTROL_FAILURES" = 0 ] && [ "$READY_FALSE" = 0 ] && [ "$RELOAD_FAILURES" = 0 ] || exit 1
exit 0
