#!/usr/bin/env bash
# scripts/bench-layer-d.sh — Layer D (end-to-end NFQUEUE) measurement harness.
#
# Topology T1 (docs/design/performance-phase3-layer-d.md §2): three network
# namespaces connected by veth pairs, no NIC in the path.
#
#   gsh_client (10.99.0.2 / fd00:99::2) --veth-- gsh_fw --veth-- gsh_server
#                                                  |        (10.99.1.2 / fd00:99:1::2)
#                                   path under test: native | nft | v031 | main
#
# Load generator: iperf3. The repo probe is a control tool (positive/negative
# flows), not a load generator. Raw artifacts land under --out;
# scripts/bench-layer-d-reduce.py turns them into results.jsonl with medians,
# dispersion, the derived loss knee and equivalence calls.
#
# Usage:
#   sudo -E bash scripts/bench-layer-d.sh --path native|nft|v031|main --out DIR [options]
#
# Options:
#   --path P        forwarding path under test (required)
#   --bin PATH      daemon binary for paths v031|main
#   --out DIR       evidence output directory (required)
#   --reps N        repetitions per point (default 5)
#   --duration S    measured seconds per repetition (default 5)
#   --warmup S      seconds excluded from the iperf3 result (default 2)
#   --families L    comma list from 4,6 (default 4,6)
#   --protos L      comma list from tcp,udp (default tcp,udp)
#   --sizes L       comma list of payload bytes (default 64,512,1514)
#   --udp-rates L   absolute offered UDP rates in Mbit/s, core points
#                   (default 10,50,100,250,500,1000)
#   --sat-rates L   absolute offered UDP rates in Mbit/s, sat points
#                   (default 2000,4000)
#   --qlens L       queue lengths for qlen/sat points (default 256,1024,4096)
#   --points L      comma list from core,qlen,sat,ctl (default core,ctl)
#   --label TEXT    free-form label recorded in the manifest
#   --keep-going    continue after a failed point (default: abort)
#
# Exit status: 0 = every requested point ran and every control passed,
#              1 = a point or a control failed, 2 = usage.
# Touches only: namespaces gsh_{fw,client,server} + the veth pairs it creates,
# nftables tables inside gsh_fw, and --out.

set -euo pipefail

PROG=${0##*/}
ROOT=$(cd "$(dirname "$0")/.." && pwd)

PATHNAME=""
BIN=""
OUT=""
REPS=5
DURATION=5
WARMUP=2
FAMILIES="4,6"
PROTOS="tcp,udp"
SIZES="64,512,1514"
UDP_RATES="10,50,100,250,500,1000"
SAT_RATES="2000,4000"
QLENS="256,1024,4096"
POINTS="core,ctl"
LABEL=""
KEEP_GOING=0
PROBE=${PROBE:-/tmp/layerd-probe}

NS_FW=gsh_fw
NS_C=gsh_client
NS_S=gsh_server
VETH_FW_C=gsh-bd-fw0
VETH_C_FW=gsh-bd-c0
VETH_FW_S=gsh-bd-fw1
VETH_S_FW=gsh-bd-s0
IF_FW_S=gsh-bd-fw1 # server-facing veth inside gsh_fw (the daemon's --interface)

S4=10.99.1.2
S6=fd00:99:1::2
PORT4=9001
PORT6=9002
PORT_CTL=8080
PORT_DENY=9999
METRICS_PORT=9090

log() { printf '%s %s\n' "[$(date -u +%H:%M:%S)]" "$*" >&2; }
die() { printf '%s: error: %s\n' "$PROG" "$*" >&2; exit 2; }
usage() { sed -n '2,39p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --path) PATHNAME=${2:-}; shift 2 ;;
    --bin) BIN=${2:-}; shift 2 ;;
    --out) OUT=${2:-}; shift 2 ;;
    --reps) REPS=${2:-}; shift 2 ;;
    --duration) DURATION=${2:-}; shift 2 ;;
    --warmup) WARMUP=${2:-}; shift 2 ;;
    --families) FAMILIES=${2:-}; shift 2 ;;
    --protos) PROTOS=${2:-}; shift 2 ;;
    --sizes) SIZES=${2:-}; shift 2 ;;
    --udp-rates) UDP_RATES=${2:-}; shift 2 ;;
    --sat-rates) SAT_RATES=${2:-}; shift 2 ;;
    --qlens) QLENS=${2:-}; shift 2 ;;
    --points) POINTS=${2:-}; shift 2 ;;
    --label) LABEL=${2:-}; shift 2 ;;
    --keep-going) KEEP_GOING=1; shift ;;
    -h|--help) usage ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

[ -n "$PATHNAME" ] && [ -n "$OUT" ] || usage
case "$PATHNAME" in native|nft|v031|main) ;; *) die "--path must be native, nft, v031 or main" ;; esac
[ "$(id -u)" = 0 ] || die "must run as root (CAP_NET_ADMIN)"
for t in ip nft iperf3 curl python3 sha256sum; do command -v "$t" >/dev/null || die "required tool missing: $t"; done
if [ "$PATHNAME" = v031 ] || [ "$PATHNAME" = main ]; then
  [ -n "$BIN" ] || die "--bin is required for path $PATHNAME"
  [ -x "$BIN" ] || die "daemon binary not executable: $BIN"
  BIN=$(readlink -f "$BIN")
fi

OUT=$(mkdir -p "$OUT" && cd "$OUT" && pwd)
POINTS_TSV="$OUT/points.tsv"
[ -f "$POINTS_TSV" ] || printf 'point\tpath\tfamily\tproto\tpayload\tqlen\toffered_mbit\trep\tstatus\n' >"$POINTS_TSV"

HAS=()
IFS=, read -r -a HAS <<<"$POINTS"
has_point() { local p; for p in "${HAS[@]}"; do [ "$p" = "$1" ] && return 0; done; return 1; }
enforce_path() { [ "$PATHNAME" = v031 ] || [ "$PATHNAME" = main ]; }
path_enforces() { [ "$PATHNAME" = nft ] || enforce_path; }

mkdir -p "$OUT/meta" "$OUT/raw" "$OUT/controls"
if [ ! -x "$PROBE" ]; then
  ( cd "$ROOT" && go build -o "$PROBE" ./tests/integration/probe ) || die "cannot build probe"
fi

ns_run() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

# bounded(): run a shell function under a deadline. `timeout` needs an
# executable, so `timeout N some_function ...` dies with "No such file or
# directory", and `bash -c "$(declare -f some_function)"` loses the caller's
# variables (PROBE, NS_C, the ports) — both were used here and both silently
# produced zero-valued results. The watchdog takes the command and its children
# down.
bounded() { # $1 seconds, rest: command
  local secs=$1 pid rc=0 wd
  shift
  ( "$@" ) &
  pid=$!
  ( sleep "$secs"
    pkill -TERM -P "$pid" 2>/dev/null || true
    kill -TERM "$pid" 2>/dev/null || true
    sleep 2
    pkill -KILL -P "$pid" 2>/dev/null || true
    kill -KILL "$pid" 2>/dev/null || true ) &
  wd=$!
  wait "$pid" || rc=$?
  kill -TERM "$wd" 2>/dev/null || true
  wait "$wd" 2>/dev/null || true
  return "$rc"
}

proc_state() { awk '/^State:/{print $2}' "/proc/$1/status" 2>/dev/null || true; }
# SIGSTOP is asynchronous: the target enters the stopped state only when it
# returns to user space, so a single read right after kill(2) can still show
# "R" — and a flood sent in that window is drained by a live daemon.
proc_wait_state() { # $1 pid, $2 state, $3 seconds
  local pid=$1 want=$2 deadline=$((SECONDS + $3))
  while :; do
    [ "$(proc_state "$pid")" = "$want" ] && return 0
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 0.1
  done
}
proc_wait_running() { # $1 pid, $2 seconds — the daemon left the stopped state and is alive
  local pid=$1 deadline=$((SECONDS + $2)) st
  while :; do
    st=$(proc_state "$pid")
    [ -z "$st" ] && return 1
    [ "$st" != T ] && return 0
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 0.1
  done
}
phase_row() { # name qlen listener kd ud occ pos neg detail
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >>"$OUT/exhaust/exhaust.tsv"
}
qinstances() { if [ -f "$1" ]; then awk 'NF>=7 {n++} END {print n+0}' "$1" 2>/dev/null; else echo 0; fi; }
queue_rule() { # does a dumped ruleset carry the NFQUEUE rule?
  if grep -qE 'queue (to|num) [0-9]+' "$1" 2>/dev/null; then echo present; else echo absent; fi
}
queue_rule_packets() { # nft packet counter on the NFQUEUE rules of a dump
  awk '/queue (to|num) [0-9]+/ {for (i = 1; i <= NF; i++) if ($i == "packets") s += $(i + 1)} END {print s + 0}' \
    "$1" 2>/dev/null || true
}

# ------------------------------------------------------------------ topology --

topo_down() {
  for ns in "$NS_FW" "$NS_C" "$NS_S"; do ip netns del "$ns" 2>/dev/null || true; done
  for v in "$VETH_FW_C" "$VETH_FW_S"; do ip link del "$v" 2>/dev/null || true; done
}

topo_up() {
  topo_down
  ip netns add "$NS_FW"; ip netns add "$NS_C"; ip netns add "$NS_S"
  ip link add "$VETH_FW_C" type veth peer name "$VETH_C_FW"
  ip link add "$VETH_FW_S" type veth peer name "$VETH_S_FW"
  ip link set "$VETH_C_FW" netns "$NS_C"
  ip link set "$VETH_S_FW" netns "$NS_S"
  ip link set "$VETH_FW_C" netns "$NS_FW"
  ip link set "$VETH_FW_S" netns "$NS_FW"

  ns_run "$NS_FW" ip link set lo up
  ns_run "$NS_FW" ip link set "$VETH_FW_C" up
  ns_run "$NS_FW" ip link set "$VETH_FW_S" up
  ns_run "$NS_FW" ip addr add 10.99.0.1/24 dev "$VETH_FW_C"
  ns_run "$NS_FW" ip addr add 10.99.1.1/24 dev "$VETH_FW_S"
  ns_run "$NS_FW" ip -6 addr add fd00:99::1/64 dev "$VETH_FW_C"
  ns_run "$NS_FW" ip -6 addr add fd00:99:1::1/64 dev "$VETH_FW_S"
  ns_run "$NS_FW" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  ns_run "$NS_FW" sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'

  ns_run "$NS_C" ip link set lo up
  ns_run "$NS_C" ip link set "$VETH_C_FW" up
  ns_run "$NS_C" ip addr add 10.99.0.2/24 dev "$VETH_C_FW"
  ns_run "$NS_C" ip -6 addr add fd00:99::2/64 dev "$VETH_C_FW"
  ns_run "$NS_C" ip route add default via 10.99.0.1
  ns_run "$NS_C" ip -6 route add default via fd00:99::1

  ns_run "$NS_S" ip link set lo up
  ns_run "$NS_S" ip link set "$VETH_S_FW" up
  ns_run "$NS_S" ip addr add "$S4/24" dev "$VETH_S_FW"
  ns_run "$NS_S" ip -6 addr add "$S6/64" dev "$VETH_S_FW"
  ns_run "$NS_S" ip route add default via 10.99.1.1
  ns_run "$NS_S" ip -6 route add default via fd00:99:1::1
}

nft_clean() { ns_run "$NS_FW" nft delete table inet gsh_bench 2>/dev/null || true; }

# Equivalent-ruleset path: the same decisions as the benchmark policy, in
# nftables, without the queue. The trailing counter attributes policy drops.
nft_install_equivalent() {
  nft_clean
  ns_run "$NS_FW" nft -f - <<NFT
table inet gsh_bench {
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    meta nfproto ipv4 ip saddr 10.99.0.0/24 ip daddr 10.99.1.0/24 tcp dport { $PORT4, $PORT_CTL } accept
    meta nfproto ipv4 ip saddr 10.99.0.0/24 ip daddr 10.99.1.0/24 udp dport $PORT4 accept
    meta nfproto ipv6 ip6 saddr fd00:99::/64 ip6 daddr fd00:99:1::/64 tcp dport { $PORT6, $PORT_CTL } accept
    meta nfproto ipv6 ip6 saddr fd00:99::/64 ip6 daddr fd00:99:1::/64 udp dport $PORT6 accept
    counter comment "policy-drop"
  }
}
NFT
}

policy_write() {
  cat >"$1" <<YAML
version: 1
default_action: DROP
rules:
  - id: allow-bench-tcp4
    action: ACCEPT
    protocol: tcp
    src: 10.99.0.0/24
    dst: 10.99.1.0/24
    dst_port: $PORT4
  - id: allow-bench-udp4
    action: ACCEPT
    protocol: udp
    src: 10.99.0.0/24
    dst: 10.99.1.0/24
    dst_port: $PORT4
  - id: allow-bench-tcp6
    action: ACCEPT
    protocol: tcp
    src: fd00:99::/64
    dst: fd00:99:1::/64
    dst_port: $PORT6
  - id: allow-bench-udp6
    action: ACCEPT
    protocol: udp
    src: fd00:99::/64
    dst: fd00:99:1::/64
    dst_port: $PORT6
  - id: allow-control
    action: ACCEPT
    protocol: tcp
    dst_port: $PORT_CTL
  - id: allow-estab
    action: ACCEPT
    protocol: tcp
    state: [ESTABLISHED]
  # UDP return traffic: iperf3's UDP tests need the server's replies (the
  # cookie handshake and the stream report). The equivalent nftables path gets
  # these from its conntrack-established rule; the policy must say it.
  - id: allow-estab-udp
    action: ACCEPT
    protocol: udp
    state: [ESTABLISHED]
YAML
}

# -------------------------------------------------------------------- daemon --

DAEMON_PID=""
DAEMON_LOG=""

daemon_start() { # $1 = queue maxlen
  local qlen=$1 pol="$OUT/meta/policy.yaml" store="$OUT/meta/policy_store"
  mkdir -p "$store"
  policy_write "$pol"
  DAEMON_LOG="$OUT/meta/daemon-q$qlen.log"
  : >"$DAEMON_LOG"
  # The forwarder gets its own core (docs/design/performance-phase3-layer-d.md
  # §3): the generator and the rest of the host are then measured separately.
  local pin=()
  if command -v taskset >/dev/null && [ "$(nproc)" -ge 4 ]; then
    pin=(taskset -c "$(( $(nproc) - 1 ))")
  fi
  ip netns exec "$NS_FW" "${pin[@]:-}" "$BIN" \
    --interface "$IF_FW_S" \
    --policy-file "$pol" \
    --policy-dir "$store" \
    --queue-maxlen "$qlen" \
    --metrics-port "$METRICS_PORT" \
    --api-port 0 \
    --log-level debug >>"$DAEMON_LOG" 2>&1 &
  DAEMON_PID=$!
  local deadline=$((SECONDS + 30))
  while [ $SECONDS -lt $deadline ]; do
    grep -q 'NFQUEUE bound' "$DAEMON_LOG" 2>/dev/null && return 0
    kill -0 "$DAEMON_PID" 2>/dev/null || break
    sleep 0.2
  done
  log "daemon not ready (qlen=$qlen); log tail:"
  tail -20 "$DAEMON_LOG" >&2 || true
  return 1
}

daemon_stop() {
  [ -n "$DAEMON_PID" ] || return 0
  kill -INT "$DAEMON_PID" 2>/dev/null || true
  local deadline=$((SECONDS + 10))
  while kill -0 "$DAEMON_PID" 2>/dev/null && [ $SECONDS -lt $deadline ]; do sleep 0.2; done
  kill -KILL "$DAEMON_PID" 2>/dev/null || true
  wait "$DAEMON_PID" 2>/dev/null || true
  DAEMON_PID=""
}

# -------------------------------------------------------------- measurement ---

metrics_get() { ns_run "$NS_FW" curl -s --max-time 3 "http://127.0.0.1:$METRICS_PORT/metrics" >"$1" 2>/dev/null || : >"$1"; }
qstats() { ns_run "$NS_FW" cat /proc/net/netfilter/nfnetlink_queue >"$1" 2>/dev/null || : >"$1"; }
ruleset_dump() { ns_run "$NS_FW" nft list ruleset >"$1" 2>/dev/null || : >"$1"; }

# occupancy, kernel drops, user drops, queue count (summed over all queues)
qsum() { awk 'NF>=7 {occ+=$3; kd+=$6; ud+=$7; n++} END {printf "%d %d %d %d", occ+0, kd+0, ud+0, n+0}' "$1"; }

daemon_pid_find() {
  local pid
  for pid in $(pgrep -f "$BIN" 2>/dev/null || true); do
    [ -r "/proc/$pid/status" ] || continue
    grep -q '^Name:[[:space:]]*goshisen' "/proc/$pid/status" 2>/dev/null && { echo "$pid"; return 0; }
  done
  return 1
}

proc_sample() { # "cpu_jiffies rss_kib"; "0 0" when no daemon runs
  local pid jiffies rss
  if pid=$(daemon_pid_find); then
    jiffies=$(awk '{print $14+$15}' "/proc/$pid/stat" 2>/dev/null || echo 0)
    rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo 0)
  else
    jiffies=0; rss=0
  fi
  printf '%s %s\n' "$jiffies" "$rss"
}

SAMPLER_PID=""
sampler_start() {
  local dir=$1
  ( while :; do
      qstats "$dir/q.txt"
      printf '%s %s\n' "$(date +%s.%N)" "$(qsum "$dir/q.txt")" >>"$dir/q.sum"
      { printf '%s %s\n' "$(date +%s.%N)" "$(proc_sample)" >>"$dir/cpu.sum"; } 2>/dev/null
      sleep 0.1
    done ) &
  SAMPLER_PID=$!
}
sampler_stop() {
  [ -n "$SAMPLER_PID" ] || return 0
  kill "$SAMPLER_PID" 2>/dev/null || true
  wait "$SAMPLER_PID" 2>/dev/null || true
  SAMPLER_PID=""
}

# ------------------------------------------------------------------- load -----

SERVER_PIDS=()
port_of() { if [ "$1" = 4 ]; then echo "$PORT4"; else echo "$PORT6"; fi; }
host_of() { if [ "$1" = 4 ]; then echo "$S4"; else echo "$S6"; fi; }

port_ready() { # $1 port; any bound socket in the server namespace
  local port=$1 needle f out
  needle=$(printf ':%04X' "$port")
  for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
    out=$(ns_run "$NS_S" cat "$f" 2>/dev/null || true)
    awk -v n="$needle" '$2 ~ n {found=1} END {exit !found}' <<<"$out" && return 0
  done
  return 1
}

# One persistent iperf3 server per family for the whole run: it serves both TCP
# and UDP and removes the per-repetition bind/teardown race.
servers_up() {
  local fam port i
  for fam in 4 6; do
    port=$(port_of "$fam")
    ns_run "$NS_S" iperf3 -s -"$fam" -p "$port" >"$OUT/raw/iperf3-server-f$fam.log" 2>&1 &
    SERVER_PIDS+=("$!")
  done
  for fam in 4 6; do
    port=$(port_of "$fam")
    i=0
    while [ $i -lt 100 ]; do
      port_ready "$port" && break
      sleep 0.1; i=$((i + 1))
    done
    port_ready "$port" || { log "iperf3 server f$fam:$port did not bind"; return 1; }
  done
  return 0
}

servers_down() {
  local p
  ns_run "$NS_S" pkill -x iperf3 2>/dev/null || true
  for p in ${SERVER_PIDS[@]+"${SERVER_PIDS[@]}"}; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  SERVER_PIDS=()
}

iperf_client_tcp() { # $1 family, $2 payload (nominal), $3 seconds, $4 outdir
  local fam=$1 pay=$2 secs=$3 dir=$4
  ns_run "$NS_C" iperf3 -c "$(host_of "$fam")" -"$fam" -p "$(port_of "$fam")" \
    -t "$secs" -O "$WARMUP" -l "$pay" -J --logfile "$dir/cli.json" >"$dir/cli.stdout" 2>&1
}

iperf_client_udp() { # $1 family, $2 payload, $3 Mbit/s, $4 seconds, $5 outdir
  local fam=$1 pay=$2 rate=$3 secs=$4 dir=$5
  # -w 2M: without a socket buffer this large the UDP client/server pair drops
  # 13-24 % of 64-byte datagrams on *any* path (measured on loopback), which
  # would be misread as path loss. The window removes that artifact.
  # -w 2M removes the socket-buffer loss iperf3 produces at 64-byte payloads on
  # any path; --pacing-timer 100 (default 1000 us) stops the sender from
  # emitting ~200-datagram bursts per tick, which the kernel-only paths absorb
  # but the userspace path cannot (that would be a generator artifact, not a
  # measurement of the daemon).
  ns_run "$NS_C" iperf3 -c "$(host_of "$fam")" -"$fam" -u -b "${rate}M" -l "$pay" -p "$(port_of "$fam")" \
    -w 2M --pacing-timer 100 -t "$secs" -O "$WARMUP" --get-server-output -J --logfile "$dir/cli.json" >"$dir/cli.stdout" 2>&1
}

# ------------------------------------------------------------------ controls --

# A listener runs on the *denied* port for the whole run: the denied flow is
# refused only because the path drops it, and the elapsed time separates a
# policy DROP (dial timeout) from a TCP RST (immediate).
LISTENER_PIDS=()
listen_start() { # $1 family, $2 port
  local fam=$1 port=$2 op="listen-echo" i=0
  [ "$fam" = 6 ] && op="listen6"
  ns_run "$NS_S" "$PROBE" "$op" tcp "$port" >"$OUT/controls/listen-f$fam-$port.log" 2>&1 &
  LISTENER_PIDS+=("$!")
  while [ $i -lt 50 ]; do
    port_ready "$port" && return 0
    sleep 0.1; i=$((i + 1))
  done
  return 1
}
listen_stop() {
  local p
  ns_run "$NS_S" pkill -f "layerd-probe listen" 2>/dev/null || true
  for p in ${LISTENER_PIDS[@]+"${LISTENER_PIDS[@]}"}; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  LISTENER_PIDS=()
}
listeners_up() {
  local fam
  for fam in 4 6; do
    listen_start "$fam" "$PORT_CTL" || log "control listener f$fam:$PORT_CTL did not start"
    listen_start "$fam" "$PORT_DENY" || log "denied-port listener f$fam:$PORT_DENY did not start"
  done
}

ctl_positive() { # $1 family -> 1 when the allowed flow completes
  ns_run "$NS_C" "$PROBE" connect-echo tcp "$(host_of "$1")" "$PORT_CTL" >/dev/null 2>&1 && echo 1 || echo 0
}
ctl_negative() { # $1 family -> "refused elapsed_ms"
  local t0 t1 rc=0
  t0=$(date +%s%N)
  ns_run "$NS_C" "$PROBE" connect tcp "$(host_of "$1")" "$PORT_DENY" >/dev/null 2>&1 || rc=1
  t1=$(date +%s%N)
  printf '%s %s\n' "$rc" "$(( (t1 - t0) / 1000000 ))"
}
ctl_flood_denied() { ns_run "$NS_C" "$PROBE" flood udp "$(host_of "$1")" "$PORT_DENY" 500 >/dev/null 2>&1 || true; }

# -------------------------------------------------------------------- points --

RUN_FAILED=0

zero_files() {
  local dir=$1
  : >"$dir/q.sum"; : >"$dir/cpu.sum"; : >"$dir/cli.stdout"; : >"$dir/q.txt"
  rm -f "$dir/cli.json"
}

run_point() { # kind family proto payload qlen offered_mbit
  local kind=$1 fam=$2 proto=$3 pay=$4 qlen=$5 rate=$6
  local name="${kind}-f${fam}-${proto}-${pay}B-q${qlen}-r${rate}"
  local rep dir rc
  log "point $name ($REPS reps x ${DURATION}s)"
  for rep in $(seq 1 "$REPS"); do
    dir="$OUT/raw/$name/rep$rep"
    mkdir -p "$dir"
    zero_files "$dir"
    metrics_get "$dir/metrics.before"
    ruleset_dump "$dir/ruleset.before"
    qstats "$dir/q.before"
    rc=0
    sampler_start "$dir"
    if [ "$proto" = udp ]; then
      if [ "$kind" = sat ]; then
        iperf_client_udp "$fam" "$pay" "$rate" "$DURATION" "$dir" &
        local cli=$!
        sleep $(( DURATION / 5 ))
        {
          echo "pos_under_load=$(ctl_positive "$fam")"
          read -r negunder msunder <<<"$(ctl_negative "$fam")"
          echo "neg_refused_under_load=$negunder"
          echo "neg_elapsed_ms_under_load=$msunder"
        } >"$dir/underload.kv"
        wait "$cli" || rc=$?
      else
        iperf_client_udp "$fam" "$pay" "$rate" "$DURATION" "$dir" || rc=$?
      fi
    else
      iperf_client_tcp "$fam" "$pay" "$DURATION" "$dir" || rc=$?
    fi
    sampler_stop
    metrics_get "$dir/metrics.after"
    ruleset_dump "$dir/ruleset.after"
    qstats "$dir/q.after"
    sleep 0.5
    metrics_get "$dir/metrics.recovery"
    qstats "$dir/q.recovery"
    local t0 t1
    t0=$(date +%s%N)
    echo "recovery_positive=$(ctl_positive "$fam")" >"$dir/recovery.kv"
    t1=$(date +%s%N)
    echo "recovery_ms=$(( (t1 - t0) / 1000000 ))" >>"$dir/recovery.kv"
    {
      echo "point=$name"
      echo "kind=$kind"
      echo "path=$PATHNAME"
      echo "family=$fam"
      echo "proto=$proto"
      echo "payload=$pay"
      echo "qlen=$qlen"
      echo "offered_mbit=$rate"
      echo "rep=$rep"
      echo "duration=$DURATION"
      echo "warmup=$WARMUP"
      echo "finished=$(date -u -Is)"
      echo "rc=$rc"
    } >"$dir/meta.kv"
    if [ "$rc" != 0 ]; then
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$PATHNAME" "$fam" "$proto" "$pay" "$qlen" "$rate" "$rep" "failed" >>"$POINTS_TSV"
      RUN_FAILED=1
      log "point $name rep $rep failed (rc=$rc); client output:"
      head -5 "$dir/cli.stdout" 2>/dev/null | while IFS= read -r line; do log "  | $line"; done
      [ -s "$dir/cli.json" ] && log "  | $(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("error") or "no error field")[:200])' "$dir/cli.json" 2>/dev/null)"
      if [ "$KEEP_GOING" != 1 ]; then
        log "raw artifacts in $dir"
        return 1
      fi
    else
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$PATHNAME" "$fam" "$proto" "$pay" "$qlen" "$rate" "$rep" "ok" >>"$POINTS_TSV"
    fi
  done
}

run_controls() {
  local fam cdir pos neg neg_ms expect ok
  for fam in ${FAMILIES//,/ }; do
    cdir="$OUT/controls/f$fam"
    mkdir -p "$cdir"
    metrics_get "$cdir/metrics.before"
    ruleset_dump "$cdir/ruleset.before"
    qstats "$cdir/q.before"
    pos=$(ctl_positive "$fam")
    read -r neg neg_ms <<<"$(ctl_negative "$fam")"
    ctl_flood_denied "$fam"
    sleep 0.5
    metrics_get "$cdir/metrics.after"
    qstats "$cdir/q.after"
    expect=refused
    ok=0
    if path_enforces; then
      [ "$pos" = 1 ] && [ "$neg" = 1 ] && [ "$neg_ms" -ge 1000 ] && ok=1
    else
      expect=allowed
      [ "$pos" = 1 ] && [ "$neg" = 0 ] && ok=1
    fi
    {
      echo "family=$fam"
      echo "path=$PATHNAME"
      echo "path_enforces=$(path_enforces && echo yes || echo no)"
      echo "denied_port_listener_running=1"
      echo "positive_allowed_flow=$pos"
      echo "negative_refused=$neg"
      echo "negative_elapsed_ms=$neg_ms"
      echo "negative_expectation=$expect"
      echo "denied_flood_datagrams=500"
      echo "control_ok=$ok"
      echo "checked=$(date -u -Is)"
    } >"$cdir/control.kv"
    log "controls f$fam: positive=$pos negative_refused=$neg (${neg_ms}ms, expected $expect) ok=$ok"
    [ "$ok" = 1 ] || RUN_FAILED=1
  done
}

# ------------------------------------------------------------------ manifest --

QUEUE_CHECK=unknown
manifest_write() {
  {
    echo "date: $(date -Is)"
    echo "label: $LABEL"
    echo "harness: scripts/bench-layer-d.sh"
    echo "topology: T1 (namespaces + veth, no NIC in the path)"
    echo "path: $PATHNAME"
    echo "host: $(uname -srm)"
    echo "kernel_release: $(uname -r)"
    echo "kernel_nfqueue: $(grep -m1 -h -E '^CONFIG_NETFILTER_NETLINK_QUEUE' /boot/config-"$(uname -r)" 2>/dev/null || echo unknown)"
    echo "uid: $(id -u)"
    echo "virt: $(systemd-detect-virt 2>/dev/null || echo unknown)"
    echo "cpus: $(nproc)"
    echo "memory_kib: $(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
    echo "cpu_model: $(awk -F': ' '/^model name/ {print $2; exit}' /proc/cpuinfo)"
    echo "loadavg_after: $(cat /proc/loadavg)"
    echo "nft: $(nft --version 2>&1 | head -1)"
    echo "iperf3: $(iperf3 --version 2>&1 | head -1)"
    echo "go: $(go version 2>/dev/null || echo absent)"
    echo "git_head: $(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo absent)"
    if [ -n "$BIN" ]; then
      echo "daemon_binary: $BIN"
      echo "daemon_sha256: $(sha256sum "$BIN" | cut -d' ' -f1)"
      echo "daemon_go_version: $(go version "$BIN" 2>&1 | head -1)"
    fi
    echo "reps: $REPS"
    echo "duration_s: $DURATION"
    echo "warmup_s: $WARMUP"
    echo "families: $FAMILIES"
    echo "protos: $PROTOS"
    echo "sizes: $SIZES"
    echo "udp_rates_mbit: $UDP_RATES"
    echo "udp_window: 2M"
    echo "sat_rates_mbit: $SAT_RATES"
    echo "qlens: $QLENS"
    echo "points: $POINTS"
    echo "ports: metrics=$METRICS_PORT measure4=$PORT4 measure6=$PORT6 control=$PORT_CTL deny=$PORT_DENY"
    echo "policy: default DROP; ACCEPT tcp/udp dport $PORT4 (v4) and $PORT6 (v6) client->server; ACCEPT tcp dport $PORT_CTL; ACCEPT tcp ESTABLISHED; ACCEPT udp ESTABLISHED"
    echo "controls: denied-port listener up for the whole run; a policy DROP is a dial timeout, an RST is not"
    echo "queue_functional: $QUEUE_CHECK"
    echo "daemon_affinity: $([ "$(nproc)" -ge 4 ] && echo "cpu$(( $(nproc) - 1 ))" || echo unpinned)"
    echo "failed_points_or_controls: $RUN_FAILED"
  } >"$OUT/manifest.txt"
}

cleanup() {
  sampler_stop
  servers_down
  listen_stop
  daemon_stop
  topo_down
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------- main --

log "path=$PATHNAME out=$OUT points=$POINTS reps=$REPS sizes=$SIZES"
topo_up

queue_functional() {
  local ns="gsh_bd_probe_$$"
  ip netns add "$ns" 2>/dev/null || { echo absent; return 0; }
  if ip netns exec "$ns" nft -f - <<'NFT' >/dev/null 2>"$OUT/meta/queue-probe.err"
table ip qprobe {
  chain c {
    type filter hook forward priority 0; policy accept;
    meta l4proto { tcp, udp } queue to 0
  }
}
NFT
  then
    echo ok
  else
    echo "fail"
  fi
  ip netns del "$ns" 2>/dev/null || true
}
QUEUE_CHECK=$(queue_functional)
log "queue_functional=$QUEUE_CHECK"

listeners_up
servers_up || log "warning: an iperf3 server did not bind"

case "$PATHNAME" in
  native) log "native: no filtering (forwarding only)" ;;
  nft) nft_install_equivalent; log "nft: equivalent ruleset installed (no queue)" ;;
  v031|main) : ;;
esac

if enforce_path; then
  daemon_start 1024 || { RUN_FAILED=1; if [ "$KEEP_GOING" != 1 ]; then manifest_write; exit 1; fi; }
fi

fail_now=0
if has_point core; then
  for fam in ${FAMILIES//,/ }; do
    for proto in ${PROTOS//,/ }; do
      for pay in ${SIZES//,/ }; do
        if [ "$proto" = udp ]; then
          for rate in ${UDP_RATES//,/ }; do
            run_point core "$fam" "$proto" "$pay" 1024 "$rate" || { fail_now=1; [ "$KEEP_GOING" = 1 ] || break 5; }
          done
        else
          run_point core "$fam" "$proto" "$pay" 1024 0 || { fail_now=1; [ "$KEEP_GOING" = 1 ] || break 4; }
        fi
      done
    done
  done
fi

if has_point qlen && [ "$fail_now" = 0 ]; then
  enforce_path || log "note: qlen points on non-enforce path $PATHNAME (kernel queue counters are absent)"
  for qlen in ${QLENS//,/ }; do
    if enforce_path; then
      daemon_stop
      daemon_start "$qlen" || { RUN_FAILED=1; continue; }
    fi
    for fam in ${FAMILIES//,/ }; do
      run_point qlen "$fam" udp 64 "$qlen" 2000 || { fail_now=1; [ "$KEEP_GOING" = 1 ] || break 3; }
    done
  done
fi

if has_point sat && [ "$fail_now" = 0 ]; then
  enforce_path || log "note: sat points on non-enforce path $PATHNAME"
  for qlen in ${QLENS//,/ }; do
    if enforce_path; then
      daemon_stop
      daemon_start "$qlen" || { RUN_FAILED=1; continue; }
    fi
    for fam in ${FAMILIES//,/ }; do
      for rate in ${SAT_RATES//,/ }; do
        run_point sat "$fam" udp 64 "$qlen" "$rate" || { fail_now=1; [ "$KEEP_GOING" = 1 ] || break 3; }
      done
    done
  done
fi


# ------------------------------------------------------- overload validation --

# Run one overload phase and record what the kernel dropped, which counter
# moved, and whether enforcement held. Phases differ only in how the listener
# is treated and what load is offered, which is what separates the four causes:
#   userspace-saturation   listener running, load far above its capacity
#   kernel-queue-exhaustion listener stopped (SIGSTOP), tiny queue_maxlen
#   netlink-delivery-failure listener killed (SIGKILL), rules still installed
# and the two recovery rows it also records:
#   recovery-resume        same daemon, after SIGCONT (live controls)
#   recovery-restart       fresh daemon process, after the load is gone
exhaust_phase() { # $1 name, $2 qlen, $3 listener(running|stopped|killed), $4 offered Mbit/s
  local name=$1 qlen=$2 mode=$3 rate=$4 dir="$OUT/exhaust/$1"
  mkdir -p "$dir"
  log "exhaust phase $name (qlen=$qlen listener=$mode offered=${rate}M)"
  local kd_before ud_before occ_before kd_after ud_after occ_after
  local inst_before inst_after dp state fsent kd_field ud_delta

  phase_record() { phase_row "$name" "$@"; }

  # Every phase gets a fresh daemon, and the "before" snapshots are taken once
  # it is up: taken earlier they described the *previous* phase's queue, which
  # its restart unbinds — the deltas then came out negative.
  daemon_stop
  if ! daemon_start "$qlen"; then
    echo "daemon-start-failed" >"$dir/error"
    phase_record "$qlen" "$mode" "" "" "" "" "" "daemon-start-failed"
    return 1
  fi
  qstats "$dir/q.before"
  read -r occ_before kd_before ud_before _ < <(qsum "$dir/q.before")
  inst_before=$(qinstances "$dir/q.before")
  metrics_get "$dir/metrics.before"
  ruleset_dump "$dir/ruleset.before"

  case "$mode" in
    running)
      if [ "$rate" -gt 0 ]; then
        iperf_client_udp 4 64 "$rate" "$DURATION" "$dir" || true
      else
        bounded 30 ns_run "$NS_C" "$PROBE" flood udp "$S4" "$PORT_DENY" 4000 >"$dir/flood.out" 2>&1 || true
      fi
      ;;
    stopped)
      # Signal the daemon's own PID: `pkill -f <binary name>` also matches this
      # harness, whose command line carries --bin <binary>, and stopped the
      # harness itself in the first overload run.
      dp=$(daemon_pid_find) || dp=""
      if [ -z "$dp" ] || ! kill -STOP "$dp" 2>/dev/null; then
        echo "daemon-pid-not-found" >"$dir/error"
        phase_record "$qlen" "$mode" "" "" "" "" "" "daemon-pid-not-found"
        return 1
      fi
      if ! proc_wait_state "$dp" T 5; then
        state=$(proc_state "$dp")
        echo "daemon-not-stopped (state=${state:-gone})" >"$dir/error"
        phase_record "$qlen" "$mode" "" "" "" "" "" "daemon-not-stopped:${state:-gone}"
        return 1
      fi
      # The listener is alive but not draining: the kernel queue must fill.
      bounded 30 ns_run "$NS_C" "$PROBE" flood udp "$S4" "$PORT_DENY" 4000 >"$dir/flood.out" 2>&1 || true
      sleep 0.5
      ;;
    killed)
      # Kill the daemon itself, not a wrapper: the phase is a queue rule with no
      # listener, and SIGKILL runs no cleanup path, so the ruleset stays.
      dp=$(daemon_pid_find) || dp=""
      if [ -z "$dp" ]; then
        echo "daemon-pid-not-found" >"$dir/error"
        phase_record "$qlen" "$mode" "" "" "" "" "" "daemon-pid-not-found"
        return 1
      fi
      kill -KILL "$dp" 2>/dev/null || true
      wait "$DAEMON_PID" 2>/dev/null || true
      DAEMON_PID=""
      sleep 0.3
      bounded 30 ns_run "$NS_C" "$PROBE" flood udp "$S4" "$PORT_DENY" 4000 >"$dir/flood.out" 2>&1 || true
      sleep 0.5
      ;;
  esac

  qstats "$dir/q.after"
  read -r occ_after kd_after ud_after _ < <(qsum "$dir/q.after")
  inst_after=$(qinstances "$dir/q.after")
  metrics_get "$dir/metrics.after"
  ruleset_dump "$dir/ruleset.after"
  fsent="n/a"
  if [ -f "$dir/flood.out" ]; then
    fsent=$(awk '/^FLOODED/{print $2; exit}' "$dir/flood.out" 2>/dev/null || true)
    [ -n "$fsent" ] || fsent="none"
  fi
  # With no queue instance left the kernel's per-queue counters are gone; a 0
  # here would be a fabricated number, so the delta is reported as unreadable.
  if [ "$inst_after" = 0 ]; then
    kd_field=n/a
  else
    kd_field=$((kd_after - kd_before))
  fi
  ud_delta=$((ud_after - ud_before))
  # Controls under pressure: the denied flow must never establish, and the
  # positive control only succeeds while a listener is deciding.
  local pos neg resume_pos=n/a resume_negv=n/a resume_negms=n/a
  pos=$(bounded 30 ctl_positive 4 || echo 0)
  neg=$(bounded 30 ctl_negative 4 || echo "0 0")
  read -r negv negms <<<"$neg"
  if [ "$mode" = stopped ]; then
    # Recovery of the *same* daemon: SIGCONT must return it to deciding
    # traffic, proven by live controls, not by a metrics scrape alone.
    dp=$(daemon_pid_find) || dp=""
    if [ -z "$dp" ] || ! kill -CONT "$dp" 2>/dev/null; then
      echo "daemon-gone-after-sigstop" >"$dir/error"
      phase_row recovery-resume "$qlen" "$mode" "" "" "" "" "" "daemon-gone"
      return 1
    fi
    if ! proc_wait_running "$dp" 5; then
      echo "daemon-did-not-resume" >"$dir/error"
      phase_row recovery-resume "$qlen" "$mode" "" "" "" "" "" "daemon-did-not-resume"
      return 1
    fi
    sleep 0.5
    metrics_get "$dir/metrics.after-resume"
    resume_pos=$(bounded 30 ctl_positive 4 || echo 0)
    read -r resume_negv resume_negms <<<"$(bounded 30 ctl_negative 4 || echo "0 0")"
  fi
  if [ "$mode" = killed ]; then
    daemon_stop || true
  fi
  {
    echo "phase=$name"
    echo "qlen=$qlen"
    echo "listener=$mode"
    echo "offered_mbit=$rate"
    echo "flood_packets_sent=$fsent"
    echo "queue_instances_before=$inst_before"
    echo "queue_instances_after=$inst_after"
    echo "queue_rule_before=$(queue_rule "$dir/ruleset.before")"
    echo "queue_rule_after=$(queue_rule "$dir/ruleset.after")"
    echo "queue_rule_packets_before=$(queue_rule_packets "$dir/ruleset.before")"
    echo "queue_rule_packets_after=$(queue_rule_packets "$dir/ruleset.after")"
    echo "kernel_dropped_delta=$kd_field"
    echo "user_dropped_delta=$ud_delta"
    echo "occupancy_before=$occ_before"
    echo "occupancy_after=$occ_after"
    echo "positive_allowed_flow=$pos"
    echo "negative_refused=$negv"
    echo "negative_elapsed_ms=$negms"
    echo "resume_positive_allowed_flow=$resume_pos"
    echo "resume_negative_refused=$resume_negv"
    echo "resume_negative_elapsed_ms=$resume_negms"
    echo "finished=$(date -u -Is)"
  } >"$dir/phase.kv"
  phase_record "$qlen" "$mode" "$kd_field" "$ud_delta" "$occ_after" "$pos" "$negv" \
    "kernel_delta=$kd_field user_delta=$ud_delta flood_sent=$fsent"
  if [ "$mode" = stopped ]; then
    phase_row recovery-resume "$qlen" "$mode" "" "" "" "$resume_pos" "$resume_negv" \
      "after-sigcont same-daemon"
  fi
  log "  kernel_dropped +$kd_field  user_dropped +$ud_delta  occ=$occ_after  pos=$pos  neg_refused=$negv"

  # A refusal only counts as enforcement when it took a drop, not an RST: a
  # closed port answers in milliseconds, so `>= 1000 ms` is what makes the
  # negative control non-vacuous (the same rule run_controls applies).
  if [ "$negv" != 1 ] || [ "${negms:-0}" -lt 1000 ]; then
    log "  phase $name: denied flow not refused by a drop (refused=$negv ${negms:-?}ms)"
    RUN_FAILED=1
  fi

  # What each phase must show to be worth recording: a phase that produced no
  # signal is a failed phase, not a passing one with zeroes in it.
  case "$mode" in
    running)
      if [ "$pos" != 1 ]; then
        log "  phase $name: the allowed flow did not complete once the load stopped"
        RUN_FAILED=1
      fi
      if [ "$ud_delta" -le 0 ]; then
        log "  phase $name did not saturate userspace (user_dropped +$ud_delta)"
        RUN_FAILED=1
      fi
      ;;
    stopped)
      if [ "$pos" = 1 ]; then
        log "  phase $name: an allowed flow was decided with the listener stopped (fail-open)"
        RUN_FAILED=1
      fi
      if [ "$kd_field" = 0 ]; then
        log "  phase $name produced no kernel queue drops (queue never filled)"
        RUN_FAILED=1
      fi
      if [ "$resume_pos" != 1 ]; then
        log "  phase $name: the resumed daemon did not decide the allowed flow"
        RUN_FAILED=1
      fi
      if [ "$resume_negv" != 1 ] || [ "${resume_negms:-0}" -lt 1000 ]; then
        log "  phase $name: denied flow not refused by a drop after SIGCONT (refused=$resume_negv ${resume_negms:-?}ms)"
        RUN_FAILED=1
      fi
      ;;
    killed)
      if [ "$pos" = 1 ]; then
        log "  phase $name: an allowed flow was decided with no listener (fail-open)"
        RUN_FAILED=1
      fi
      if [ "$(queue_rule "$dir/ruleset.after")" != present ]; then
        log "  phase $name: the queue rule did not survive SIGKILL — nothing was tested"
        RUN_FAILED=1
      fi
      if [ "$(queue_rule_packets "$dir/ruleset.after")" -le "$(queue_rule_packets "$dir/ruleset.before")" ]; then
        log "  phase $name: the flood never reached the queue rule — nothing was tested"
        RUN_FAILED=1
      fi
      ;;
  esac
}

run_exhaust() {
  mkdir -p "$OUT/exhaust"
  [ -f "$OUT/exhaust/exhaust.tsv" ] || \
    printf 'phase\tqlen\tlistener\tkernel_dropped_delta\tuser_dropped_delta\toccupancy\tpositive\tnegative_refused\tdetail\n' >"$OUT/exhaust/exhaust.tsv"

  # 1. Userspace processing saturation: the listener runs, the offered load is
  #    far above what it can drain. Expect user drops with queue_dropped = 0.
  exhaust_phase userspace-saturation 1024 running 2000 || RUN_FAILED=1

  # 2. Kernel queue exhaustion: the listener is alive but stopped, and the queue
  #    is tiny. Expect kernel drops (queue full) — the case Layer D never reached.
  exhaust_phase kernel-queue-exhaustion 4 stopped 0 || RUN_FAILED=1

  # 3. Netlink delivery failure: no listener at all, rules still installed.
  #    Every queued packet must be dropped by the kernel (fail-closed).
  exhaust_phase netlink-delivery-failure 1024 killed 0 || RUN_FAILED=1

  # 4. Restart recovery: a *fresh* daemon process must decide traffic again,
  #    with live positive and negative controls. Same-daemon recovery after
  #    SIGCONT is measured in the kernel-queue-exhaustion phase above and
  #    recorded as the recovery-resume row.
  daemon_stop
  if daemon_start 1024; then
    local pos neg negv negms
    pos=$(bounded 30 ctl_positive 4 || echo 0)
    read -r negv negms <<<"$(bounded 30 ctl_negative 4 || echo "0 0")"
    mkdir -p "$OUT/exhaust/recovery"
    {
      echo "phase=recovery-restart"
      echo "daemon=fresh-process"
      echo "qlen=1024"
      echo "listener=running"
      echo "positive_allowed_flow=$pos"
      echo "negative_refused=$negv"
      echo "negative_elapsed_ms=$negms"
      echo "finished=$(date -u -Is)"
    } >"$OUT/exhaust/recovery/phase.kv"
    phase_row recovery-restart 1024 running 0 0 0 "$pos" "$negv" "after-restart fresh-daemon"
    log "  recovery-restart: positive=$pos negative_refused=$negv (${negms}ms)"
    [ "$pos" = 1 ] || RUN_FAILED=1
    if [ "$negv" != 1 ] || [ "${negms:-0}" -lt 1000 ]; then
      log "  recovery-restart: denied flow not refused by a drop (refused=$negv ${negms:-?}ms)"
      RUN_FAILED=1
    fi
  else
    log "  recovery-restart FAILED: a fresh daemon did not start after the killed phase"
    RUN_FAILED=1
  fi
}

if has_point exhaust; then
  if enforce_path; then
    run_exhaust
  else
    log "note: exhaust points need an enforce path (skipped for $PATHNAME)"
  fi
fi

if has_point ctl; then
  run_controls
fi

manifest_write
log "done: $OUT (point/control failures=$RUN_FAILED)"
[ "$RUN_FAILED" = 0 ] || exit 1
[ "$fail_now" = 0 ] || exit 1
exit 0