#!/usr/bin/env bash
# bench-layer-d-preflight.sh — decide, before any Layer D measurement, whether
# this host can produce end-to-end NFQUEUE numbers at all.
#
# Layer D is the only layer that measures real forwarding (packets/s, RTT,
# queue occupancy, saturation). It needs a kernel with nfnetlink_queue, a
# privileged caller, nftables, conntrack, network namespaces and an independent
# traffic generator. Everything else can be measured anywhere; this cannot.
#
# This gate is standalone on purpose: it needs no Go toolchain and no checkout,
# so it can be run on a candidate host before anything is provisioned. The
# repo's own privileged gate (`make preflight-integration`) remains the
# authority for the integration suite.
#
# Usage: bash scripts/bench-layer-d-preflight.sh [--json]
#        (or: sudo bash scripts/bench-layer-d-preflight.sh   — the authoritative
#         run: it can install the test rule and therefore decide the real blocker)
#   exit 0: PASS — every requirement present (the functional queue test passed)
#   exit 1: BLOCKED — at least one requirement missing; the reasons are printed
#
# The functional test is the decision: a host can show modules and binaries and
# still fail to queue a packet. It creates a throwaway network namespace,
# installs one `queue to 0` rule in it and deletes it again; nothing outside
# that namespace is touched.
set -uo pipefail

JSON=0
[ "${1:-}" = "--json" ] && JSON=1

pass=0
fail=0
declare -a lines=()

note() { # status name detail
  lines+=("$1|$2|$3")
  [ "$1" = "ok" ] && pass=$((pass + 1)) || fail=$((fail + 1))
}

have() { type -P "$1" >/dev/null 2>&1; }

# Run a command as root when needed (the caller may already be root).
as_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n -E "$@"; fi
}

can_be_root() { [ "$(id -u)" = 0 ] || sudo -n true 2>/dev/null; }

# --- privilege --------------------------------------------------------------
# Some sandboxes set PR_SET_NO_NEW_PRIVS for a script executed through its
# shebang, which makes sudo refuse even when the user is a passwordless sudoer.
# That is an artifact of the wrapper, not of the host; running the preflight as
# `bash <script>` or as root sidesteps it. Report which one happened.
nnp=0
grep -qE '^NoNewPrivs:[[:space:]]*1' /proc/self/status 2>/dev/null && nnp=1
if [ "$(id -u)" = 0 ]; then
  note ok privilege "running as root (CAP_NET_ADMIN available)"
elif sudo -n true 2>/dev/null; then
  note ok privilege "unprivileged, but passwordless sudo works: prefix the commands with sudo"
elif [ "$nnp" = 1 ]; then
  note missing privilege "NoNewPrivs=1 for this process (sandbox): sudo cannot elevate. Run as root or as 'bash $0' instead"
else
  note missing privilege "not root and no passwordless sudo: CAP_NET_ADMIN is unreachable"
fi

# --- kernel: nfnetlink_queue -------------------------------------------------
cfg=""
[ -r /proc/config.gz ] && cfg="$(zcat /proc/config.gz 2>/dev/null)"
[ -z "$cfg" ] && [ -r "/boot/config-$(uname -r)" ] && cfg="$(cat "/boot/config-$(uname -r)" 2>/dev/null)"
case "$cfg" in
  *"CONFIG_NETFILTER_NETLINK_QUEUE is not set"*)
    note missing nfnetlink_queue "kernel built without it (/proc/config.gz or /boot/config-*); no module and no runtime fix" ;;
  *"CONFIG_NETFILTER_NETLINK_QUEUE=y"*|*"CONFIG_NETFILTER_NETLINK_QUEUE=m"*)
    note ok nfnetlink_queue "kernel config enables it" ;;
  *)
    note unknown nfnetlink_queue "no kernel config readable; the functional test below decides" ;;
esac
for mod in nf_tables nf_conntrack nf_defrag_ipv4; do
  if grep -qE "CONFIG_${mod^^}=[ym]" <<<"$cfg" 2>/dev/null; then
    note ok "$mod" "kernel config enables it"
  elif grep -qE "^${mod} " /proc/modules 2>/dev/null; then
    note ok "$mod" "loaded module"
  else
    note unknown "$mod" "not visible in the kernel config or /proc/modules"
  fi
done

# --- tools ------------------------------------------------------------------
for tool in nft ip; do
  if have "$tool"; then note ok "$tool" "$(type -P "$tool")"; else note missing "$tool" "required to install the hook and build the topology"; fi
done
if have iperf3; then
  note ok iperf3 "$(type -P iperf3) ($(iperf3 --version 2>&1 | head -1))"
else
  note missing iperf3 "no independent traffic generator (the repo probe is the harness, not a load generator)"
fi
if have perf; then
  paranoia="$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || echo '?')"
  note ok perf "perf_event_paranoid=$paranoia (needs <=1 for kernel/hardware counters)"
else
  note unknown perf "no perf(1); Go pprof (CPU/alloc profiles) is still available via the harness"
fi
if have taskset; then note ok taskset "available (pin the measured process)"; else note missing taskset "needed to pin measurements"; fi

# --- resources --------------------------------------------------------------
cpus="$(nproc 2>/dev/null || echo 0)"
mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
mem_gib=$((mem_kb / 1048576))
[ "$cpus" -ge 4 ] && note ok cpus "$cpus vCPU" || note missing cpus "$cpus vCPU: a generator + router + receiver want >=4"
[ "$mem_gib" -ge 4 ] && note ok memory "${mem_gib} GiB" || note missing memory "${mem_gib} GiB: profile runs and two guests want >=4"
load="$(awk '{print $1}' /proc/loadavg)"
note ok loadavg "$load (must stay near idle for the whole run)"

# --- functional: can this kernel queue a packet? ----------------------------
ns="gsh_layerd_pre_$$"
if can_be_root; then
  if as_root ip netns add "$ns" >/dev/null 2>&1; then
    out="$(as_root ip netns exec "$ns" nft -f - 2>&1 <<'EOF'
table ip gsh_layerd_pre {
  chain forward {
    type filter hook forward priority 0; policy accept;
    meta l4proto { tcp, udp } queue to 0
  }
}
EOF
)"
    rc=$?
    as_root ip netns delete "$ns" >/dev/null 2>&1
    if [ "$rc" = 0 ]; then
      note ok queue_functional "a 'queue to 0' rule installed in a throwaway netns"
    else
      note missing queue_functional "nft could not install 'queue to N': $(echo "$out" | head -1)"
    fi
  else
    note missing netns "cannot create a network namespace (privilege or iproute2)"
  fi
else
  note missing queue_functional "not tested: needs root (NoNewPrivs=$nnp, sudo unavailable from this process)"
fi

# --- report -----------------------------------------------------------------
if [ "$JSON" = 1 ]; then
  printf '{"verdict":"%s","checks":[' "$([ "$fail" = 0 ] && echo PASS || echo BLOCKED)"
  first=1
  for l in "${lines[@]}"; do
    IFS='|' read -r st name detail <<<"$l"
    [ "$first" = 1 ] || printf ','
    first=0
    printf '{"status":"%s","check":"%s","detail":"%s"}' "$st" "$name" "$(printf '%s' "$detail" | sed 's/"/\\"/g')"
  done
  printf ']}\n'
else
  echo "Layer D preflight — $(uname -srm), uid $(id -u)"
  for l in "${lines[@]}"; do
    IFS='|' read -r st name detail <<<"$l"
    printf '  %-8s %-18s %s\n' "$st" "$name" "$detail"
  done
  if [ "$fail" = 0 ]; then
    echo "VERDICT: PASS ($pass checks) — this host can run Layer D. Next:"
    echo "  see docs/design/performance-phase3-layer-d.md for the topology, the"
    echo "  measurement matrix and where to store the results."
  else
    echo "VERDICT: BLOCKED ($fail of $((pass + fail)) checks missing) — Layer D stays NOT RUN on this host."
  fi
fi
[ "$fail" = 0 ] || exit 1
