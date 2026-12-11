# Layer D — end-to-end NFQUEUE measurement: environment specification

**Status: NOT RUN. Layer D and saturation validation are BLOCKED** until a host
satisfying §1 exists. This document is the specification and the execution plan;
it contains **no results**, and no host was provisioned for it (no paid
infrastructure was created).

Layer A–C (parsing, policy engine, userspace pipeline) are measured and
complete — see `docs/design/performance-phase3.md`. Layer D is the only part
that measures real forwarding: packets/s, RTT percentiles, queue occupancy and
overflow, CPU/RSS under load, saturation and recovery. Microbenchmarks cannot
substitute for it.

## 1. Requirements

| Requirement | Why | Check |
| --- | --- | --- |
| Kernel with `nfnetlink_queue` (`CONFIG_NETFILTER_NETLINK_QUEUE=y` or the module) | the queue is the whole point; **this is the blocker on the dev container** (`is not set`, no module, not loadable) | preflight `nfnetlink_queue` + functional test |
| `nf_tables`, `nf_conntrack`, `nf_defrag_ipv4` | hook, state matching | preflight |
| `CAP_NET_ADMIN` (root or a capability-granted service) | install the hook, bind the queue, build namespaces | preflight `privilege` |
| `nft`, `ip` | ruleset + topology | preflight |
| `iperf3` (3.1x) | independent traffic generator; the repo probe is the harness, not a load generator | preflight `iperf3` |
| ≥ 4 vCPU, ≥ 8 GiB RAM, dedicated (idle) | generator + forwarder + receiver; profiles and RSS need headroom | preflight `cpus`/`memory`/`loadavg` |
| `perf` (optional) with `kernel.perf_event_paranoid ≤ 1` | kernel/hardware counters alongside Go pprof | preflight `perf` |
| `taskset` | pin the measured processes | preflight `taskset` |
| Flow offload **off** (or recorded) | with nftables flow offload on, established flows bypass the queue, so "throughput" measures the bypass | `goshisen offload status`, `goshisen_flow_offload_state` |

Everything is checked by one command, which exits non-zero when the host cannot
run Layer D:

```bash
bash scripts/bench-layer-d-preflight.sh          # human readable, exit 0 = PASS
bash scripts/bench-layer-d-preflight.sh --json   # machine readable
sudo bash scripts/bench-layer-d-preflight.sh     # authoritative: it can install the test rule
```

The functional check is the decision: it creates a throwaway network namespace,
installs one `queue to 0` rule in it, and deletes it. A host can show modules
and binaries and still fail this — which is exactly what happens on the dev
container (`evidence/perf-phase3/layer-d/preflight-this-host.txt`).

> In sandboxes that set `PR_SET_NO_NEW_PRIVS` for shebang-executed scripts,
> run the preflight as `bash <script>` or as root; `sudo` refuses to elevate
> from a process that already carries the flag (the preflight reports this).

## 2. Topologies

**T1 — one host, namespaces only** (cheapest, no NIC in the path): generator and
receiver in separate netns, the daemon's namespace in the middle, connected by
veth pairs. Measures the userspace path and the queue, not the NIC.

```
iperf3 -c (ns: gen)  --veth-->  (ns: fw) nft forward + NFQUEUE -> daemon
                                    |
                                    --veth--> (ns: sink) iperf3 -s
```

**T2 — two hosts (or two VMs), one NIC each**: adds wire/NIC cost and lets the
generator CPU be independent. This is the topology for headroom claims; T1 for
attribution (a `queue_dropped` count is unambiguous without NIC offloads).

**T3 — the in-repo QEMU OpenWrt lab** (`scripts/lab.sh`, CI job `openwrt e2e`):
NFQUEUE works inside the guest, but under QEMU TCG the numbers measure
emulation. Use it for correctness/saturation *shape* only, and label every
number as TCG.

## 3. Provisioning (T1, Debian 13 / Ubuntu 24.04)

```bash
# 1. kernel support (fails loudly if the kernel was built without it)
sudo modprobe nfnetlink_queue nf_conntrack nf_defrag_ipv4
sudo sysctl -w net.netfilter.nf_conntrack_max=262144
sudo sysctl -w kernel.perf_event_paranoid=1          # optional, for perf

# 2. tools
sudo apt-get update && sudo apt-get install -y nftables iproute2 iperf3 linux-tools-$(uname -r)

# 3. verify the environment before anything else
bash scripts/bench-layer-d-preflight.sh

# 4. topology (T1): three namespaces, two veth pairs
sudo ip netns add gsh_gen && sudo ip netns add gsh_fw && sudo ip netns add gsh_sink
sudo ip link add vg type veth peer name vf_in   && sudo ip link set vg netns gsh_gen  && sudo ip link set vf_in netns gsh_fw
sudo ip link add fs type veth peer name sk     && sudo ip link set fs netns gsh_fw   && sudo ip link set sk netns gsh_sink
# addresses: gen 10.99.0.1/24, fw 10.99.0.254/24 (vf_in) + 10.99.1.254/24 (fs), sink 10.99.1.1/24
for ns in gsh_gen gsh_fw gsh_sink; do sudo ip netns exec $ns ip link set lo up; done
# ... bring up veth ends, add routes (gen via 10.99.0.254, sink via 10.99.1.254)

# 5. run the daemon in gsh_fw exactly as the lab harness does
sudo ip netns exec gsh_fw ./bin/goshisen --config /etc/goshisen/config.yaml \
     --policy-file /etc/goshisen/policy.yaml --queue-num 0
```

Resource requirements: the T1 topology is CPU-bound, so give the forwarder
namespace its own core (`taskset`), the generator at least two, and keep the
host otherwise idle. Budget ~10 GiB free disk if the QEMU (T3) path is also
used, and ~30 min per saturation matrix point.

## 4. Measurement matrix

Each row is one *environment manifest + raw logs* set, stored under
`evidence/perf-phase3/layer-d/<host-label>/` with the same manifest fields the
layer A–C harness records (CPU, RAM, kernel, Go, commit, queue length, packet
size, generator config, offload state, warm-up, measurement duration,
repetitions).

| Axis | Values |
| --- | --- |
| Forwarding path | native (no filtering) · nftables-only with the equivalent ruleset · `goshisen` v0.3.1 · `goshisen` main |
| Family / protocol | IPv4+IPv6 × TCP+UDP (`iperf3 -4/-6`, `-u`) |
| Packet size | 64 B, 512 B, 1514 B (TCP), and the UDP `-l` equivalents |
| Offered load | steps: 10 %, 25 %, 50 %, 100 % of the measured knee, then 150 % and 200 % for saturation |
| Queue length | `queue_maxlen` 256 / 1024 / 4096 |
| Metrics | pps, throughput (Gbit/s), RTT p50/p95/p99 (`--trip-times` or `--get-server-output`), CPU % and RSS of the daemon, `goshisen_queue_overflow_total{cause}`, kernel `queue_dropped`, `SendErrors`, recovery time after the load stops |

**Controls that must be run with every matrix point** (the brief's "do not
equate failed connections with enforcement"):

- **Positive control**: an allowed flow (matching an ACCEPT rule) completes and
  its iperf3 report is recorded.
- **Negative control**: a flow that the policy DENIES must not establish, and
  the daemon's counters must attribute it (`Dropped`, `VerdictsSent`) — a
  timeout alone is not evidence of enforcement.
- **Attribution**: kernel `queue_dropped` / `queue_user_dropped` must explain
  any packets the generator sent that never arrived; if they do not, the loss
  is outside the firewall and must be reported as such.
- **Fail-closed under saturation**: with the queue saturated (maxlen 256 is the
  easiest), a denied flow must still never establish, and the daemon must never
  emit an ACCEPT for it — check `goshisen_packets_dropped_total` /
  `VerdictsSent` deltas, not connection outcomes.
- **Offload state** recorded per point (`goshisen_flow_offload_state`); an
  offloaded flow is a bypass, not a measurement of the queue.

## 5. Execution

```bash
# 0. preflight (must PASS before anything is measured)
bash scripts/bench-layer-d-preflight.sh || exit 1
# 1. build the two revisions being compared from their own commits
git worktree add /tmp/layerd-v031 v0.3.1 && (cd /tmp/layerd-v031 && make build)
make build                                   # main
# 2. for each matrix row: manifest, warm-up, measure, repeat >=5x, keep raw logs
#    (iperf3 JSON: iperf3 -c HOST -J --logfile out.json), then reduce with
#    python3 scripts/bench-phase3-compare.py <base.json-derived.txt> <new.txt> --ci --margin-pct 3
# 3. record the environment with scripts/e2e-env-manifest.sh when the in-repo
#    lab harness is used, so the manifest shape matches the existing evidence
```

Reduction and significance follow the same discipline as layers A–C: pinned
runs, a measured noise floor (same revision twice), interleaved A/B for the
release comparison, and an equivalence call only when the whole CI lies inside
the pre-declared ±3 % margin (`bench-phase3-compare.py --ci --margin-pct 3`).

## 6. What Layer D must NOT do

- No number from a shared CI runner, a container with a shared kernel, or QEMU
  TCG may be presented as production throughput or latency.
- No saturating run may be reported as "enforcement verified" without the
  positive/negative controls and the attributable counters of §4.
- No optimization may be applied to production code as part of this phase.

## 7. Blocker summary (as of 2026-12-11)

| Requirement | Dev container (instabox, `6.18.60-instabox`) |
| --- | --- |
| `nfnetlink_queue` | **absent** — `# CONFIG_NETFILTER_NETLINK_QUEUE is not set`, no module; `nft` cannot install `queue to 0` (`ENOENT`) |
| privilege | available (`sudo` works when the caller is not `NoNewPrivs`) |
| `nft`/`ip`/netns/conntrack | available |
| `iperf3` | missing |
| `perf` | missing (Go pprof still usable) |
| verdict | **BLOCKED** — `evidence/perf-phase3/layer-d/preflight-this-host.txt` |

The next step is a dedicated host or VM with a stock distribution kernel (any
Debian/Ubuntu kernel ships `nfnetlink_queue`) plus `iperf3`; provisioning paid
infrastructure requires the maintainer's approval first.

### 7.1 Partial execution on a shared runner (2026-12-11)

Because the free stock-kernel GitHub runner is the only environment reachable
from this workstation that has a real NFQUEUE, the plan was executed there in
full: four paths × 42 points (native, nft) or 60 points (v031, main) × 5
repetitions = 210 / 300 repetitions per shard, plus the controls. That run is
`evidence/perf-phase3/layer-d/runner-48741656478/` and is reported in
`docs/design/performance-phase3-layer-d-results.md`.

It is **runner-grade**: per §6 none of its numbers may be presented as production
throughput or latency, and per §1 the acceptance gate still requires a dedicated,
idle host. What it does establish is the functional gate (real kernel queue, real
verdicts, real `queue_user_dropped` losses, enforcement that stays fail-closed
under saturation, controls that cannot be explained by an absent listener), and
it produces the baseline curves the dedicated run has to confirm — plus two
findings for follow-up: `queue_maxlen` is not the limiter (the kernel drops the
backlog toward userspace, not the queue), and the daemon's overflow counter does
not account for the IPv6 queue.

### 7.2 Overload validation (2026-12-11)

The same runner also executes the four-cause overload validation the matrix could
not reach (`--points exhaust`, job *layer D overload validation*): the listener
running under 2000 Mbit/s of 64-byte UDP, the listener SIGSTOPped with
`queue_maxlen` 4, the listener SIGKILLed with the rule left installed, and both
recoveries (SIGCONT on the same daemon, a fresh process after the kill). Each
phase records the kernel's own counters, the queue rule's packet counter, and
the positive/negative controls, and a phase that produces no signal fails the
run. Run `48794894697` →
`evidence/perf-phase3/layer-d/overload-48794894697/`, reported in
`docs/design/performance-phase3-layer-d-results.md` §8; it is runner-grade
functional evidence (per §6 no throughput claim), and it is what makes the
`queue_dropped` half of §4's attribution requirement measurable.
