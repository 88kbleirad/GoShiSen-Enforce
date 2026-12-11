# Performance — Phase 3 Measurement (Baseline and Bottlenecks)

**Status: layers A–C complete (measured, reproducible). Layer D and saturation
validation were executed on a shared runner only — runner-grade, relative-only,
and NOT acceptance evidence (§6); the acceptance gate still requires a dedicated
host, so Phase 3 is not complete.** Results:
`docs/design/performance-phase3-layer-d-results.md`.
This is a measurement phase: no production code changed. Every number below
comes from raw logs under `evidence/perf-phase3/`, produced by
`scripts/bench-phase3.sh` and reduced by `scripts/bench-phase3-compare.py`.

Baseline tree: `main` @ `aa392e3` (+ benchmark-only additions, see §12).
Comparison release: `v0.3.1` @ `13f930c` (clean worktree).

## Status register (2026-12-11)

| Phase 3 item | Status | Where the evidence is |
| --- | --- | --- |
| Microbenchmarks (layers A–C: baseline, profile, bottleneck) | **complete** | §2–§5, `evidence/perf-phase3/` |
| Layer D on a shared stock-kernel runner | **complete within its documented scope** (runner-grade, relative-only — not acceptance) | `docs/design/performance-phase3-layer-d-results.md`, `evidence/perf-phase3/layer-d/runner-48741656478/` |
| Kernel queue exhaustion validation (the four overload causes) | **complete** (verified: `queue_dropped > 0` with a stopped listener, checks green in CI) | results §8, `evidence/perf-phase3/layer-d/overload-*/` |
| Dedicated-host performance validation | **deferred — hardware-dependent gate** (BLOCKED here: needs an idle host with a stock kernel and a NIC in the path; the dev container has no `nfnetlink_queue`, and a shared runner cannot satisfy design §1/§6) | design §7 blocker summary, `scripts/bench-layer-d-preflight.sh` |
| Physical NIC validation (topology T2) | **deferred — hardware-dependent gate** (BLOCKED here: every executed run is namespaces + veth, T1, with no NIC in the path) | design §2, each `manifest.txt` |
| NFQUEUE overflow observability (per-instance metric) | **complete** — every bound queue (`queue_num`, `queue_num+1`) is accounted against its own baseline, verified for both families against the kernel's counters | architecture §6.4, `docs/design/performance-phase3-layer-d-results.md` §9 Task 2 |

No row above is production evidence: per design §6, no throughput or latency
number from a shared runner, a container with a shared kernel, or an emulated
NIC may be presented as production performance. The performance claims that
hold are relative ones (§2–§5, §8 of the Layer D results).

## 0. Scope, and what is *not* claimed

| Layer | Scope | State |
| --- | --- | --- |
| A | Packet parsing (IPv4/IPv6 × TCP/UDP, ext. header, truncated) | **complete** |
| B | Policy engine (rule counts 1/10/100/1000, first/last/no-match, stateful) | **complete** |
| C | Userspace pipeline (attrs → parse → conntrack state → decide → metrics → verdict), audit gate | **complete** |
| D | End-to-end NFQUEUE: pps, RTT percentiles, queue occupancy/overflow, CPU/RSS under load, saturation, recovery | **partially executed**: runner-grade on a shared stock-kernel host (design §7.1–7.2, results doc §3–§8); **acceptance BLOCKED** — no dedicated host with a NIC in the path (§6, status register) |

Not claimed anywhere in this document: end-to-end firewall throughput, packets
per second through the kernel path, latency under load, saturation behaviour, or
recovery after overload. Those need layer D and are explicitly marked NOT RUN.
Microbenchmark `ns/op` is a single-core, in-process figure.

## 1. Environment (identical for the three runs)

| Axis | Value |
| --- | --- |
| Host | instabox container; the benchmarks and the two release runs were run unprivileged (`CapEff=0`). `sudo` is available, but the kernel cannot queue a packet at all, which is why layer D is blocked (§6) |
| CPU | AMD EPYC (host model line), 4 vCPU, 8 155 548 kB RAM |
| Kernel | Linux 6.18.60-instabox x86_64 |
| Go | go1.27.4 linux/amd64 |
| Measurement | `taskset -c 2`, `-benchtime=1s`, `-count=7`, `-benchmem`, `-run '^$'` |
| Effective parallelism | affinity is one CPU, so `GOMAXPROCS=1` (verified: `taskset -c 2 nproc` → 1; benchmark names carry no `-N` suffix) |
| Load | `loadavg_before/after` recorded per run in each `manifest.txt` (0.10 → 0.97) |

The host is a shared container: absolute values are host-specific and only
comparable to the other runs in this directory (§7). Manifests:
`evidence/perf-phase3/{main-aa392e3,main-aa392e3-r2,v0.3.1}/manifest.txt`.

## 2. Method

- **Harness** `scripts/bench-phase3.sh` writes, per run, `manifest.txt`
  (host, commit, dirty state, pin, count, benchtime, regex, loadavg) and the raw
  `go test -bench` output per package. `--repo DIR` measures a different
  checkout with the same harness — that is how `v0.3.1` was measured.
- **Reduction** `scripts/bench-phase3-compare.py`: median, population σ,
  coefficient of variation, the 3σ rule from `docs/design/performance.md`, and
  (`--ci`) the 95 % bootstrap CI of the median difference (10 000 resamples,
  fixed seed).
- **Noise floor**: the *same* revision was measured twice
  (`main-aa392e3` vs `main-aa392e3-r2`, 41 benchmark rows). 5 of 41 rows are
  flagged "moved" by the 3σ rule at deltas of +1.5 %…+3.1 %. Any single-run
  delta below ~3 % is therefore **not** interpretable on this host; the
  interleaved A/B in §7 is the tie-breaker for the v0.3.1 comparison.
- **Interleaving** for the release comparison: 3 rounds of 4 alternating
  samples per side (`-benchtime=300ms`), so drift in the shared host affects
  both sides equally.
- Comparison validity: the benchmark bodies common to both trees are identical
  (only appended benchmarks and the import block differ — `deletions=0` for
  every shared benchmark file, `compare/benchmark-code-parity.txt`), so the two
  sides run the same code under the same policy fixtures.
- **What the sample size supports.** The 3σ rule and a CI ask different
  questions, and neither rescues a sequential design on this host. The
  bootstrap CI over the *same-revision* noise floor excludes 0 for 4 of 14
  benchmark rows (`compare/noise-floor-packet-ci.txt`), including
  `PipelineNewAccept` at −2.9 % with CI [−11.20, −4.00] ns. A 7×1 s run on a
  shared host therefore cannot attribute a few-percent shift to a revision:
  run-to-run drift alone produces "significant" differences of that size.
  What this design *does* support:
  - **Large effects** (the rule walk at ≈6.5 ns/rule, a 326× rule-position
    factor, a 70 µs eviction scan, 23 % of CPU in two clock reads): far outside
    the floor, with per-cell σ ≤ 1 % of the median.
  - **Equivalence**, when claimed, is claimed against a *pre-declared*
    margin (±3 %, the measured noise floor) with the two-one-sided-test shape:
    only a CI that lies **entirely inside** (−margin, +margin) is reported as
    `equivalent`; a CI entirely above +margin is a `regression`; anything else
    is `inconclusive`. `scripts/bench-phase3-compare.py --ci --margin-pct 3`
    prints that call per row. On this data the sequential 7-run design
    demonstrates equivalence for only 1 of 14 rows *between two runs of the same
    revision* — its intervals are wider than the margin it would have to sit
    inside. **No detected regression is therefore not demonstrated
    equivalence**, and the report keeps the two apart: across the five
    interleaved release-comparison rows (§7) two are `equivalent` and three are
    `inconclusive`; across the 14 sequential noise-floor rows, one is
    `equivalent` even though nothing changed.

## 3. Layer A — packet parsing

| Benchmark | med ns/op | σ | MB/s | B/op | allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: |
| ParseIPv4TCP | 15.63 | 0.24 | 2559 | 0 | 0 |
| ParseIPv4UDP | 15.95 | 0.38 | 1756 | 0 | 0 |
| ParseIPv6TCP | 17.16 | 0.11 | 3497 | 0 | 0 |
| ParseIPv6UDP | 16.23 | 0.21 | 2957 | 0 | 0 |
| ParseIPv6TCPHopByHop (8-byte ext header) | 16.99 | 0.30 | 4002 | 0 | 0 |
| ParseIPv4Truncated (negative path) | 11.60 | 0.47 | — | 0 | 0 |

IPv6 costs ~1.5 ns more than IPv4 (address copy, no v4 fast path); one
extension header is **not** measurably more expensive than none (Δ 0.2 ns,
inside σ), i.e. the ext-header walk is not a bottleneck at any realistic
header count. Parsing is ~64 M packets/s per core and allocates nothing.
Raw: `evidence/perf-phase3/main-aa392e3/packet.txt`.

## 4. Layer B — policy engine

### 4.1 Rule-count scaling (stateless, single ACCEPT rule per port, tail DROP)

| rules | first-rule match | last-rule match | tail DROP rule | no match (default DROP) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 14.72 | 14.91 | 20.54 | 19.63 |
| 10 | 14.84 | 73.41 | 80.56 | 79.92 |
| 100 | 14.73 | 679.4 | 682.1 | 680.6 |
| 1000 | 14.70 | 6563 | 6590 | 6602 |

(main, median of 7 runs, ns/op; σ ≤ 4.1 for every cell. `rules=N` is the
fixture name: N per-service ACCEPT rules on consecutive ports plus one tail
DROP rule, so the walk is N+1 rules; the paths are the first rule, the last
per-service rule, the tail DROP rule, and no match.)

Marginal cost per walked rule: 6.51 / 6.71 / 6.56 ns for 10 / 100 / 1000
rules — **linear, ~6.5 ns per rule, no index**. A first-rule match is flat at
~14.7 ns for every size, so the walk is the only cost. The pre-existing
`BenchmarkDecideLargePolicy` (202 rules, last-rule match) measures 1324 ns,
consistent with 6.5 ns/rule.

### 4.2 Stateful paths

| Benchmark | med ns/op | σ |
| --- | ---: | ---: |
| DecideSmallPolicyNew | 26.27 | 0.41 |
| DecideSmallPolicyEstablished | 20.54 | 0.39 |
| DecideNoMatchDefaultDrop | 20.16 | 0.09 |
| KingProcessNewAccept | 105.5 | 0.76 |
| KingProcessEstablished | 65.5 | 0.26 |
| TupleKey (phase-2 optimization) | 3.99 | 0.02 |
| DecideEstablishedRulePosition/established-first (1000 rules) | 20.53 | 0.09 |
| DecideEstablishedRulePosition/established-last (1000 rules) | **6689** | 270 |
| DecideStatefulVsStateless/stateful (last of 1000) | 6662 | 38.6 |
| DecideStatefulVsStateless/stateless (last of 1000) | 6591 | 30.3 |

Two facts matter:

- **Rule position dominates the stateful path.** An ESTABLISHED reply costs
  20.5 ns when the ESTABLISHED rule is first and 6689 ns when it is last in a
  1000-rule policy — a 326× difference on the packet type that carries the bulk
  of a long-lived flow.
- **The state matcher itself is nearly free**: the same 1000-rule list with and
  without `StateMask` on the matching rule differs by 71 ns (1 %), i.e. the
  single-bit test is not the cost; the walk is.

## 5. Layer C — userspace pipeline

Pipeline = attribute decode → parse → `applyCTInfo` → `King.Process` →
metrics → verdict build. The `Pipeline*` rows stop at the verdict and touch no
socket; `HandlePacketNewAccept` also builds the netlink verdict message against
the in-test fake socket, so no syscall is included anywhere in this table.

| Benchmark | med ns/op | σ | B/op | allocs/op |
| --- | ---: | ---: | ---: | ---: |
| PipelineNewAccept | 273.0 | 1.7 | 0 | 0 |
| PipelineEstablishedReply | 221.5 | 7.1 | 0 | 0 |
| PipelineNewDrop | 222.7 | 5.1 | 0 | 0 |
| PipelineMetricsOnly | 11.70 | 0.15 | 0 | 0 |
| PipelineIPv6NewAccept | 274.5 | 17.1 | 0 | 0 |
| PipelineLargePolicyNewAccept (1000-rule tail) | 7256 | 227 | 0 | 0 |
| HandlePacketNewAccept (receive-loop accounting + verdict build) | 272.4 | 7.9 | 0 | 0 |
| PipelineLatencyPercentiles | p50 0.270 / p95 0.271 / p99 0.281 µs | — | 42 | 0 |

- **Zero allocations** on every pipeline benchmark; the allocation profile is
  empty apart from pprof's own buffers
  (`evidence/perf-phase3/main-aa392e3/profiles/pipeline.mem.top.txt`).
- Single-core decision capacity: 1/273 ns ≈ **3.66 M packets/s** for a small
  policy; 1/7.256 µs ≈ 138 k packets/s for the worst case above. This is the
  in-process path only — §0.
- IPv6 ≈ IPv4 (Δ 0.5 %, inside σ).
- The 1000-rule pipeline is 26× the small-policy pipeline, and ~6.5 µs of those
  7.26 µs is the rule walk from §4.1: at this policy size the engine, not the
  parser or the IPC, is the pipeline.
- **Latency**: the in-process distribution is a single operating point
  (no offered-load sweep). A real RTT/throughput curve needs layer D.

### 5.1 Audit gate (`log: true` rules)

`flowAudit.first` runs inside the decider for every packet whose verdict carries
`Log` (`internal/app/app.go`), i.e. only for rules that opt into auditing.
Measured on the production implementation (`internal/app/logaudit_bench_test.go`,
median of 5, pinned):

| Case | med ns/op |
| --- | ---: |
| hit — flow already audited (steady state) | 32 |
| new flow, table saturated, max=256 | 5 236–6 193 |
| new flow, table saturated, max=1024 | 18 111–19 371 |
| new flow, table saturated, **max=4096 (production bound)** | **69 416–71 825** |

The sink of the once-per-flow log line is bounded (`maxAuditedFlows/auditFlowTTL`
≈ 13.7 lines/s), but the *eviction* that keeps it bounded is O(max) and runs
under `flowAudit.mu`, which both socket goroutines share (§9 B2).

Under concurrency and high flow cardinality (unpinned, `GOMAXPROCS` set by the
benchmark — `evidence/perf-phase3/audit-concurrency.txt`):

| Case | median ns/op | note |
| --- | ---: | --- |
| hit, hot keys = 1 / 1024 / 4096 | 57 / 58 / 60 | flat: cardinality does not slow the lookup |
| new flow, saturated, 1 goroutine | 71 500 | one full-table scan per call |
| new flow, saturated, 2 goroutines | 143 216 | per-op cost **doubles**: the scan holds the lock, so the second goroutine only queues |
| new flow, saturated, 4 goroutines | 202 849–212 686 | 3× single-goroutine latency; aggregate throughput stays ~14 k/s |
| mixed, 1 new flow per 10 audited packets | 7 268–7 591 | amortized |
| mixed, 1 new flow per 100 audited packets | 754–782 | amortized — **~2.8× the whole 273 ns pipeline** |

The mixed numbers are the ones that matter for a real deployment: a policy with
a `log: true` rule, a saturated table and one new flow per 100 audited packets
pays ≈0.76 µs *per packet* on top of the decision. The `hit-ratio` metric the
benchmark reports (0.90 and 0.99) confirms the mix actually measured.

### 5.2 Profiles (main, 2.4 s CPU profile per benchmark)

| Profile | Shape |
| --- | --- |
| `pipeline.cpu.top.txt` (273 ns/op) | `time.runtimeNow` 15.0 % + `runtime.nanotime` 8.2 % (two clock reads per packet), `evaluate` 9.4 % flat, `sync/atomic.(*Int32).Add` 6.4 %, `sync.Mutex.Unlock` 6.0 %, `parseNFQueueAttrs` 5.2 %, `Snapshot.Decide` 4.3 %, `maps.memHashAES` 4.3 %; `ObservePacket` 8.2 % cum, `King.evalReadOnly` 21.5 % cum |
| `king.cpu.top.txt` (105.5 ns/op) | `sync/atomic.(*Int32).Add` 13.6 % + `sync.RWMutex.Lock` 10.5 % (accepted-set lock), `maps.memHashAES` 8.8 %, `putSlotSmall` 10.1 % cum, `newTupleKey` 3.9 %, `Decide` 7.0 % flat |
| `rules1000.cpu.top.txt` (6563 ns/op) | `Rule.matches` 44.7 % flat (69.3 % cum), `Prefix.Contains` 23.3 %, `Snapshot.Decide` 30.3 % flat |

## 6. Layer D — end-to-end NFQUEUE: NOT RUN

Prerequisites on this host (recorded in
`evidence/perf-phase3/layer-d/env.txt`): the box **does** provide root
(`sudo` works, `sudo id` returns uid 0) and `nft` 1.1.7, `ip`, netns and
conntrack are present — but the kernel was built without NFQUEUE:
`/proc/config.gz` has `CONFIG_NETFILTER_NETLINK_QUEUE is not set`
(`CONFIG_NF_TABLES=y`, `CONFIG_NF_CONNTRACK=y`), there is no
`nfnetlink_queue` module in `/lib/modules/6.18.60-instabox/`, and
`modprobe nfnetlink_queue` fails. Privilege is therefore **not** the blocker;
the kernel is, and it cannot be changed from inside the box. The root-gated
integration suite skips even as root, with the reason recorded in
`evidence/perf-phase3/layer-d/prereq-skip.txt`:

```
--- SKIP: TestQueueOverflowKernelDrop (0.09s)
    overflow_test.go:37: nftables queue rule failed (NFQUEUE unavailable):
      Could not process rule: No such file or directory  (queue to 0)
```

Also missing: **no traffic generator** (`iperf3` absent; the repo's
`tests/integration/probe` can drive TCP/UDP flows but is the harness, not a
load generator) and **no `benchstat`** (the comparison script covers median,
σ, the 3σ rule and bootstrap CIs instead).

Consequently NOT RUN, and **not** substituted by microbenchmarks:

| Layer D quantity | Why it needs layer D |
| --- | --- |
| Packets/s and throughput (TCP/UDP, IPv4/IPv6) | netlink round trip + kernel copy, neither in the pipeline bench |
| RTT and latency percentiles through the queue | in-process p50/p95/p99 (§5) excludes kernel scheduling |
| Queue occupancy, `queue_dropped`/`queue_user_dropped` under saturation | `/proc/net/netfilter/nfnetlink_queue`, a hook, and a kernel with NFQUEUE |
| Queue lengths 256 / 1024 / 4096 | `queue_maxlen` (config range 1..65535, default 1024) |
| CPU/RSS under offered load, recovery after load decreases | needs the real socket and a generator |
| Overload never yields an unauthorized ACCEPT | `tests/integration/overflow_test.go` (needs NFQUEUE) |

The enforcement-correctness half of that last row is covered without a kernel
queue by `TestFailClosedNeverRequestsFailOpen` and `TestEvaluatePanicSafety`
(`internal/packet/capture_test.go`); load-driven overflow evidence is only
available where NFQUEUE exists.

**Candidate environments, ranked** (none of them used here):

1. A dedicated Linux host or VM whose kernel has `nfnetlink_queue` (any stock
   Debian/Ubuntu kernel does) with `iperf3` — the only environment that yields
   production-representative pps/RTT. The repo's own privileged CI job
   (`integration (real netns lab, privileged)`, ubuntu-24.04) proves such a
   kernel exists and the netns lab runs there, but a CI runner is shared and
   time-boxed, so its numbers are not throughput evidence.
2. The in-repo QEMU OpenWrt lab (`scripts/lab.sh`, CI job `openwrt e2e (QEMU
   lab, privileged)`) — NFQUEUE works inside the guest, but under QEMU TCG the
   numbers measure emulation: usable for correctness/saturation *shape*, never
   for throughput or latency claims.
3. A cloud VM from a provider that allows nested/`NET_ADMIN` networking — same
   requirement as (1): the kernel must expose NFQUEUE.

`sudo`-in-a-container or Docker cannot fix this: the missing code is in the
kernel, not in the namespace.

The reproducible specification for such a host — requirements table, two
topologies, provisioning commands, the measurement matrix with its
positive/negative controls, and where to store results — is
`docs/design/performance-phase3-layer-d.md`, and the executable gate is
`scripts/bench-layer-d-preflight.sh` (exit 0 = the host can run Layer D). On
this host it reports BLOCKED with the functional reason (`nft` cannot install
`queue to N`): `evidence/perf-phase3/layer-d/preflight-this-host.txt`.

## 7. `v0.3.1` vs `main` under equivalent conditions

Both sides: same harness, same pin, same count, same fixtures; common benchmark
bodies byte-identical. Full tables:
`evidence/perf-phase3/compare/v0.3.1-vs-main-{packet,policy}.txt`.

7-run comparison (9 common packet + 7 common policy benchmarks): the only rows
the 3σ rule flags are `PipelineNewAccept` +3.1 % and `DecideLargePolicy`
−1.1 % — both inside the ±3.1 % noise floor measured between two identical
revisions (§2). The bootstrap CI agrees with the flag and is just as
uninformative: `PipelineNewAccept` +3.9…+10.9 ns *excluding* 0, while the
same-revision noise floor (a run that moves nothing) flags the same benchmark
at −2.9 % with CI [−11.2, −4.0] ns (`compare/noise-floor-packet-ci.txt`). The
sequential design is not used for the equivalence call below.

Interleaved A/B (12 samples/side, 3 alternating rounds of 4,
`evidence/perf-phase3/compare/interleaved-*.txt`), with the pre-declared ±3 %
margin (±7.9 ns on a 265 ns median) applied to the CI:

| Benchmark | v0.3.1 | main | Δ | 95 % CI of Δ | margin ±3 % | call |
| --- | ---: | ---: | ---: | --- | ---: | --- |
| PipelineNewAccept | 264.70 | 261.35 | −1.3 % | [−13.35, +1.35] ns | ±7.9 ns | **inconclusive** |
| DecideSmallPolicyNew | 26.77 | 26.23 | −2.1 % | [−1.72, +0.25] ns | ±0.8 ns | **inconclusive** |
| KingProcessNewAccept | 109.30 | 108.60 | −0.6 % | [−3.75, +1.15] ns | ±3.3 ns | **inconclusive** |
| KingProcessEstablished | 67.05 | 67.34 | +0.4 % | [−1.19, +1.64] ns | ±2.0 ns | **equivalent** |
| TupleKey | 4.12 | 4.07 | −1.2 % | [−0.08, +0.01] ns | ±0.1 ns | **equivalent** |

Toolchain stability of these numbers: the Phase 3 runs above were taken under
**go1.27.4** (the pin at the time). Re-measuring the same tree under the
go1.27.5 pin that the repo now carries (a separate security change, PR #263)
moves nothing outside the floor — pinned, interleaved, 12 samples/side:
`PipelineNewAccept` 268.15 → 273.65 (+2.1 %, CI [−12.00, +19.25] ns),
`HandlePacketNewAccept` 287.10 → 290.70 (+1.3 %, CI [−4.25, +9.20] ns),
`KingProcessNewAccept` 110.90 → 112.70 (+1.6 %), all "within noise" with CIs
that include 0 (`compare/interleaved-toolchain-*.txt`). The report's numbers
are therefore not tied to the toolchain that has just been replaced.

**Conclusion: no performance regression from `v0.3.1` to `main` was detected
in layers A–C on this host.** That is *not* the same claim as equivalence: at
the pre-declared ±3 % margin only two rows (`KingProcessEstablished`,
`TupleKey`, both tree-shape-identical code) demonstrate equivalence, the rest
are inconclusive because their intervals are wider than the margin, and the
sequential 7-run design cannot demonstrate ±3 % equivalence at all (§2). A
regression larger than the margin would have shown as `regression`; a
regression smaller than the margin would be invisible to this design and is
not excluded. The one per-packet difference in this range is real but
sub-noise: `handlePacket` adds one atomic increment (`VerdictsAttempted`, commit
`c1c9b9a`, so that `VerdictsSent` counts delivered verdicts only). The remaining
`v0.3.1..main` changes are startup/recovery/API paths, off the per-packet path.

## 8. Historical claims verified

`docs/design/performance.md` (Phase: baseline → optimize, measured on a 12-thread
i5-11400H, unpinned, 3 runs) against this host:

| Claim (then) | Now | Reading |
| --- | ---: | --- |
| King.Process NEW accept 103 ns | 105.5 | consistent |
| King.Process ESTABLISHED 53 ns | 65.5 | different host/clock; same order |
| tupleKey 4.4 ns | 3.99 | consistent |
| Pipeline NEW accept 253 ns | 273.0 | +8 %, different host, unpinned vs pinned |
| Pipeline metrics-only 15.8 ns | 11.70 | faster |
| Decide 200 rules 2035 ns | 1324 | faster (rule walk unchanged; host) |
| Parse IPv4 TCP 17.9 ns | 15.63 | faster (unchanged code) |
| Latency p50/p95/p99 0.306/0.31/0.48 µs | 0.270/0.271/0.281 | consistent |
| "~3.9 M packets/s single-core" | 3.66 M packets/s | consistent |
| "zero allocations on the full decision pipeline" | 0 allocs/op on every pipeline bench; empty alloc profile | **confirmed** |

Hosts differ, so these are order-of-magnitude checks of the claims, not
reproductions of the original numbers; the zero-allocation claim is the one that
reproduces exactly.

## 9. Ranked bottlenecks (observation → hypothesis → evidence → alternatives)

Ranked by "how much worse than the 273 ns pipeline this can make a packet,
multiplied by how ordinary the trigger is": B1 (any policy with hundreds of
rules, walked per packet) > B2 (a `log: true` rule plus 4096 flows in 5
minutes — conditional, but its measured worst case is the largest single
number in this report and it serializes both deciders) > B3 (every packet) >
B4 (every stateful packet) > B5 (every audited packet). B1 and B2 are the two
worth fixing first; the rest are refinements.

### B1 — The rule walk is linear; a stateful rule at the tail of a large policy costs 6.7 µs **high confidence**

- **Observation**: `DecideEstablishedRulePosition` 20.5 ns (rule first) vs
  6689 ns (rule last) in a 1000-rule policy; `DecideRuleScale` last-match
  6563 ns at 1000 rules.
- **Hypothesis**: `Snapshot.Decide` is a first-match linear scan
  (`for _, r := range s.rules`), so every packet pays a per-rule test until its
  rule is reached; `Rule.matches` evaluates protocol → src/dst prefix → ports →
  state, and there is no index.
- **Evidence**: linear scaling across 1/10/100/1000 rules (6.51/6.71/6.56 ns per
  extra rule); the rules1000 profile puts 44.7 % flat in `Rule.matches` and
  23.3 % in `Prefix.Contains`.
- **Alternatives**: (a) it is `Prefix.Contains` rather than the walk — rejected:
  the first-rule match is flat at ~14.7 ns at every size, so per-rule cost is
  what scales, not a policy-size-dependent constant; (b) it is the state matcher
  — rejected by `DecideStatefulVsStateless` (71 ns, 1 %); (c) malloc pressure —
  rejected, 0 allocs/op at every size.
- **Reproduce**: `go test -run '^$' -bench 'BenchmarkDecideRuleScale|BenchmarkDecideEstablishedRulePosition' -benchmem ./internal/policy`.

### B2 — `flowAudit` eviction is O(max) under a shared mutex: 70 µs per new flow when saturated **high confidence in the number, conditional trigger**

- **Observation**: a new audited flow costs 5.2–6.2 µs at `max=256`,
  18.1–19.4 µs at 1024, 69.4–71.8 µs at the production `maxAuditedFlows=4096`
  (~17 ns per entry).
- **Hypothesis**: `flowAudit.evictLocked` iterates the entire table (expired
  entries first, then the oldest) whenever `len(seen) >= max`, including the
  case where nothing has expired; the whole scan happens under `a.mu`, which
  both socket goroutines take.
- **Evidence**: `BenchmarkFlowAuditFirstNewFlow` with a fixed clock (no entry
  ever expires, so every insert at capacity performs the full walk) shows a
  clean linear relationship between `max` and per-op cost.
  `BenchmarkFlowAuditFirstHit` is 32 ns, so the cost is entirely the full-table
  case, not the lookup.
- **Under concurrency** (`BenchmarkFlowAuditConcurrent`, `GOMAXPROCS` = N,
  saturated table, every call a new flow): 71.5 µs at 1 goroutine, **143 µs at
  2**, 203–213 µs at 4 — the per-op cost grows with the number of deciders, i.e.
  the scan holds the lock essentially all the time and the aggregate rate stays
  flat (~14 k scans/s). Both socket goroutines are deciders, so the second one
  does not overlap with the first: it waits.
- **Under high flow cardinality**: the *lookup* does not degrade with the table
  (57 → 60 ns as the hot keys go 1 → 4096); it is the eviction scan that does,
  because a high-cardinality workload is what keeps the table saturated. Mixing
  the two the way traffic does (`BenchmarkFlowAuditMixedLoad`, hit-ratio
  reported by the benchmark): 7.3–7.6 µs per call at one new flow per 10
  audited packets, 754–782 ns at one per 100 — the last is ~2.8× the entire
  273 ns decision pipeline, amortized onto *every* packet of a `log: true` rule.
- **Alternatives**: (a) map growth/rehash — the table is pre-filled to `max`
  before timing, and B/op is ≤16; (b) the benchmark's key distribution — keys
  are distinct ports in one /24, which does not affect iteration cost;
  (c) `runtime` GC assist — profiles show no allocation on the hit path;
  (d) mutex handoff (not the scan) dominating at 2+ goroutines — possible in
  part: the 2-goroutine *median* per-op cost doubling is consistent with full
  serialization, but a queueing-only explanation cannot produce the 70 µs
  single-goroutine number, which is the scan itself.
- **Trigger**: needs a policy rule with `log: true` *and* 4096 distinct flows
  within 5 minutes (a port sweep or a busy NAT — plausible on an edge gateway).
  The gate runs only for packets whose verdict carries `Log`, so policies that
  do not use `log: true` never pay it.
- **Reproduce**: `go test -run '^$' -bench BenchmarkFlowAuditFirst -benchmem -benchtime=500ms -count=5 ./internal/app` and `go test -run '^$' -bench 'BenchmarkFlowAudit(Concurrent|HitCardinality|MixedLoad)' -benchmem -benchtime=300ms -count=5 ./internal/app`.

### B3 — Two clock reads per packet are the largest single CPU user in the pipeline profile **high confidence**

- **Observation**: `time.runtimeNow` 15.0 % + `runtime.nanotime` 8.2 % = 23.2 %
  of the pipeline CPU profile (~63 ns of 273 ns/op).
- **Hypothesis**: the decider calls `time.Now()` at entry and `time.Since(start)`
  at exit for the verdict-latency histogram (`internal/app/app.go`), i.e. two
  clock reads per packet, on every packet.
- **Evidence**: profile above; `PipelineMetricsOnly` (11.7 ns) shows the metric
  update itself is cheap, so the clock reads, not the histogram, are the cost.
- **Alternatives**: (a) sampling artifact of a 2.4 s profile on a pinned CPU —
  the two symbols are 23 % of *samples*, and no other single symbol exceeds 10 %;
  (b) a slow vDSO on this VM — possible, and it would mean the absolute cost is
  host-specific, but the two-reads-per-packet structure is not;
  (c) the benchmark's own `time.Now()` — the benchmark calls the same production
  decider shape (it replicates the closure), so the cost is the design's, not
  the harness's.
- **Reproduce**: `go tool pprof -top -nodecount=25 evidence/perf-phase3/main-aa392e3/profiles/pipeline.cpu.prof`.

### B4 — Accepted-set lock + map hash per stateful packet **high confidence (single-socket)**

- **Observation**: `KingProcessNewAccept` 105.5 ns, `KingProcessEstablished`
  65.5 ns, against 26.3 / 20.5 ns for the same decisions on the snapshot alone.
- **Hypothesis**: `King.Process` runs `IsAccepted` (RWMutex RLock + map lookup
  of a 24-byte struct key) on every stateful packet and `MarkAccepted`
  (RWMutex Lock + map insert) on every NEW accept — `sync.RWMutex` atomics and
  `memHashAES` dominate the profile.
- **Evidence**: `king.cpu.top.txt`: `atomic.Add` 13.6 %, `RWMutex.Lock` 10.5 %,
  `memHashAES` 8.8 %, `putSlotSmall` 10.1 % cum, `newTupleKey` 3.9 %.
- **Alternatives**: (a) the decision itself — rejected, `Decide` is 26.3 ns and
  the profile shows the lock/hash nodes as leaf costs; (b) map growth — the
  bench reuses one tuple, so the map stays size 1; (c) contention — **not
  measured**: with `GOMAXPROCS=1` this profile cannot show the two-socket
  contention case, which is a layer D/D-adjacent limitation (§11).
- **Reproduce**: `go tool pprof -top -nodecount=25 evidence/perf-phase3/main-aa392e3/profiles/king.cpu.prof`.

### B5 — Per-packet metrics and the audit gate **medium-high confidence**

- **Observation**: `PipelineMetricsOnly` 11.7 ns and `observePacket` 8.2 % cum in
  the pipeline profile; the audit gate is 32 ns/packet for `log: true` matches.
- **Hypothesis**: `metrics.Registry.ObservePacket` takes one mutex per packet
  (`Mutex.Unlock` 6.0 % in the pipeline profile); the audit gate adds a mutex and
  a map lookup on the same shared structure per audited-match packet.
- **Evidence**: table in §5.1, profile in §5.2.
- **Alternatives**: the metrics cost may be dominated by histogram bucket lookup
  rather than the mutex — the profile cannot separate them at this resolution;
  one counter measurement (`mutex` contention etc.) would be needed under
  multiple goroutines, which layer D provides.

## 10. Recommended optimization experiments (not applied — this phase measures)

Each names the measurement that would confirm it, on the same harness.

1. **Index the rule list** by (protocol, dst_port) with an order-preserving
   candidate list, falling back to the full walk for prefix-only rules.
   *First-match invariant*: the candidate list must be produced in ascending
   rule order and iterated in that order, so the first candidate that matches is
   the same rule the linear scan would select — including when two rules match
   the same packet and only the earlier one is reached by the index.
   *Semantics check before any timing*: a differential test over a packet corpus
   (every rule as the intended match, plus prefix/port/state overlaps) asserting
   `indexed(p).RuleID == linear(p).RuleID` and equal `Action` for all `p`.
   *Confirm*: `BenchmarkDecideRuleScale/*/last`, `DecideEstablishedRulePosition`.
2. **Move stateful rules to the front at compile time** only for packet classes
   they can match (an ESTABLISHED/RELATED rule cannot match a stateless packet),
   never across a rule that can match the same class.
   *First-match invariant*: the hoist is admissible exactly when no rule moved
   across another rule whose match set intersects the moved rule's; the INVALID
   drop and any catch-all must keep their relative order.
   *Semantics check before any timing*: the same differential test as (1),
   over packets of every class (stateless, NEW, ESTABLISHED/RELATED, INVALID).
   *Confirm*: `DecideEstablishedRulePosition` (expect ~6689 → ~21 ns at 1000
   rules).
3. **Make audit eviction incremental**: evict a bounded number of entries per
   insert (e.g. a ring/LRU or an expired-scan budget) instead of a full-table
   walk under the lock; on failure, skip the log line rather than scan.
   *Confirm*: `BenchmarkFlowAuditFirstNewFlow/max=4096` (expect 70 µs → O(1)).
   *Risk*: the audit-rate bound and the memory cap must be preserved; a
   ring-buffer design changes which flows are audited (never the verdict).
4. **Cut one clock read per packet**: keep `time.Now()` for the histogram, but
   drop the second (or sample the latency 1-in-N). *Confirm*:
   `BenchmarkPipelineNewAccept` minus ~30 ns, plus a histogram-accuracy check.
   *Risk*: changes an observability contract (p99 accuracy).
5. **Shard the accepted set** (per-family or hash-bucket maps with per-shard
   locks) or replace the write path with a copy-on-write/sync.Map mix.
   *Confirm*: `KingProcessNewAccept`, plus a two-goroutine variant of the same
   benchmark to expose contention. *Risk*: more state to keep correct under
   reload; the phase-2 denial-of-permission invariants must not move.
6. **Hoist `Prefix.Contains`** out of the per-rule test where the rule set is
   immutable (profile shows 23.3 % of the walk). *Confirm*: rules1000 profile.

## 11. Remaining limitations

- **Layer D only on a shared runner** (§6, design §7.1–7.2): that execution gives
  relative pps, queue occupancy and both overflow counters, the four overload
  causes — including the kernel-queue-exhaustion case (`queue_dropped > 0`) — and
  the positive/negative controls
  (`docs/design/performance-phase3-layer-d-results.md` §2, §8). It is
  runner-grade: per design §6 none of it may be presented as production
  throughput or latency. RTT exists only as the daemon's verdict-latency bucket
  bounds (no `--trip-times`), RSS was flat at ≈15.5 MiB across the matrix rather
  than a dedicated memory-growth test, and the dedicated-host sweep is still
  open.
- **Single-socket, single-CPU model** for the layer A–C tables: `GOMAXPROCS=1`
  by pinning. Contention between the two per-family socket goroutines is
  therefore **not** in those numbers; the audit gate was measured separately
  under concurrency (§5.1, §9 B2), and the accepted-set and metrics mutexes were
  not.
- **Shared container**: the same-revision noise floor is ±3 % and its bootstrap
  CI excludes 0 on 4 of 14 rows (§2) — the drift, not the sample size, is what
  limits the sequential design. Absolute values are not portable to other
  hardware.
- **No `benchstat`** on the host; the comparison uses the repo's own
  median + σ + 3σ rule plus a bootstrap CI, both calibrated against the
  noise-floor run.
- **`v0.3.1` measured from a worktree** at tag commit `13f930c` (clean); its
  benchmark files lack the benches added in this phase, so 20 of the 27 policy
  rows have no v0.3.1 counterpart.
- **No offload interaction**: the pipeline benches assume every packet reaches
  the queue; with nftables flow offload active, established flows bypass it
  (`goshisen_flow_offload_state` is the observability for that, unchanged here).
- **Curves**: latency is a single operating point (in-process percentiles), not
  a curve against offered load; throughput is derived (1/ns), not measured.
- **Toolchain**: measured under go1.27.4, the pin in force during the runs. The
  go1.27.5 security change (PR #263) does not move the numbers
  outside the floor (§7), so no re-measurement is required for these
  conclusions — but a future report should state its toolchain.

## 12. Files (this phase)

Benchmarks (test-only; no production file changed):

- `internal/policy/engine_scale_bench_test.go` — rule counts 1/10/100/1000,
  first/last/no-match/drop, ESTABLISHED rule position, stateful vs stateless.
- `internal/packet/parser_bench_test.go` — added `BenchmarkParseIPv6UDP`,
  `BenchmarkParseIPv6TCPHopByHop`.
- `internal/packet/pipeline_bench_test.go` — added `PipelineIPv6NewAccept`,
  `PipelineLargePolicyNewAccept`, `HandlePacketNewAccept`.
- `internal/app/logaudit_bench_test.go` — audit gate hit/new-flow at three
  table bounds, plus hit-vs-cardinality, concurrent new-flow at 1/2/4
  goroutines, and the mixed-load amortization.

Harness and evidence:

- `scripts/bench-phase3.sh` (`--repo` for a release checkout),
  `scripts/bench-phase3-compare.py` (`--ci --margin-pct N` for the bootstrap
  interval and the equivalence call), `scripts/bench-layer-d-preflight.sh`
  (the Layer D gate), `docs/design/performance-phase3-layer-d.md` (its
  specification).
- `evidence/perf-phase3/main-aa392e3/` (7 runs + pprof profiles),
  `main-aa392e3-r2/` (noise floor), `v0.3.1/` (release comparison),
  `audit-concurrency.txt` (contention/cardinality/mixed load),
  `compare/` (statistical tables, CI output, benchmark-code parity,
  interleaved A/B and toolchain A/B logs), `layer-d/` (NOT RUN prerequisites).

## 13. Reproduction

```bash
# Layer A-C, main tree (7 runs, pinned to one CPU, pprof profiles)
scripts/bench-phase3.sh --label main --count 7 --pin 2 --profiles

# the same harness against a release checkout
scripts/bench-phase3.sh --repo /tmp/p3-v031 --label v0.3.1 --count 7 --pin 2 \
  --out "$PWD/evidence/perf-phase3"

# noise floor: repeat the same revision and compare
scripts/bench-phase3.sh --label main-r2 --count 7 --pin 2

# statistics (add --ci for the 95% bootstrap interval of the median difference)
python3 scripts/bench-phase3-compare.py --ci evidence/perf-phase3/main-r2/packet.txt \
        evidence/perf-phase3/main/packet.txt

# the audit gate (not part of the harness pipelines)
taskset -c 2 go test -run '^$' -bench BenchmarkFlowAuditFirst -benchmem \
  -benchtime=500ms -count=5 ./internal/app
go test -run '^$' -bench 'BenchmarkFlowAudit(Concurrent|HitCardinality|MixedLoad)' \
  -benchmem -benchtime=300ms -count=5 ./internal/app

# toolchain A/B on one tree (the go.mod pin vs the pin that replaced it)
taskset -c 2 env GOTOOLCHAIN=go1.27.4 go test -run '^$' -bench BenchmarkPipelineNewAccept \
  -benchmem -benchtime=200ms -count=4 ./internal/packet
taskset -c 2 env GOTOOLCHAIN=go1.27.5 go test -run '^$' -bench BenchmarkPipelineNewAccept \
  -benchmem -benchtime=200ms -count=4 ./internal/packet

# layer D (needs a kernel with NFQUEUE — NOT RUN here)
sudo go test ./tests/integration/ -run 'TestQueueOverflowKernelDrop' -v -count=1
```

Acceptance gates from the Phase 3 brief:

| Gate | State |
| --- | --- |
| Results reproducible | harness + per-run manifests + noise floor + parity check + CI tool; §2, §7, §13 |
| main vs v0.3.1 under equivalent conditions | §7 (byte-identical shared benches, pinned, interleaved); equivalence claimed only where the CI sits inside the pre-declared ±3 % margin — 2 of 5 interleaved rows, the rest reported as inconclusive |
| Microbenchmarks and e2e clearly separated | §0, §6 (nothing in this document is an e2e number; layer D NOT RUN) |
| Claims supported by raw evidence | `evidence/perf-phase3/` (§12), every table traced to a file |
| Enforcement correctness under saturation | **NOT RUN** — this kernel has no NFQUEUE (§6); unit-level fail-closed tests named there |
| Security invariants unchanged | no production code changed; §12 lists test-only additions. The separate S-005 toolchain remediation is PR #263, not this PR |
| Performance claims independent of the toolchain pin | §7 toolchain A/B (go1.27.4 vs go1.27.5) |
| Proposed experiments preserve first-match semantics | §10: each candidate reordering names a differential check (indexed vs linear) to run *before* any timing |
