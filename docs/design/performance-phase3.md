# Performance — Phase 3 Measurement (Baseline and Bottlenecks)

**Status: layers A–C measured (unprivileged, reproducible); layer D NOT RUN on
this host.** This is a measurement phase: no production code changed. Every
number below comes from raw logs under `evidence/perf-phase3/`, produced by
`scripts/bench-phase3.sh` and reduced by `scripts/bench-phase3-compare.py`.

Baseline tree: `main` @ `aa392e3` (+ benchmark-only additions, see §12).
Comparison release: `v0.3.1` @ `13f930c` (clean worktree).

## 0. Scope, and what is *not* claimed

| Layer | Scope | State |
| --- | --- | --- |
| A | Packet parsing (IPv4/IPv6 × TCP/UDP, ext. header, truncated) | measured |
| B | Policy engine (rule counts 1/10/100/1000, first/last/no-match, stateful) | measured |
| C | Userspace pipeline (attrs → parse → conntrack state → decide → metrics → verdict), audit gate | measured |
| D | End-to-end NFQUEUE: pps, RTT percentiles, queue occupancy/overflow, CPU/RSS under load | **NOT RUN** (§6) |

Not claimed anywhere in this document: end-to-end firewall throughput, packets
per second through the kernel path, latency under load, saturation behaviour, or
recovery after overload. Those need layer D and are explicitly marked NOT RUN.
Microbenchmark `ns/op` is a single-core, in-process figure.

## 1. Environment (identical for the three runs)

| Axis | Value |
| --- | --- |
| Host | instabox container, uid 1000, **no effective capability** (`CapEff=0`), no `CAP_NET_ADMIN` |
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
  coefficient of variation, and the 3σ rule from `docs/design/performance.md`.
- **Noise floor**: the *same* revision was measured twice
  (`main-aa392e3` vs `main-aa392e3-r2`, 41 benchmark rows). 5 of 41 rows are
  flagged "moved" by the 3σ rule at deltas of +1.5 %…+3.1 %. Any single-run
  delta below ~3 % is therefore **not** interpretable on this host; the
  interleaved A/B in §7 is the tie-breaker for the v0.3.1 comparison.
- **Interleaving** for the release comparison: 3 rounds of 4 alternating
  samples per side (`-benchtime=300ms`), so drift in the shared host affects
  both sides equally.
- Comparison validity: the benchmark bodies common to both trees are identical
  (only appended benchmarks and the import block differ), so the two sides run
  the same code under the same policy fixtures.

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

### 5.2 Profiles (main, 2.4 s CPU profile per benchmark)

| Profile | Shape |
| --- | --- |
| `pipeline.cpu.top.txt` (273 ns/op) | `time.runtimeNow` 15.0 % + `runtime.nanotime` 8.2 % (two clock reads per packet), `evaluate` 9.4 % flat, `sync/atomic.(*Int32).Add` 6.4 %, `sync.Mutex.Unlock` 6.0 %, `parseNFQueueAttrs` 5.2 %, `Snapshot.Decide` 4.3 %, `maps.memHashAES` 4.3 %; `ObservePacket` 8.2 % cum, `King.evalReadOnly` 21.5 % cum |
| `king.cpu.top.txt` (105.5 ns/op) | `sync/atomic.(*Int32).Add` 13.6 % + `sync.RWMutex.Lock` 10.5 % (accepted-set lock), `maps.memHashAES` 8.8 %, `putSlotSmall` 10.1 % cum, `newTupleKey` 3.9 %, `Decide` 7.0 % flat |
| `rules1000.cpu.top.txt` (6563 ns/op) | `Rule.matches` 44.7 % flat (69.3 % cum), `Prefix.Contains` 23.3 %, `Snapshot.Decide` 30.3 % flat |

## 6. Layer D — end-to-end NFQUEUE: NOT RUN

Prerequisites on this host (recorded in
`evidence/perf-phase3/layer-d/env.txt`): uid 1000, `CapEff=0`, `nfnetlink_queue`
not loaded (`/proc/net/netfilter/` has no `nfnetlink_queue` entry), `nft`
present but unusable without `CAP_NET_ADMIN`, **no traffic generator
(`iperf3` missing)** and **no `benchstat`**. The root-gated integration suite
skips here, with the reason captured in
`evidence/perf-phase3/layer-d/prereq-skip.txt`:

```
--- SKIP: TestQueueOverflowKernelDrop (0.00s)
    overflow_test.go:37: integration tests require root for CAP_NET_ADMIN
```

Consequently NOT RUN, and **not** substituted by microbenchmarks:

| Layer D quantity | Why it needs layer D |
| --- | --- |
| Packets/s and throughput (TCP/UDP, IPv4/IPv6) | netlink round trip + kernel copy, neither in the pipeline bench |
| RTT and latency percentiles through the queue | in-process p50/p95/p99 (§5) excludes kernel scheduling |
| Queue occupancy, `queue_dropped`/`queue_user_dropped` under saturation | `/proc/net/netfilter/nfnetlink_queue`, root + nftables hook |
| Queue lengths 256 / 1024 / 4096 | `queue_maxlen` (config range 1..65535, default 1024) |
| CPU/RSS under offered load, recovery after load decreases | needs the real socket and a generator |
| Overload never yields an unauthorized ACCEPT | `tests/integration/overflow_test.go` (root-gated) |

The enforcement-correctness half of that last row is covered without root by
`TestFailClosedNeverRequestsFailOpen` and `TestEvaluatePanicSafety`
(`internal/packet/capture_test.go`); load-driven overflow evidence is only
available with the privileged suite. Privileged numbers must be produced on a
dedicated runner or a lab host, not on this shared container.

## 7. `v0.3.1` vs `main` under equivalent conditions

Both sides: same harness, same pin, same count, same fixtures; common benchmark
bodies byte-identical. Full tables:
`evidence/perf-phase3/compare/v0.3.1-vs-main-{packet,policy}.txt`.

7-run comparison (9 common packet + 7 common policy benchmarks): the only rows
the 3σ rule flags are `PipelineNewAccept` +3.1 % and `DecideLargePolicy`
−1.1 % — both inside the ±3.1 % noise floor measured between two identical
revisions (§2).

Interleaved A/B (12 samples/side, 3 alternating rounds of 4,
`evidence/perf-phase3/compare/interleaved-*.txt`):

| Benchmark | v0.3.1 | main | Δ | verdict |
| --- | ---: | ---: | ---: | --- |
| PipelineNewAccept | 264.70 | 261.35 | −1.3 % | within noise |
| DecideSmallPolicyNew | 26.77 | 26.23 | −2.1 % | within noise |
| KingProcessNewAccept | 109.30 | 108.60 | −0.6 % | within noise |
| KingProcessEstablished | 67.05 | 67.34 | +0.4 % | within noise |
| TupleKey | 4.12 | 4.07 | −1.2 % | within noise |

**Conclusion: no performance regression from `v0.3.1` to `main` is demonstrable
in layers A–C on this host; the two revisions are equivalent within the ±3 %
noise floor.** The one per-packet difference in this range is real but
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
- **Alternatives**: (a) map growth/rehash — the table is pre-filled to `max`
  before timing, and B/op is ≤16; (b) the benchmark's key distribution — keys
  are distinct ports in one /24, which does not affect iteration cost;
  (c) `runtime` GC assist — profiles show no allocation on the hit path.
- **Trigger**: needs a policy rule with `log: true` *and* 4096 distinct flows
  within 5 minutes (a port sweep or a busy NAT — plausible on an edge gateway).
  The gate runs only for packets whose verdict carries `Log`, so policies that
  do not use `log: true` never pay it.
- **Reproduce**: `go test -run '^$' -bench BenchmarkFlowAuditFirst -benchmem -benchtime=500ms -count=5 ./internal/app`.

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
   *Confirm*: `BenchmarkDecideRuleScale/*/last` and `DecideEstablishedRulePosition`.
   *Risk*: first-match semantics must be preserved exactly (the index must
   return candidates in rule order); any reordering changes policy meaning.
2. **Move stateful rules to the front at compile time** for the stateful packet
   classes (an ESTABLISHED rule can only match stateful packets, so hoisting it
   above stateless rules cannot change verdicts for stateless packets).
   *Confirm*: `DecideEstablishedRulePosition` (expect ~6689 → ~21 ns at 1000
   rules). *Risk*: interaction with INVALID/DROP rules that must stay first.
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

- **Layer D not run** (§6) — no pps, RTT, queue occupancy/overflow, saturation,
  recovery-after-overload, or memory-growth-under-load numbers. No negative
  control for "failed connection = enforcement" either.
- **Single-socket, single-CPU model**: `GOMAXPROCS=1` by pinning. Contention
  between the two per-family socket goroutines (accepted-set mutex, metrics
  mutex, audit mutex) is therefore **not** measured.
- **Shared container**: ±3 % noise floor measured between identical revisions;
  absolute values are not portable to other hardware.
- **No `benchstat`** on the host; the comparison uses the repo's own
  median + σ + 3σ rule, calibrated against the noise-floor run.
- **`v0.3.1` measured from a worktree** at tag commit `13f930c` (clean); its
  benchmark files lack the benches added in this phase, so 20 of the 27 policy
  rows have no v0.3.1 counterpart.
- **No offload interaction**: the pipeline benches assume every packet reaches
  the queue; with nftables flow offload active, established flows bypass it
  (`goshisen_flow_offload_state` is the observability for that, unchanged here).
- **Curves**: latency is a single operating point (in-process percentiles), not
  a curve against offered load; throughput is derived (1/ns), not measured.

## 12. Files (this phase)

Benchmarks (test-only; no production file changed):

- `internal/policy/engine_scale_bench_test.go` — rule counts 1/10/100/1000,
  first/last/no-match/drop, ESTABLISHED rule position, stateful vs stateless.
- `internal/packet/parser_bench_test.go` — added `BenchmarkParseIPv6UDP`,
  `BenchmarkParseIPv6TCPHopByHop`.
- `internal/packet/pipeline_bench_test.go` — added `PipelineIPv6NewAccept`,
  `PipelineLargePolicyNewAccept`, `HandlePacketNewAccept`.
- `internal/app/logaudit_bench_test.go` — audit gate hit/new-flow at three
  table bounds.

Harness and evidence:

- `scripts/bench-phase3.sh` (`--repo` for a release checkout), `scripts/bench-phase3-compare.py`.
- `evidence/perf-phase3/main-aa392e3/` (7 runs + pprof profiles),
  `main-aa392e3-r2/` (noise floor), `v0.3.1/` (release comparison),
  `compare/` (statistical tables), `layer-d/` (NOT RUN prerequisites).

## 13. Reproduction

```bash
# Layer A-C, main tree (7 runs, pinned to one CPU, pprof profiles)
scripts/bench-phase3.sh --label main --count 7 --pin 2 --profiles

# the same harness against a release checkout
scripts/bench-phase3.sh --repo /tmp/p3-v031 --label v0.3.1 --count 7 --pin 2 \
  --out "$PWD/evidence/perf-phase3"

# noise floor: repeat the same revision and compare
scripts/bench-phase3.sh --label main-r2 --count 7 --pin 2

# statistics
python3 scripts/bench-phase3-compare.py evidence/perf-phase3/main-r2/packet.txt \
        evidence/perf-phase3/main/packet.txt

# the audit gate (not part of the harness pipelines)
taskset -c 2 go test -run '^$' -bench BenchmarkFlowAuditFirst -benchmem \
  -benchtime=500ms -count=5 ./internal/app

# layer D (privileged host only — NOT RUN here)
sudo go test ./tests/integration/ -run 'TestQueueOverflowKernelDrop' -v -count=1
```

Acceptance gates from the Phase 3 brief:

| Gate | State |
| --- | --- |
| Results reproducible | harness + manifests + noise floor; §2, §13 |
| main vs v0.3.1 under equivalent conditions | §7 |
| Microbenchmarks and e2e clearly separated | §0, §6 (nothing in this document is an e2e number) |
| Claims supported by raw evidence | `evidence/perf-phase3/` (§12) |
| Enforcement correctness under saturation | **NOT RUN** (root-gated); unit-level fail-closed tests named in §6 |
| Security invariants unchanged | no production code changed; §12 lists test-only additions |
