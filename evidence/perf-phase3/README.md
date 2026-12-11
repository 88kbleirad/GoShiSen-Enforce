# `evidence/perf-phase3` — Phase 3 performance measurement

Raw and reduced evidence for the Phase 3 measurement phase. The analysis,
ranked bottlenecks, recommended experiments and limitations live in
`docs/design/performance-phase3.md`; this directory is the evidence it cites.

Nothing here is an end-to-end NFQUEUE measurement: layer D is NOT RUN on this
host. Root is available, but the kernel is built without NFQUEUE
(`CONFIG_NETFILTER_NETLINK_QUEUE is not set`), so the queue rule cannot be
installed and there is no traffic generator either. See `layer-d/`.

## Layout

| Path | What it is |
| --- | --- |
| `main-aa392e3/manifest.txt` | environment + provenance of the `main` run (`aa392e3` + benchmark-only additions) |
| `main-aa392e3/{packet,policy}.txt` | raw `go test -bench` output, 7 runs, `-benchtime=1s`, `taskset -c 2` |
| `main-aa392e3/profiles/` | pprof CPU and alloc profiles for the pipeline, the stateful accept path and the 1000-rule walk (`*.cpu.top.txt`, `*.mem.top.txt`) |
| `main-aa392e3-r2/` | the **same revision run twice**: the noise floor used to calibrate the 3σ rule |
| `v0.3.1/` | the release checkout (worktree at tag `v0.3.1`, commit `13f930c`) measured with the same harness |
| `compare/*.txt` | statistical tables from `scripts/bench-phase3-compare.py` (noise floor, release comparison, interleaved A/B) |
| `compare/*-ci.txt` | the same tables with the 95 % bootstrap CI of the median difference and whether it excludes 0 |
| `compare/interleaved-*.txt` | the raw alternating A/B logs behind the release comparison |
| `compare/interleaved-toolchain-*.txt` | go1.27.4 vs go1.27.5 on one tree, pinned and interleaved |
| `compare/benchmark-code-parity.txt` | deletions=0 check: the benchmarks shared with `v0.3.1` are unmodified |
| `audit-concurrency.txt` | the audit gate under 1/2/4 goroutines, high flow cardinality, and the mixed-load amortization |
| `layer-d/env.txt`, `layer-d/prereq-skip.txt` | why layer D is NOT RUN (as root), with the kernel config and the skip the suite emits |

## Headline numbers (median of 7 runs, `taskset -c 2`, `GOMAXPROCS=1`)

| | ns/op | notes |
| --- | ---: | --- |
| Parse IPv4 TCP / IPv6 TCP | 15.63 / 17.16 | 0 allocs/op |
| Decide, first rule of 1000 | 14.70 | flat at ~14.7 ns for 1/10/100/1000 |
| Decide, last rule of 1000 | 6563 | ~6.5 ns per walked rule |
| Decide, ESTABLISHED first vs last of 1000 | 20.53 / 6689 | rule position, not the state matcher |
| King.Process NEW accept / ESTABLISHED | 105.5 / 65.5 | accepted-set lock + hash |
| Pipeline NEW accept (in process, no netlink syscall) | 273.0 | 0 allocs/op, ≈3.66 M packets/s/core |
| Pipeline, 1000-rule tail | 7256 | 0 allocs/op |
| Audit gate, per packet / per new flow at `max=4096` | 32 / ~70 000 | full-table eviction under the mutex |
| Audit gate, saturated, 1 / 2 / 4 goroutines | 71 500 / 143 216 / ~205 000 | the scan holds the lock: per-op cost grows with the number of deciders |
| Audit gate, 1 new flow per 100 audited packets | 765 | amortized onto every packet of a `log: true` rule |

`main` vs `v0.3.1`: **no regression detected** in layers A–C. That is not a
claim of equivalence: against the pre-declared ±3 % margin (the measured noise
floor) only 2 of the 5 interleaved rows (`KingProcessEstablished`, `TupleKey`)
have a 95 % CI inside the margin — the other three are `inconclusive`, because
their intervals are wider than the margin. The *sequential* design cannot
demonstrate ±3 % equivalence at all: between two runs of one revision, 1 of 14
rows is `equivalent` and the same-revision CI excludes 0 on 4 rows. See
`docs/design/performance-phase3.md` §2 and §7.

## Reproduce

```bash
# layers A-C on the current tree
scripts/bench-phase3.sh --label main --count 7 --pin 2 --profiles

# a release checkout, same harness
git worktree add /tmp/p3-v031 v0.3.1
scripts/bench-phase3.sh --repo /tmp/p3-v031 --label v0.3.1 --count 7 --pin 2 \
  --out "$PWD/evidence/perf-phase3"

# statistics (median, population sigma, 3-sigma call)
python3 scripts/bench-phase3-compare.py evidence/perf-phase3/v0.3.1/packet.txt \
        evidence/perf-phase3/main-aa392e3/packet.txt

# the audit gate, which the harness packages do not cover
taskset -c 2 go test -run '^$' -bench BenchmarkFlowAuditFirst -benchmem \
  -benchtime=500ms -count=5 ./internal/app
go test -run '^$' -bench 'BenchmarkFlowAudit(Concurrent|HitCardinality|MixedLoad)' \
  -benchmem -benchtime=300ms -count=5 ./internal/app
```

Interpretation rule: a delta below the noise floor (~3 % here) is not a result,
and *not detecting* a regression is not evidence of equivalence — call
equivalence only where `--ci --margin-pct 3` puts the whole interval inside the
margin.
The floor is measured by running one revision twice (`main-aa392e3` vs
`main-aa392e3-r2`), not assumed.
