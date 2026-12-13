# Phase 4 — soak harness v2 (prepared for S2/S3, not executed)

**Status: prepared, not run.** S2 (6 h) and S3 (24 h) need a dedicated idle host
and are not approved yet; this document describes what the harness measures after
the S0/S1 revision, what changed and why, and what the analysis may and may not
conclude. Runner-grade rules are unchanged: the numbers are relative to the host
that produces them, never production performance evidence (design §6 of
`performance-phase3-layer-d.md`).

The S0/S1 evidence and the exact revision that produced it are preserved
untouched: `evidence/perf-phase4/soak/` holds that run's raw records, and
`docs/design/phase4-soak-results.md` holds its analysis. Nothing here rewrites
them; a v2 run lands in its own `runner-<run>-<minutes>/` directory.

## What the S0/S1 run could not do

Its one open finding (`phase4-soak-results.md` §4.2): RSS drifted up by ≈1 MiB/h
after a warm-up ramp, and the run could not attribute it — the policy store
accounted for 8 % of it, publishes did not move it, per-sample change had median
0, and the profile never removed the load. With no idle tail and no Go heap or
goroutine samples, a slow retention trend and a heap the runtime had not returned
yet look identical.

## What v2 changes

| change | why |
|---|---|
| **Idle tail** (`--idle-tail-minutes N`, default 5, `0` disables) — the load stops, the daemon and the sampler keep running | The decisive measurement: a series that keeps climbing with no workload is retained state; one that falls back was a working-set heap. The summarizer prints a last-5-minutes-of-load vs tail table (mean/min/max) for RSS, heap alloc/inuse/sys, goroutines and FDs |
| **Go runtime samples** — `goshisen_runtime_goroutines`, `..._heap_alloc_bytes`, `..._heap_inuse_bytes`, `..._heap_sys_bytes`, `..._gc_cycles_total`, `..._gc_pause_millis_total` (absent series are recorded as `-1`, never 0) | Heap sys is what an RSS trend is worth comparing against; goroutines catch a leak RSS would hide; GC cycles/pause show whether the runtime is actually collecting. The series are read-only and local (the daemon's existing loopback metrics port; no profiling endpoint, by requirement) |
| **Backend errors split by `kind`** (`receive`/`send`/`parse`/`panic`, total kept) | In S0/S1 every backend error was one number; a `send` or `parse` error would only have been visible in the shutdown line |
| **Round-robin phases** instead of `elapsed/60 % 4`, plus `windows.jsonl` (window index, phase, label, start/end, seconds, generator records, failures) | Every cycle now runs each phase exactly once — the executed profile matches the documented one at any duration — and the profile is an auditable artifact rather than a derivation |
| **Cumulative churn accounting** (`churn_connections_total`; the per-window `churn_connections_last_window` is kept and renamed) | S0/S1's manifest line reported the last window's connection count, which reads like a total |
| **Completeness gates**: samples below 90 % of the cadence-implied count, a phase that never ran, a load window with no generator record, or a daemon restart each fail the run (evidence still archived) | "The soak completed" must be a statement about what was measured, not about intent |
| `phase` and `idle` recorded on every sample | Cheap per-sample attribution; `windows.jsonl` remains the authority |

The load profile itself is unchanged (stable iperf3 tcp+udp over v4+v6,
saturated UDP plus a denied-port flood, high-cardinality churn through one
`log: true` rule, concurrent API reads plus a SIGHUP reload, a positive and a
negative control every window). The only timing change is the 5 s inter-window
pause becoming 2 s, since the phase rotation no longer depends on the clock.

## Running S2/S3

```bash
# on a dedicated idle host, not a shared runner
sudo -E bash scripts/soak-layer4.sh --duration-minutes 360  --out /tmp/s2 --label "S2 dedicated host"
sudo -E bash scripts/soak-layer4.sh --duration-minutes 1440 --out /tmp/s3 --label "S3 dedicated host"
python3 scripts/soak-layer4-summarize.py /tmp/s2
```

The `Phase 4 soak` workflow is **S0/S1 only**: its job is capped at 130 minutes
and its soak step at 2 hours, and a hosted job cannot run 6 h or 24 h, so a
360/1440-minute dispatch would be killed with truncated evidence. S2/S3 are run
by invoking `scripts/soak-layer4.sh` directly on the dedicated idle host (above);
the workflow's `idle_tail_minutes` input is for an S0/S1 run with a tail, and it
remains dispatch-first, non-blocking and never a merge gate.

## What a v2 run may conclude, and what it may not

- **May**: whether each series returns towards its pre-load level during the idle
  tail (a leak vs a heap watermark), whether goroutines and FDs stay flat,
  whether GC cycles keep pace with allocation, per-kind backend error rates, the
  executed profile window by window, and the sample/completeness of all of it.
- **May not**: production performance numbers (shared vs dedicated host rules are
  unchanged), the cause of a retention trend that does not move the tail (a leak
  slower than 5 minutes of idling would stay invisible — extend the tail), or
  anything about enforcement correctness, which the controls and the security
  invariants already cover.

The runtime series require the `feat(metrics)` PR that adds them; against a build
without it the samples record `-1` and both the manifest
(`runtime_metrics_available_samples`) and the summary say so explicitly.
