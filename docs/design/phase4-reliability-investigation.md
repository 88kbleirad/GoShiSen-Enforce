# Phase 4 — Runtime reliability: investigation report and experimental plan

**Status: investigation complete, experiments proposed, S0/S1 soak executed.
Nothing here is a change to production code; the committed artifacts are the R2
characterization tests (#268), the F1 hook-drift reproduction (#269) and the soak
harness (test infrastructure), whose S0/S1 results are in
[`phase4-soak-results.md`](phase4-soak-results.md).** Baseline: `main` @ `213afc6`,
release `v0.3.1`.

**Environment note (design §7 of the Phase 4 brief):** this development container
has no `nfnetlink_queue` (verified: `scripts/bench-layer-d-preflight.sh` →
BLOCKED). Everything below marked *local* was measured or reproduced here
unprivileged; everything marked *privileged* needs a runner or a dedicated host
and is marked NOT RUN.

## 1. Method

1. Read the lifecycle of every package named in the brief, plus the OpenWrt
   service definition and the documented residual risks.
2. Reproduce what can be reproduced deterministically, locally and without
   privileges (unit seams, fake queues, injected readers).
3. Rank findings by severity × confidence. A structural gap that has not been
   reproduced is recorded as such, never as a confirmed defect.
4. Stop before soak testing and before any production change.

## 2. Confirmed findings

### F1 — Hook drift is invisible at runtime (high severity, high confidence, structural)

**What the code does.** The ruleset is installed exactly once
(`internal/app/app.go:694`, `installHook`); `hook.Verify` is reachable only from
the CLI (`cmd/goshisen/main.go:82`), and `readyBackend` is set once after the
queue binds (`app.go:726-727`) and cleared only on shutdown (`app.go:812,823`).
No watcher reads the application-owned table after startup.

**Why it matters.** If `table inet goshisen` is removed or flushed while the
daemon runs (an operator `nft delete table`, a `nft flush ruleset`, an
aggressive firewall reload), the queue rule disappears: packets are no longer
queued, so the daemon's policy stops applying and forwarding falls back to
whatever the host's own policy is. The daemon keeps reporting
`/readyz` 200 (its "hook installed AND queue bound" fact is stale), no metric
moves, and there is no warning. The documented fail-closed claim
(`architecture.md` §6.5, `user-guide.md`) relies on the rule remaining
installed, which is exactly what nothing checks.

**Why the fix is cheap.** The 10 s offload watcher already runs
`nft -a list ruleset` (`internal/hook/offload.go:202`) and parses the output
(`offload.go:97`); a "is `table inet goshisen` present with a queue rule" fact
needs no extra syscall. It also fits the one-owner-per-component model
(`architecture.md:260`): a new `readyHook` component owned by that watcher,
composed into `Ready()`, set true by `Run` after install.

**Reproduced** on the privileged runner (CI run `48848334700`, integration job
294.8 s; `tests/integration/hook_drift_test.go`, root-gated). Measured, with the
lab's own queueing fixture removed first so the measurement isolates the
application table:

| injection | packet outcome | daemon | readiness | detection | recovery |
|---|---|---|---|---|---|
| `nft delete table inet goshisen` | denied flow **passes**, answered by its live listener (`ECHOED`) | sockets still bound (2 queue rows), verdict counter frozen → bypassed | `/readyz` and `/healthz` **200** for >12 s (more than one offload tick) | none observed | restart → enforcement back in **8.651 s** |
| remove only the queue rules, scope `forward-all` | denied flow still refused (chain policy `drop`): fail-closed but **silent** | bypassed (no verdicts) | 200 | none | — |
| remove only the queue rules, scope `openwrt` | denied flow **passes**: fail-open | bypassed | 200 | none | — |
| `nft flush ruleset` (aggressive reload) | denied flow **passes** (application + a foreign fixture table gone) | sockets still bound, bypassed | 200 | none | — |

**Remediation options (none implemented; a production change needs approval).**
The check is nearly free: the 10 s offload watcher already runs
`nft -a list ruleset` (`hook/offload.go:202`) and parses it, so a "table present"
fact needs no extra syscall.

1. **Presence fact + readiness (minimum):** a new `readyHook` component owned by
   that watcher (matching the one-owner-per-component model, `architecture.md:260`),
   composed into `Ready()`; rate-limited WARN + a gauge. Enforcement is *not*
   restored, but `/readyz` stops lying and the supervisor/operator sees it.
2. **Presence fact + re-install (restores fail-closed enforcement):** as (1) plus
   re-running `installHook` when the table or its queue rules are missing.
   Trade-off: the daemon would re-create state an operator may have deleted
   deliberately; it only ever touches its own table, and it must be rate-limited
   (no install loop if something keeps deleting it).
3. **Presence fact only, no readiness change:** log + metric, keep the current
   lifecycle. Weakest; an operator-only signal.

Decision (Phase 4): **(1) and (2) together — detect and reconcile, subject to
verified ownership boundaries**. Reconciliation is what closes the *continuation*
of the bypass; the boundary is that it may only touch nftables objects it can
prove are its own, and that readiness degradation is a report, never a bypass
mitigation. The rejected alternative (an independent guard chain) is recorded in
the contract.

**Status: implemented** (approved 2026-12-14) — the revised
security contract (the four detection states, the marker-based ownership
mechanism, the bounded reconciliation contract, the preserved lifecycle
contracts, and the explicit non-guarantees), the investigations the instruction
requires (ownership verification, TOCTOU, concurrent firewall4 reloads, atomic
transactions, partial removal, full flush, reconciliation failure, cancellation
and shutdown ordering), and the phased implementation plan are in
[`phase4-f1-contract.md`](phase4-f1-contract.md). **Implemented** (approval gate
3, approved 2026-12-14): the marker comments, `InspectHook`, the bounded
reconciliation, the `readyHook` readiness component and the two metrics are in
`internal/hook` and `internal/app`, with unit tests (`inspect_test.go`,
`hook_drift_test.go`) and the privileged regression suite
(`tests/integration/hook_drift_test.go`).

### F2 — The queue-stats watcher dies permanently on one read error, silently (medium, high confidence, reproduced locally)

**What the code did.** `watchQueueOverflow` returned on *any* read error — both
the initial read and every tick — so a single transient failure stopped overflow
collection for the rest of the process's life, logged at **Debug** only and with
nothing exported to say monitoring was off.

**Reproduced**, then **remediated** (production change in its own PR, awaiting
approval; the characterization tests were replaced by the recovery tests it
required):

| requirement | implementation |
|---|---|
| recover from transient read failures | never exits on a read error; retries on the watcher loop |
| bounded retry + rate-limited logging | 1 s doubling to 30 s, reset on success; one WARN per 30 s (`queueStatsReadLogEvery`), visible at the default level |
| missing queues vs unreadable statistics | a readable file without the owned queues is not a failure (no counter, gauge stays 1); only an unreadable file counts |
| no fabricated increments or double counting | per-queue baselines are dropped on a gap, so the unobserved window is undercounted and the first readable sample is a fresh baseline |
| stale baselines handled conservatively | the same rule, plus the existing "queue absent → drop its baseline" |
| independent IPv4/IPv6 accounting | per-queue baselines and per-queue delta accumulation unchanged |
| stop promptly on cancellation | the backoff wait is a timer in the same `select` as `ctx.Done` (test bounds it at 500 ms) |
| independent of enforcement and readiness | the watcher only reads and writes metrics; the tests assert readiness is untouched |

New observability: `goshisen_queue_stats_available` (1/0) and
`goshisen_queue_stats_read_errors_total{phase="initial"|"poll"}`, mirroring the
existing `goshisen_flowtable_hits_available` convention. Enforcement is never
touched, and no readiness component is read or written.

The original characterization tests
(`internal/app/queue_overflow_read_error_test.go`, three tests) recorded:

| test | pins |
|---|---|
| `…StopsOnReadError` | one transient error ends collection: the watcher goroutine exits, later successful reads are never collected (`kernel_drop` frozen), and `readyBackend` is unchanged — monitoring failure ≠ enforcement failure |
| `…DisabledWhenStatsUnavailable` | a startup read failure never starts monitoring and exports no series |
| `…VisibleOnlyAtDebug` | the only record is a Debug line; at the default level nothing is logged |

**Enforcement was never at risk** (the watcher only reads `/proc` and writes
metrics; it has no path to the queue, verdicts or readiness — asserted by the
tests). The loss was observability of the fail-closed property, and it is now
closed by the metrics above: an operator can tell "no drops" from "not
measuring". The soak harness already samples both (`0` = the watcher is not
collecting; `-1` = the running build does not export the gauge at all).

### F3 — Readiness backend-exit window: narrowed, not closed; not reproduced (medium, medium confidence)

The composed model (Phase 2) closes the class "a watcher clears or restores a
component it does not own": the ruleset watcher writes `readyOffload` and, since
the F1 remediation, `readyHook` — and nothing else — and tests pin that it never
touches the backend or recovery components (`offload_readiness_test.go:152-235`,
`hook_drift_test.go`). Shutdown is closed
structurally: `readyBackend` is cleared before `<-done` and before `qCancel`
(`app.go:812,823` vs `737`).

What remains is the window the doc names
(`docs/design/offload-disable.md:145-176`): the backend goroutine publishes its
exit (`go func() { done <- be.Run(ctx) }()`, `app.go:807`) and `Run`'s `select`
observes it later (`app.go:813`); during that gap `readyBackend` is still true.
With `warn`/`refuse` (where `readyOffload` is true and never touched) no watcher
tick is even needed.

**Local probe (throwaway, deleted):** a fake `Queue` whose `Run` sets an exit
flag and returns; a spinning probe sampled `d.Ready()` in the tightest window
it could reach. Result: `Ready()` true after the flag in **279/300** iterations,
but the probe cannot distinguish "the backend is about to return" (a legitimate
state) from "the exit was published and not yet observed" — so this is **not a
reproduction**, and the doc's classification (unreproduced, window unmeasured)
stands.

**Proposed remediation:** clear `readyBackend` inside the backend-exit goroutine
*before* publishing to `done` (one line). That makes the window zero by
construction and the property deterministically testable.
**Doc drift to correct:** §8 quotes `defer d.ready.Store(false)` and a
`ctx.Err() == nil` guard; neither exists in the current code.

**Phase 4 decision: retained as a residual risk.** No deterministic reproduction
was established (the local probe cannot distinguish "about to return" from
"published but not yet observed": 279/300 iterations, §2/F3 above) and no
lifecycle invariant is violated — the window is a *reporting* imprecision
(`/readyz` may still say 200 for one scheduler slice after the backend exited)
while the composed contract stays fail-closed throughout: the queue is gone with
the backend, `readyBackend` is cleared on every exit path, and no watcher can
restore it. The one-line clear-before-publish change stays proposed and is
**not applied**; a speculative fix would trade a documented, unreproduced
reporting window for a behavioural change no test can pin. Revisit if a
deterministic reproduction or a violated invariant appears.

### F4 — Flow-audit gate: bounded memory, but an O(max) eviction scan under one mutex (low, high confidence, measured locally)

`internal/app/logaudit.go`: a single `sync.Mutex` + `map[flowKey]time.Time`,
`maxAuditedFlows = 4096`, TTL 5 min. It is consulted only for packets whose
verdict carries `Log` (a `log: true` rule, `app.go:786`). At the bound, every
*new* flow runs a full-map scan under the lock (`evictLocked`).

Measured here (4 vCPU container, `-benchmem`, `-cpu=1,4`; the repo already ships
these benchmarks in `logaudit_bench_test.go`):

| benchmark | result |
|---|---|
| hit, already-audited flow | **69.7–72.0 ns/op**, 0 allocs |
| new flow, table full, max=256 | 11.1 µs/op |
| new flow, table full, max=1024 | 42.9–52.6 µs/op |
| new flow, table full, **max=4096** | **162–183 µs/op** |
| concurrent (2–4 goroutines, max=4096) | **155–276 µs/op** — no scaling |
| hit cardinality 1 → 4096 hot keys | 122–160 ns/op (map lookup unaffected) |
| memory at the bound (throwaway measurement) | **4096 entries ≈ 768.5 KiB heap, 192 B/entry**, 0 allocs/op steady state |

Interpretation: memory is bounded and intentional (not a leak); the cost is a
serialization point — with a `log: true` rule and sustained new-flow cardinality
above ≈1/170 µs ≈ 5.8 k new flows/s, every logged packet (including
already-audited flows) queues behind a 4096-entry scan. Phase 3's
microbenchmarks measured the policy engine, not this gate, so they neither
confirm nor dismiss it.

**Proposal (defer until a soak shows it matters):** incremental eviction
(insertion-order ring or two-generation maps) keeping the same bounds and TTL
semantics; no change to the audit policy.

### F5 — R4 durability: the post-rename fsync window is documented and tested for the pointer, untested for the version file (low, high confidence)

The publish order is `WritePolicy` (version file: temp → fsync → rename → dir
fsync, `store.go:101-137`) then `SetActive` (pointer, `store.go:152-175`), then
the snapshot swap (`internal/api/server.go:751-770`). `atomicWrite` returns a
`durabilityWarning` when the rename landed but the directory fsync failed
(`store.go:305-310`) and `SetActive` reconciles by re-reading the pointer
(`store.go:166-171`); the documented S9 case and its residual window
(`policy-recovery.md:54,215-225,307-315`) describe exactly that, and
`status_test.go:295-330` injects the failure via the `syncDirFunc` seam and
asserts the warning + the visible pointer.

Two gaps:
1. `WritePolicy` *returns an error* for the same post-rename fsync failure
   (`store.go:135`), unlike `atomicWrite`/`SetActive`. No divergence results
   (the caller aborts before the pointer moves, and an orphan version file is
   skipped by `NextVersion`), but the error text ("fsync dir") describes an
   operation whose bytes are already visible, and the asymmetry is undocumented.
2. No test injects `syncDirFunc` for `WritePolicy` (the only injection site is
   `status_test.go` via `SetActive`). A *read* permission failure is covered
   (`status_test.go:199-217`, unreadable store dir → `StatusPointer`, never
   "empty"), but no test makes the store unwritable and then publishes: the
   write-permission and disk-full paths are not injected anywhere.

**Implemented (tests and docs, no contract change):** the asymmetry is recorded
in §9 of `policy-recovery.md`, and the injection gaps are closed by
`internal/store/store_fault_test.go` (a failed directory fsync on the
version-file path: bytes visible, pointer unmoved, no temp left, and the
warning/error pairing made explicit; an unwritable store that fails closed and
recovers), `internal/app/recovery_fault_test.go` (a failed explicit recovery
publication keeps deny-first and never substitutes the configured file) and the
privileged `tests/integration/store_enospc_test.go` (a real ENOSPC on a 1 MiB
tmpfs). Changing `WritePolicy`'s return contract — warning instead of error —
remains a maintainer decision, not a Phase 4 requirement.

### F6 — Documented-claim drift (informational)

`offload-disable.md` §8 quotes symbols that no longer exist (`d.ready`,
`ctx.Err()`); `SECURITY.md:82-86` repeats the stale text. Correct the prose when
the R1 fix lands, not before.

## 3. Existing coverage that Phase 4 should reuse

| area | existing evidence |
|---|---|
| readiness composition, startup/shutdown, offload gate | `app_test.go:225-700`, `offload_readiness_test.go`, `offload_signal_test.go`, `recovery_test.go:245-560`, `api/server_test.go:576` |
| SIGTERM/SIGKILL, fail-closed, restart recovery | `tests/integration/crash_test.go` (root-gated), `app_test.go` signal path |
| queue overflow / netlink pressure | `tests/integration/overflow_test.go` (root), Phase 3 overload validation (`.github/workflows/bench-layer-d.yml`, `--points exhaust`) |
| receiver give-up (one family) | `internal/packet/capture_test.go:552-620` — injects `maxConsecutiveRecvErrors`/backoff, unprivileged |
| policy validation, invalid reload, concurrent publish | `api/server_test.go`, `app_test.go` reload tests, `recovery_test.go:509` (`TestConcurrentReloadDuringRecoveryIsRaceSafe`) |
| corrupted / unusable store state | `internal/store/*_test.go`, `app/recovery_test.go` (deny-first) |
| offload transitions | `offload_readiness_test.go`, `offload_signal_test.go` |
| audit gate cost | `logaudit_bench_test.go` (5 benchmarks) |
| IPv4/IPv6 queue accounting | `tests/integration/queue_metric_test.go` (root), Phase 4 F2 tests |

## 4. Fault-injection matrix — gaps and planned experiments

`L` = local/unprivileged, `P` = privileged runner (bounded), `D` = dedicated host.

| # | scenario | coverage today | experiment | expected invariant |
|---|---|---|---|---|
| 1 | SIGTERM | **covered**: `lifecycle_test.go` `TestSigtermUnderTrafficIsFailClosedAndRecoverable` (P) sends the real signal with a client loop in flight | done | exit 0, the documented shutdown order, the hook left installed, post-exit forwarding fail-closed, recovery on restart. Mid-drain readiness (503 before exit) is *not* asserted: that window is not reliably samplable, and after exit no 200 is possible (the listener is gone) |
| 2 | SIGKILL | `crash_test.go:20` (P) kills mid-traffic and proves recovery; `lifecycle_test.go` `TestTerminationCleansUpQueuesAndSockets` repeats it for the resource-cleanup side | done | fail-closed during the gap; no queue rows, sockets or processes left behind; the hook stays installed |
| 3 | SIGSTOP / SIGCONT | `queue_metric_test.go` stops and resumes the daemon under a flood (P, Phase 3); no daemon-lifecycle test of what readiness and the verdicts do | stop 5 s under load, resume, measure verdicts resume + readiness unchanged | readiness is a report, not a gate; drops during the stop are kernel-side |
| 4 | one receiver gives up | covered: socket level `capture_test.go:552`, and `run_failure_test.go:64` (`Run` returns the dead socket's error instead of blocking on the healthy sibling) (L) | nothing to add for the single-family case; optionally assert the app exits non-zero | whole daemon stops rather than half-enforcing |
| 5 | both receivers fail | **covered**: `internal/packet/run_failure_test.go` `TestRunReturnsWhenBothFamilySocketsDie` (L) | done | the daemon stops instead of lingering with two half-open families and no verdict path |
| 6 | queue exhaustion / netlink pressure | Phase 3 exhaust phases (P) | reuse | `queue_dropped` vs `queue_user_dropped` attribution |
| 7 | API / metrics listener failure | covered: `api_listen_test.go:41` (busy metrics port does not stop enforcement, is reported, `MetricsAddr()` stays empty) and `:101` (the API never claims to listen when the bind fails) (L) | nothing to add locally; the privileged run only repeats it | management-plane failure ≠ enforcement failure |
| 8 | transient / permanent stats read failure | **remediated and covered** (`internal/app/queue_overflow_recovery_test.go`, `TestWatchQueueOverflowUnavailable`): retry, counter, gauge, rate-limited WARN, no fabricated deltas | done locally; the privileged soak re-runs it under load | collection recovers; the unobserved window is never invented |
| 9 | invalid policy reload | api/app tests | inject mid-traffic; assert old policy stays live and readiness unchanged | invalid update cannot replace the active policy |
| 10 | concurrent publication | `recovery_test.go:509` | add N writers + reader loop on `/v1/policy`; assert single winner per base_version | no lost update, no divergence |
| 11 | disk full / permission | **covered**: `status_test.go` (read/status permission, the pointer) + `store_fault_test.go` (L: post-rename fsync on the version-file path, chmod 0500 store, recovery after the permission is restored) + `recovery_fault_test.go` (L: failed explicit recovery publication) + `store_enospc_test.go` (P: real ENOSPC on a 1 MiB tmpfs) | done | publish fails closed, previous live+durable policy stays, no temp left, no pointer moved |
| 12 | **hook / table disappears** | **reproduced — `hook_drift_test.go`** (P, run `48848334700`): table deleted, queue rules deleted (both scopes), `nft flush ruleset` | done; the remediation PR reuses these tests as its regression suite | enforcement must not silently stop; readiness must drop; recovery must be named |
| 13 | flow-offload toggles | **covered**: `lifecycle_test.go` `TestOffloadTransitionUnderTraffic` (P) installs and removes a flowtable under traffic | done | `goshisen_flow_offload_active` flips 0→1→0 within a watcher tick, the gap is logged, and enforcement + readiness are unchanged at the default (warn) policy; the enforce/refuse paths stay with `offload_readiness_test.go` / `offload_signal_test.go` |
| 14 | repeated restart cycles | **covered**: `lifecycle_test.go` `TestTwentyRestartCyclesKeepResourcesBounded` (P), 20 cycles | done | no descriptor growth across processes, no leftover queue rows or processes, the store stays bounded with no temp files, and restart-to-ready stays under the bound. Goroutines are not sampled (no runtime endpoint; see `phase4-soak-results.md` §6.3) |

## 5. Soak plan (approval required before any of it runs)

Stages, with what each can and cannot prove:

| stage | duration | environment | may claim |
|---|---|---|---|
| S0 smoke | 15 min | privileged runner | the harness works, counters move, no crash — **no** resource claims |
| S1 intermediate | 1 h | privileged runner (dispatch) | relative stability only, per design §6 |
| S2 sustained | 6 h | dedicated idle host | leak/growth analysis, recovery times |
| S3 extended | 24 h | dedicated idle host | same, overnight — needs host availability approval |

Load profile per window (repeating 10 min): stable TCP/UDP v4+v6 → high
cardinality (many short flows, one `log: true` rule) → a SIGHUP policy reload →
bursts of concurrent API reads → metrics scrape throughout → normal/saturated
alternation. Positive and negative controls every window, with packet-level
attribution (verdict counters + kernel queue rows), so "enforcement held" is
never inferred from a closed port.

Sampled every 10 s into `timeseries.jsonl` (one JSON row per sample), from the
daemon's `/proc` and `/metrics`: RSS (`VmRSS`), open FDs (`/proc/<pid>/fd`), CPU
jiffies (`/proc/<pid>/stat`), NFQUEUE rows
(`/proc/net/netfilter/nfnetlink_queue`), verdict counters by action,
`goshisen_queue_overflow_total` per cause, backend errors, the queue-stats
availability gauge and read-error counter, `/readyz` status, and the policy
store's byte size. Go heap, goroutines and GC counts are **not** sampled by the
S0/S1 revision; the v2 harness adds them (`goshisen_runtime_*`,
[`phase4-soak-v2.md`](phase4-soak-v2.md)), prepared and not yet executed. The
audit table size is not exported by the daemon at all, so it cannot be sampled (a
gauge remains a candidate metric for the test-infrastructure PR).

Distinguishing leaks from intentional growth: an *intentional* structure has a
documented bound (audit 4096 entries; store grows one immutable file per
published version — delete policy is operator-owned); anything else that grows
monotonically with time after the workload is removed is a finding.

### 5.1 The harness (executed: S0/S1)

A thin driver over the lab and the probe, not a second lab implementation:

| artifact | role |
|---|---|
| `scripts/soak-layer4.sh` | S0/S1 driver: repeating windows of stable load (iperf3 tcp+udp over v4+v6), saturated load (UDP flood plus a flood at a denied port), high-cardinality churn through one `log: true` rule, and concurrent API reads plus a SIGHUP reload; a positive and a negative control every window |
| `scripts/soak-layer4-summarize.py` | reduces `timeseries.jsonl` + `controls.jsonl` + `workload.jsonl` into `summary.txt` (growth trends, readiness transitions, control and generator outcomes) |
| `.github/workflows/soak.yml` | `workflow_dispatch` (S0 15 min / S1 60 min) plus a push trigger on the development branch; ubuntu-24.04, preflight-gated, evidence uploaded as an artifact |

Evidence lands in `evidence/perf-phase4/soak/runner-<run>-<minutes>/`:
`timeseries.jsonl`, `controls.jsonl`, `workload.jsonl`, `manifest.txt`,
`summary.txt`, `daemon.log`, `iperf/` (one unique iperf3 JSON per generator run,
written by the client that finished on its own) and the policy store. Controls are
packet-level (verdict counters and kernel queue rows, plus the latency of a
refusal at a port that has a live listener), so "enforcement held" is never
inferred from a closed port.

No generator is taken on trust: `workload.jsonl` records, per generator run, the
exit status, the bytes iperf3 itself reported (sent and received, so the server's
report and the UDP loss are present) and the failing error string, and
`manifest.txt` carries `workload_records` / `workload_failures`. Exit status:
0 = ran to completion with every control holding, every generator producing
traffic and readiness never false; 1 = a control failed, a generator produced
nothing (named in `workload.jsonl`) or readiness dropped (evidence still
archived); 2 = usage/setup error. It is not a merge gate and claims no
performance numbers (runner-grade, design §6).

`scripts/lab.sh` is IPv4-only, so the harness adds the v6 addresses, forwarding
and routes itself (the topology of `scripts/bench-layer-d.sh`); that is the one
place it extends the lab rather than reusing it. Environment manifests reuse the
`bench-layer-d` manifest shape.

**Executed:** S0 (15 min) and S1 (60 min, dispatched) on the GitHub-hosted
`ubuntu-24.04` runner, plus two re-runs the staged process needed — results,
generator accounting and the open RSS finding are in
[`phase4-soak-results.md`](phase4-soak-results.md). S2/S3 still wait for a
dedicated idle host (approval gate 5); the harness revision prepared for them
(idle tail, Go heap/goroutines/GC, per-kind backend errors, round-robin phases,
cumulative churn, completeness gates) is
[`phase4-soak-v2.md`](phase4-soak-v2.md), not yet executed.

## 6. Proposed remediation order (each as its own PR after approval)

1. **F2** queue-stats watcher recovery (small, testable locally, no behavioural
   risk to enforcement) + the metrics/gauge it needs. **Merged** (a672e64), with
   the privileged kernel-counter assertions ported from the superseded variant.
2. **F1** hook-presence and reconcile component — **implemented**
   (detect-and-reconcile under verified ownership boundaries: marker comments,
   `hook.InspectHook`, the `readyHook` readiness component, the bounded repair
   and `goshisen_hook_present`/`goshisen_hook_reconcile_total{outcome}`), with
   the contract and the decided parameters in
   [`phase4-f1-contract.md`](phase4-f1-contract.md) §11–§12; the privileged
   reproduction (#269) is the regression suite the fix now satisfies.
3. **F3** one-line readiness clear-before-publish + the deterministic test, and
   the doc correction — **retained, not applied** (Phase 4 decision, §2/F3).
4. **F5** documentation + the missing injection test (no contract change) — **done**;
5. **F4** only if a soak shows the audit gate in the latency path.

## 7. Residual-risk register (updated)

| id | risk | status | owner |
|---|---|---|---|
| R1 | readiness backend-exit window | **not reproduced**; structurally narrowed; **retained** (Phase 4 decision, §2/F3 — no deterministic reproduction, no violated invariant, no speculative fix) | Phase 4 follow-up |
| R2 | queue-stats watcher permanent stop, silent | **remediated and merged** (a672e64: bounded 1 s→30 s retry, gauge + phase-labelled counter, rate-limited WARN, conservative re-baselining, missing queue ≠ failure) | closed |
| R3 | flow-audit eviction cost at the bound | **measured**; bounded memory; defer to soak (F4) | Phase 4 / Phase 5 |
| R4 | post-rename fsync window | documented and tested for **both** the pointer and the version file; the `WritePolicy`/`SetActive` asymmetry is recorded in `policy-recovery.md` §9 | closed pending review |
| **R5 (new)** | **hook drift invisible while running** | **remediated** (F1: denied traffic used to pass with readiness 200 and no detection, 8.65 s restart recovery); now detected within one observation interval and repaired for absent/modified tables under verified ownership, reported and never written for a conflict or an unverifiable read — the bypass window itself is not preventable ([`phase4-f1-contract.md`](phase4-f1-contract.md) §10) | closed |
| R6 | dedicated-host and physical-NIC validation | deferred hardware-dependent gates (Phase 3 register) | maintainer |
| **R7** | The pre-R7 installer replaced detected foreign tables on startup and the watcher could replace an empty table. | **Closed under [F1 §13](phase4-f1-contract.md#13-r7-ownership-amendment)** — [#281](https://github.com/88kbleirad/GoShiSen-Enforce/pull/281) merged as `e275a55`. Exclusive administration remains necessary for in-place edits. | closed |

### Phase 4 software acceptance

Phase 4 software validation closed with [main CI on `e275a55`](https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/49293865162)
passing all 22 jobs, including privileged NFQUEUE and OpenWrt IPv4 and IPv6.
R1 remains retained and R3 remains deferred. Dedicated-host S2/S3 soaks and
physical-NIC validation remain open under R6.

The [build manifest](../../evidence/perf-phase4/r7/build-manifest-B.json) pins
both recipe and source to `f3f102e`. The unsigned `0.3.2-r99` test APK ran on
an [OpenWrt 25.12.6 x86_64 guest](../../evidence/perf-phase4/r7/guest-prep.log)
provisioned without a daemon. The [guest console](../../evidence/perf-phase4/r7/console.log)
records the verified executable hash, marked guard handoff, three restarts,
reboot, downgrade to signed `0.3.1-r1`, re-upgrade, refusal of the unchanged
legacy table, offline retirement by handle and removal of the running package.
The [IPv4 and IPv6 controls](../../evidence/perf-phase4/r7/packets.log) show
that independent protection blocked traffic while the application table was
absent. After migration both families passed the allow policy and timed out
under the deny policy, with ACCEPT and DROP counts in the console.

On a separate install over a foreign table, guard, startup and cleanup refused
ownership. The table listing including its handle kept the same SHA-256.
`pre-deinstall` exited 1 while `apk del` returned 0 and removed the package.
Operators must inspect the remaining ruleset. The earlier binary provides no
R7 guarantee. See [migration and rollback](../installation.md#upgrade).

### Phase 4 acceptance register

| item | state |
|---|---|
| Phase 4 software validation | **complete** — F1/R5 and R7 merged; [main CI on `e275a55`](https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/49293865162) passed all 22 jobs |
| R7 APK lifecycle validation | **complete** — unsigned `0.3.2-r99` built from `f3f102e`, exercised through install, upgrade, legacy refusal, offline migration, downgrade, re-upgrade and uninstall on OpenWrt 25.12.6 |
| S2/S3 extended soak | **deferred** — needs a dedicated soak host; the harness (S0/S1) is merged and smoke-tested |
| dedicated-host benchmark | **deferred** — no production performance optimization is proposed in this phase |
| physical-NIC validation | **deferred** — QEMU guests and network namespaces do not cover driver or hardware-offload behaviour |
| generation-aware netlink transactions | **deferred architectural improvement** — CLI writes rely on exclusive administrative ownership; the same-handle race stays documented in [F1 §13](phase4-f1-contract.md#13-r7-ownership-amendment) |

## 8. Approval gates

Nothing below started without an explicit maintainer decision. State after Phase 4:

| gate | state |
|---|---|
| 1 test-infrastructure PR (soak harness S0/S1, #271) | **merged** (9f74058); its S2/S3 revision merged in ee05440 and smoke-tested (S0, run 49137512065, green) |
| 2 F2 remediation (production change, #270) | **merged** (a672e64) with the privileged kernel-counter assertions from the superseded variant; the variant is closed (#272) |
| 3 F1 remediation | **implemented** — marker comments, `hook.InspectHook`, the `readyHook` component, the bounded repair and the two metrics; contract, ownership mechanism, implementation plan and the decided parameters in [`phase4-f1-contract.md`](phase4-f1-contract.md) §11–§12; reproduction merged (#269), privileged regression suite extended (`tests/integration/hook_drift_test.go`) |
| 4 F3 one-line change + doc correction | **not applied** — retained as a documented residual risk (Phase 4 decision, §2/F3) |
| 5 S2/S3 soak (6 h/24 h) on a dedicated idle host | **not started** — S0/S1 done, the v2 harness (idle tail, runtime samples, explicit profile) is prepared and smoke-tested; S2/S3 must be run directly on that host (the workflow covers S0/S1 only) |

No production performance optimization is proposed anywhere in this phase.