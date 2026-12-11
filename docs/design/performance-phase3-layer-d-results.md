# Performance — Layer D on a shared runner (executed, not acceptance-grade)

**Status: EXECUTED on a shared CI runner; the Layer D acceptance gate is still
NOT satisfied.** Layer A–C remain complete (`docs/design/performance-phase3.md`);
Phase 3 is not complete. This document reports what was measured, what it proves
and what it cannot prove. The plan is
`docs/design/performance-phase3-layer-d.md`; the raw evidence is under
`evidence/perf-phase3/layer-d/runner-48741656478/`.

Three quantities are never conflated below: the **offered** rate (the `-b`
target), the **sent** rate (what the generator actually pushed), and the
**received** rate (what the peer got). "Achieved" in the evidence always means
*received*.

## 0. Why this is not acceptance evidence

§6 of the plan forbids presenting numbers from a shared CI runner as production
throughput or latency, and §1 requires a dedicated, idle host (≥4 vCPU, ≥8 GiB,
no NIC-sharing, `iperf3`, optionally `perf`). The dev container cannot run Layer
D at all (kernel built without `CONFIG_NETFILTER_NETLINK_QUEUE`), so this run
uses the free stock-kernel GitHub runner as the only available environment with
a real NFQUEUE. It is **shared and virtualised**: the absolute numbers below are
relative-only and must be re-measured on a dedicated host before any of them is
quoted as a product claim.

Counter-derived facts (drop causes, queue occupancy, control behaviour,
invariance of the outcome to queue length *in this environment*) stand on their
own; every such statement below is scoped to this environment and these offered
loads.

## 1. Environment and provenance

| Field | Value |
| --- | --- |
| run | `48741656478` — https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/48741656478 |
| host | GitHub-hosted `ubuntu-24.04`, 4 vCPU, 16 GiB, KVM guest, shared |
| kernel | stock Ubuntu kernel; `CONFIG_NETFILTER_NETLINK_QUEUE=m`; preflight 14/14 + the harness's own throwaway-namespace queue probe `ok` |
| topology | T1 — `gsh_client` → `gsh_fw` → `gsh_server` over veth pairs, no NIC in the path |
| paths | `native` (no filtering), `nft` (equivalent nftables ruleset, no queue), `v031` (`goshisen` v0.3.1 `13f930c`), `main` (`goshisen` `10dd101`) |
| revisions | both built from their own commits with go1.27.5; binary SHA-256 in each `manifest.txt` |
| load | iperf3; UDP offered rates 10/50/100/250/500/1000 Mbit/s (absolute), TCP unlimited; `-w 2M --pacing-timer 100` |
| repetitions | 5 per point; forwarder pinned to one core (`taskset -c 3`) |
| points per enforce shard | 60 × 5 = 300 repetitions (native, nft: 42 × 5 = 210) |

Measurement hygiene that is part of the method, not a detail: without `-w 2M`
and `--pacing-timer 100`, iperf3 itself drops 13–24 % of 64-byte datagrams on
*any* path (measured on loopback) and emits ~200-datagram bursts; both would
otherwise be misread as path loss.

Two further generator facts matter for reading §4: at 64-byte payloads this
client/server pair cannot push more than ≈206 Mbit/s (native) / ≈174 Mbit/s
(nft), so high "offered" rates are unattainable and are reported as `sent <
offered`; and the daemon's metrics window spans the whole run (warm-up
included), so per-second rates are computed over the sampler window, not over
iperf3's reported test window.

## 2. Controls — the gate that had to pass before any number is read

| family | native | nft | v0.3.1 | main |
|---|---|---|---|---|
| positive allowed TCP flow completes | 1 | 1 | 1 | 1 |
| denied TCP flow refused, listener **up** on the denied port | 0 (allowed, 4 ms) | 1 (8012 ms) | 1 (8011 ms) | 1 (8012 ms) |
| expectation | allowed (no enforcement) | refused | refused | refused |

The denied-port listener runs for the whole run, so a refusal cannot be an absent
listener, and a policy DROP is separated from a TCP RST by the elapsed time
(≥1 s = drop, milliseconds = reset). Recovery: 210/210 (native, nft) and 300/300
(`v031`, `main`) repetitions completed an allowed flow after the load stopped.

**Load-pressure controls** (`main` and `v031`, 60 load-pressure repetitions
each, UDP 64 B at 2000/4000 Mbit/s offered): the denied flow was refused in
**60/60** repetitions (≥8.0 s each = DROP), the positive flow completed in 60/60,
and the daemon's `goshisen_queue_overflow_total{cause="user_drop"}` accounted for
the loss.

**What was NOT exercised:** `queue_dropped` (the kernel's own queue-full counter)
stayed **0 in every repetition**, and queue occupancy peaked at ≈165 of the
configured 256/1024/4096. This run therefore says nothing about kernel
queue-exhaustion behaviour; it exercises the *userspace-backlog* limit
(`queue_user_dropped`) only. An experiment that does produce `queue_dropped > 0`
is a separate deliverable, reported with its own evidence (§8).

## 3. TCP through the daemon

Received throughput, median of 5, Mbit/s; `-l` sets the write size, so the packet
rate is MSS-bound (the estimate column of `summary.txt`).

| path | v4 64 B | v4 512 B | v4 1514 B | v6 64 B | v6 512 B | v6 1514 B |
|---|---:|---:|---:|---:|---:|---:|
| native | 666.1 | 4 762.8 | 9 886.3 | 668.1 | 4 873.0 | 11 104.8 |
| nft (equivalent ruleset) | 687.2 | 4 645.4 | 2 591.2 | 655.3 | 4 727.3 | 10 832.8 |
| `goshisen` v0.3.1 | 560.1 | 752.5 | 765.0 | 566.0 | 712.5 | 716.4 |
| `goshisen` main | 565.1 | 748.4 | 765.1 | 570.7 | 744.6 | 747.3 |

Daemon CPU: 78–89 % of the single core it is pinned to, i.e. ≈9.1 µs of
window-averaged CPU per accepted packet (main; v0.3.1 9.3 µs); RSS ≈ 15.5 MiB
(flat across loads); `queue_dropped` 0 and per-run `queue_user_dropped` ≤ 1.2 %
(here the daemon keeps up with TCP).

## 4. UDP 64 B — userspace delivery, not the queue

IPv4, median of 5. Cell: `sent / received` Mbit/s and the client-reported loss.

| offered Mbit/s | native | nft | v0.3.1 | main |
|---:|---|---|---|---|
| 10 | 10.0 / 10.0, 0.00 % | 10.0 / 10.0, 0.00 % | 10.0 / 10.0, 0.00 % | 10.0 / 10.0, 0.00 % |
| 50 | 50.0 / 50.0, 0.00 % | 50.0 / 50.0, 0.00 % | 50.0 / 48.8, 2.45 % | 50.0 / 48.8, 2.50 % |
| 100 | 100.0 / 100.0, 0.00 % | 100.0 / 100.0, 0.00 % | 100.0 / 52.7, 45.26 % | 100.0 / 54.3, 45.52 % |
| 250 | 204.5 / 204.5, 0.00 % | 174.5 / 174.5, 0.00 % | 160.1 / 56.4, 64.81 % | 160.3 / 54.3, 65.48 % |
| 500 | 206.5 / 206.5, 0.00 % | 173.2 / 173.2, 0.00 % | 160.7 / 53.9, 64.72 % | 160.4 / 54.3, 64.83 % |
| 1000 | 206.3 / 205.6, 0.00 % | 173.6 / 173.6, 0.00 % | 158.9 / 56.4, 64.22 % | 161.2 / 55.4, 65.25 % |

Through the daemon, **delivered** throughput saturates at ≈54–56 Mbit/s
(≈106–110 kpps of the ≈300 kpps offered; the rest is lost in kernel
backlog-to-userspace drops, §5) at 95–98 % of the pinned core — that is ≈8.7–9.1 µs
of window-averaged CPU per accepted packet. Kernel-only paths carry the same
offered load with zero loss, limited only by the generator. v0.3.1 and main are
the same ceiling.

**Derived loss knee** (highest offered rate with median loss < 1 %; the offered
ladder is coarse, so the knee is a bound, not an optimum):

| path | 64 B | 512 B | 1514 B |
|---|---|---|---|
| native | ≥1000 (0 % at every rate) | ≥1000 | ≥1000 |
| nft | ≥1000 | ≥1000 | ≥1000 |
| v0.3.1 | 10 | 100 | 250 |
| main | 10 | 100 | 250 |

## 5. Where the packets are lost: `queue_user_dropped`, not `queue_dropped`

| point (`main`) | received Mbit/s | loss % | occupancy max | kernel `queue_dropped` | kernel `queue_user_dropped` | daemon `{cause="user_drop"}` |
|---|---:|---:|---:|---:|---:|---:|
| f4 UDP 64 B q256 @2000 | 54.1 | 65.57 | 164 | 0 | 1 456 337 | 1 378 698 |
| f4 UDP 64 B q1024 @2000 | 55.4 | 65.20 | 165 | 0 | 1 423 144 | 1 326 753 |
| f4 UDP 64 B q4096 @2000 | 54.6 | 65.43 | 166 | 0 | 1 433 230 | 1 366 432 |
| f6 UDP 64 B q256 @2000 | 54.5 | 65.66 | 165 | 0 | 1 476 138 | 0 |
| f6 UDP 64 B q1024 @2000 | 53.7 | 65.56 | 163 | 0 | 1 461 726 | 0 |
| f6 UDP 64 B q4096 @2000 | 55.2 | 66.21 | 161 | 0 | 1 483 192 | 0 |

Three conclusions, all counter-derived and all scoped to this environment:

1. **The kernel queue never filled here.** Occupancy saturated at ≈165 of
   256/1024/4096 and `queue_dropped` was 0 at every queue length, at every
   offered load in this matrix: the losses are the kernel's backlog *toward
   userspace* (`queue_user_dropped`), i.e. the listener could not drain the
   queue fast enough. Within this environment, at these loads, growing
   `queue_maxlen` cannot recover those packets — but this does **not** generalize
   to kernel queue exhaustion, which was never reached (§2) and is a separate
   experiment (§8).
2. The daemon's counter and the kernel's partly agree on IPv4 (1.33–1.38 M vs
   1.42–1.46 M: the kernel also counts datagrams it dropped before queuing them
   to the listener socket; same order, same sign) — attribution works.
3. **Observability gap:** on IPv6 the kernel recorded ≈1.46–1.48 M user-drops on
   **queue 1** while `goshisen_queue_overflow_total{cause="user_drop"}` did not
   move at all (delta 0 in every IPv6 run; on IPv4 the same counter reports
   ≈1.33–1.38 M). The daemon's overflow accounting clearly does not cover the
   IPv6 queue. Enforcement is unaffected (fail-closed holds, §2); the *metric*
   is. Tracked and fixed separately (correctness PR).

## 6. v0.3.1 vs main

`main/compare.txt` holds the full table (bootstrap CI of the median difference of
**received** throughput, pre-declared ±3 % margin; only a CI entirely inside the
margin is `equivalent`). No row is a regression:

| point | v0.3.1 | main | Δ | 95 % CI | call |
|---|---:|---:|---:|---|---|
| f4 TCP 64 B | 560.1 | 565.1 | +0.9 % | [−1.2, +2.2] | equivalent |
| f4 TCP 512 B | 752.5 | 748.4 | +0.5 % | [−6.4, +1.3] | inconclusive |
| f4 TCP 1514 B | 765.0 | 765.1 | −0.0 % | [−7.6, +6.7] | inconclusive |
| f6 TCP 64 B | 566.0 | 570.7 | −0.8 % | [−3.0, +2.2] | equivalent |
| f4 UDP 64 B @100 | 52.7 | 54.3 | +3.0 % | [−4.0, +4.5] | inconclusive |
| f4 UDP 64 B @1000 | 56.4 | 55.4 | −1.8 % | [−3.2, +6.7] | inconclusive |
| qlen f4 q256 @2000 | 55.1 | 54.1 | +1.8 % | [−2.4, +5.9] | inconclusive |

With 5 repetitions most ±3 % calls are `inconclusive`, exactly as the Phase 3
discipline predicts: this design cannot demonstrate ±3 % equivalence at that
margin — it can only show that nothing moved beyond the margin. **No regression
was detected; equivalence is claimed only where the interval is inside the
margin** (2 rows here), and `inconclusive` is never reported as equivalence.

## 7. Ranked bottlenecks (mechanism, not absolute numbers)

1. **Userspace drain of the NFQUEUE** dominates in this environment: 64-byte UDP
   is delivered at ≈54–56 Mbit/s (≈106–110 kpps) while the kernel-only paths
   carry the same offered load loss-free, and the daemon sits at 95–98 % of its
   pinned core. The drops are `queue_user_dropped` (kernel backlog toward
   userspace), not `queue_dropped`.
2. **Per-packet cost ≈8.7–9.3 µs, and it is the payload that costs, not the
   bytes**: 64-byte UDP pays ≈9 µs of window-averaged CPU per accepted packet
   while TCP's MSS-sized segments carry ≈0.75 Gbit/s for the same ≈9 µs per
   packet. This is a *coarse, unprofiled* figure: no `perf`/pprof was available,
   so it does **not** separate netlink receive cost from verdict-engine cost —
   profiling is required before naming either as the cause.
3. **Generator ceiling**: at 64-byte payloads the client cannot push past
   ≈206 Mbit/s (native) / ≈174 Mbit/s (nft), so the highest offered rates are
   unattainable and are reported as `sent < offered`; a stronger generator is
   needed to probe the kernel-only paths.
4. **IPv6 overflow accounting** (§5.3): the metric an operator would alert on is
   silent for IPv6.
5. Not observed as limits here: `queue_maxlen` (no effect in this environment),
   memory (RSS flat at ≈15.5 MiB), conntrack state table (no errors in the
   metrics), kernel queue exhaustion (`queue_dropped` 0 everywhere — reached
   only with the listener stopped, §8).

## 8. Overload validation — the four causes separated, both recoveries covered

The matrix above never reached kernel queue exhaustion (§5.1, §9 Task 3). A
separate phase set does it on purpose — one cause per phase, with the daemon's
`queue_maxlen` and the listener's state as the only variables (`--points
exhaust`, workflow job *layer D overload validation*). Run `48794894697`,
harness `c04ec50`, same runner class; rows appear in execution order:

| phase | listener | qlen | offered | kernel `queue_dropped` | `queue_user_dropped` | occupancy (phase end) | positive control | negative control |
|---|---|---:|---|---:|---:|---:|---|---|
| userspace-saturation | running (load stopped before the controls) | 1024 | 2000 Mbit/s UDP | 0 | 1 294 431 | 0 | **completes** | refused, 8012 ms |
| kernel-queue-exhaustion | SIGSTOPped | 4 | 4000-datagram flood | **3 996** | 0 | **4** | refused | refused, 8012 ms |
| recovery-resume | the *same* daemon after SIGCONT | 4 | — | — | — | — | **completes** | refused, 8012 ms |
| netlink-delivery-failure | SIGKILLed, rules kept | 1024 | 4000-datagram flood | unreadable | 0 | — (no queue) | refused | refused, 8012 ms |
| recovery-restart | a *fresh* daemon process | 1024 | — | — | — | — | **completes** | refused, 8012 ms |

Raw evidence: `evidence/perf-phase3/layer-d/overload-48794894697/`. Per phase
`q.before`/`q.after` are the kernel's own rows (`queue_total`,
`queue_dropped`, `queue_user_dropped`), `ruleset.before`/`after` the queue rule
and its nft packet counter, `phase.kv` every recorded value, `metrics.*` the
daemon's counters (empty where the daemon could not answer) and `flood.out`
what the generator actually sent. `occupancy` is `queue_total` at the end of the
phase: the saturation phase drains before its snapshot, which is why 0 there
does not contradict §5's ≈165 peak, while the stopped phase's 4 is
`queue_maxlen` itself. The `recovery-resume` controls are the `resume_*` fields
of the kernel-queue-exhaustion directory.

What this establishes:

1. **Kernel queue exhaustion is reachable, and the two counters separate the two
   failure modes.** With the listener stopped and `queue_maxlen` 4, the queue
   filled exactly to `queue_total = 4` and 3 996 of the 4 000 datagrams were
   dropped as `queue_dropped`, with `queue_user_dropped` at 0 — the mirror image
   of §5, where the queue never filled and every loss was `queue_user_dropped`.
   `queue_maxlen` therefore *does* bound the backlog once the listener stops
   draining it; it is not a limiter only while the listener runs (§7.5).
2. **Enforcement stays fail-closed in every phase**, and the queue rule's own
   counter accounts for the traffic: 2 039 919 packets in the saturation phase,
   4 000 (the whole flood) in each of the two stopped-listener phases.
3. **Under userspace saturation the allowed control still completes** while a
   denied flow is refused: saturation costs throughput, it does not disable
   enforcement (§2's fail-closed requirement, now also at qlen 1024 with 2 000
   Mbit/s offered). That control runs *after* the load stops, which is also the
   load-decrease recovery case for the same daemon; §3's post-load
   `recovery_positive` covers it per repetition on the matrix paths.
4. **A negative control has to be a drop, not an RST.** Every refusal in the
   table is 8 012 ms — the 8 s dial timeout, i.e. the packets were dropped. A
   closed port answers in milliseconds, so a fast refusal now fails the run
   instead of passing as "enforcement" (the same ≥1 s rule `run_controls`
   applies). The denied-port listener is up throughout (it is a `listen-echo`
   process on the denied port), so "refused" cannot be explained by an absent
   listener either.
5. **Both recovery paths are covered, with live controls.** `recovery-resume`
   brings the *stopped* daemon back with SIGCONT and requires it to decide
   traffic again: the allowed flow completes and the denied flow is dropped (a
   metrics scrape alone is not accepted as recovery). `recovery-restart` starts
   a *different* process after the kill and is held to the same two controls;
   the two are recorded as separate rows so "the same daemon recovered" cannot be
   confused with "a new daemon was healthy".
6. **A listener killed with the rules left installed leaves no per-queue counter
   to read** — after SIGKILL the queue instance is gone, so
   `/proc/net/netfilter/nfnetlink_queue` has no row and the harness reports the
   delta as `n/a` rather than a fabricated 0. The observables that remain are
   the surviving rule (`packets 4000` on the IPv4 `queue to 0` rule), a refused
   allowed control, and the fresh daemon that decides traffic again — the
   fail-closed-by-absence claim stated in terms of what can be measured.
7. **A phase that produces no signal now fails the run**: no user drops under
   saturation, no kernel drops with a stopped listener, no packets on the queue
   rule, an allowed flow decided with no listener (fail-open), or a negative
   control that refused too fast to be a drop each mark the run failed instead of
   being recorded as a row of zeros or a vacuous pass.

Scope is unchanged: runner-grade functional evidence, not acceptance throughput
(§0; design §6).

## 9. What still has to be done

- **Task 2 (done, #265):** the overflow metric accounts for both configured
  NFQUEUE instances — `queue_num` (IPv4) and `queue_num+1` (IPv6) — each against
  its own baseline, so a queue that is re-bound, disappears or wraps cannot
  fabricate a delta. Verified on a real kernel by overflowing each family in turn
  and reconciling the metric against that queue's own counters (metric +1996 vs
  kernel +1996 for each).
- **Task 3 (done, §8):** `queue_dropped > 0` is produced on purpose (listener
  SIGSTOPped, `queue_maxlen` 4) and separated from netlink delivery failure,
  userspace processing saturation and generator limits, with the enforcement and
  recovery checks repeated in each phase: run `48794894697`,
  `evidence/perf-phase3/layer-d/overload-48794894697/`.
- **Dedicated host (deferred, hardware-dependent):** re-measure §3–§4 on an idle
  host with a NIC in the path (T2), `perf` counters, and a load sweep around the
  *measured* knee instead of this fixed ladder; then re-rank §7.
- No production optimization was implemented in this phase.
