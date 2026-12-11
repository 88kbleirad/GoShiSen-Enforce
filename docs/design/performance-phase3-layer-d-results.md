# Performance — Layer D on a shared runner (executed, not acceptance-grade)

**Status: EXECUTED on a shared CI runner; the Layer D acceptance gate is still
NOT satisfied.** Layer A–C remain complete (`docs/design/performance-phase3.md`);
Phase 3 is not complete. This document reports what was measured, what it proves
and what it cannot prove. The plan is
`docs/design/performance-phase3-layer-d.md`; the raw evidence is under
`evidence/perf-phase3/layer-d/runner-48741656478/`.

## 0. Why this is not acceptance evidence

§6 of the plan forbids presenting numbers from a shared CI runner as production
throughput or latency, and §1 requires a dedicated, idle host (≥4 vCPU, ≥8 GiB,
no NIC-sharing, `iperf3`, optionally `perf`). The dev container cannot run Layer
D at all (kernel built without `CONFIG_NETFILTER_NETLINK_QUEUE`), so this run
uses the free stock-kernel GitHub runner as the only available environment with
a real NFQUEUE. It is **shared and virtualised**: the absolute numbers below are
relative-only and must be re-measured on a dedicated host before any of them is
quoted as a product claim. Everything factual about *mechanism* (drop causes,
queue occupancy, control behaviour, invariance of the bottleneck to queue
length) is unaffected by that caveat, because those are counter-derived.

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
| points per enforce shard | 300 repetitions (TCP 30, UDP core 180, queue-length 30, saturation 60) |

Measurement hygiene that is part of the method, not a detail: without `-w 2M`
and `--pacing-timer 100`, iperf3 itself drops 13–24 % of 64-byte datagrams on
*any* path (measured on loopback) and emits ~200-datagram bursts; both would
otherwise be misread as path loss.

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

**Fail-closed under saturation** (`main` and `v031`, 60 saturation repetitions
each, UDP 64 B at 2000/4000 Mbit/s offered): the denied flow was refused under
load in **60/60** repetitions (≥8.0 s each = DROP), the positive flow completed
under load in 60/60, kernel `queue_dropped` = **0**, and the daemon's
`goshisen_queue_overflow_total{cause="user_drop"}` accounted for the loss. No
verdict was ever emitted for the denied flow.

## 3. TCP through the daemon

Median of 5, Mbit/s; `-l` sets the write size, so the packet rate is MSS-bound
(the estimate column of `summary.txt`).

| path | v4 64 B | v4 512 B | v4 1514 B | v6 64 B | v6 512 B | v6 1514 B |
|---|---:|---:|---:|---:|---:|---:|
| native | 666.1 | 4 762.8 | 9 886.3 | 668.1 | 4 873.0 | 11 104.8 |
| nft (equivalent ruleset) | 687.2 | 4 645.4 | 2 591.2 | 655.3 | 4 727.3 | 10 832.8 |
| `goshisen` v0.3.1 | 560.1 | 752.5 | 765.0 | 566.0 | 712.5 | 716.4 |
| `goshisen` main | 565.1 | 748.5 | 765.1 | 570.7 | 744.6 | 747.3 |

Daemon CPU: 78–89 % of the single core it is pinned to; RSS ≈ 15.5 MiB
(flat across loads); kernel queue drops 0 and per-run user drops ≤ 1.2 % (the
daemon keeps up with TCP at these rates).

## 4. UDP — the userspace path saturates, and the queue is not the reason

UDP 64 B, IPv4, median of 5; cell = achieved Mbit/s / client-reported loss.

| offered Mbit/s | native | nft | v0.3.1 | main |
|---:|---|---|---|---|
| 10 | 10.0 / 0.00 % | 10.0 / 0.00 % | 10.0 / 0.00 % | 10.0 / 0.00 % |
| 50 | 50.0 / 0.00 % | 50.0 / 0.00 % | 50.0 / 2.45 % | 50.0 / 2.50 % |
| 100 | 100.0 / 0.00 % | 100.0 / 0.00 % | 100.0 / 45.26 % | 100.0 / 45.52 % |
| 250 | 204.5 / 0.00 % | 174.5 / 0.00 % | 160.1 / 64.81 % | 160.3 / 65.48 % |
| 500 | 206.5 / 0.00 % | 173.2 / 0.00 % | 160.7 / 64.72 % | 160.4 / 64.83 % |
| 1000 | 206.3 / 0.00 % | 173.6 / 0.00 % | 158.9 / 64.22 % | 161.2 / 65.25 % |

The daemon's ceiling is ≈160 Mbit/s ≈ 305 kpps achieved (≈96 % of its pinned
core); v0.3.1 and main are the same ceiling. The client is the limit on the
kernel-only paths (206 Mbit/s native, 174 Mbit/s nft — the nft figure includes
the `ct state` lookup).

**Derived loss knee** (highest offered rate with median loss < 1 %):

| path | 64 B | 512 B | 1514 B |
|---|---|---|---|
| native | ≥1000 (0 % at every rate) | ≥1000 | ≥1000 |
| nft | ≥1000 | ≥1000 | ≥1000 |
| v0.3.1 | 10 | 100 | 250 |
| main | 10 | 100 | 250 |

## 5. Where the packets are lost: `user_drop`, not the queue

| point (`main`) | achieved Mbit/s | loss % | occupancy max | kernel `queue_dropped` | kernel `queue_user_dropped` | daemon `{cause="user_drop"}` |
|---|---:|---:|---:|---:|---:|---:|
| f4 UDP 64 B q256 @2000 | 162.4 | 65.57 | 164 | 0 | 1 456 337 | 1 378 698 |
| f4 UDP 64 B q1024 @2000 | 159.5 | 65.20 | 165 | 0 | 1 423 144 | 1 326 753 |
| f4 UDP 64 B q4096 @2000 | 162.2 | 65.43 | 166 | 0 | 1 433 230 | 1 366 432 |
| f6 UDP 64 B q256 @2000 | 165.0 | 65.66 | 165 | 0 | 1 476 138 | 0 |
| f6 UDP 64 B q1024 @2000 | 163.7 | 65.56 | 163 | 0 | 1 461 726 | 0 |
| f6 UDP 64 B q4096 @2000 | 165.7 | 66.21 | 161 | 0 | 1 483 192 | 0 |

Three conclusions, all counter-derived:

1. **The kernel queue never fills.** Occupancy saturates at ≈165 of 256/1024/4096
   and `queue_dropped` is 0 at every queue length: growing `queue_maxlen` cannot
   help, because the drops happen in the kernel's backlog *toward userspace*
   (`queue_user_dropped`, and the daemon's own `cause="user_drop"`), i.e. the
   listener cannot drain the queue fast enough. The queue-length axis is
   therefore not a tuning lever for this workload.
2. The daemon's counter and the kernel's counter agree on IPv4 (1.33–1.38 M vs
   1.42–1.46 M: the kernel also counts drops of packets it never queued to the
   listener socket; same order, same sign) — attribution works.
3. **Observability gap found:** on IPv6 the kernel recorded ≈1.46–1.48 M
   user-drops on **queue 1** while `goshisen_queue_overflow_total{cause="user_drop"}`
   did not move at all (delta 0 in every IPv6 run; on IPv4 the same counter
   reports ≈1.42 M). The daemon's overflow watcher appears to read only its
   first queue, so v6 overflow is invisible to the metrics endpoint. Enforcement
   is unaffected (fail-closed holds, §2); the *observability* contract of
   `goshisen_queue_overflow_total` is not met for IPv6.

## 6. v0.3.1 vs main

`main/compare.txt` holds the full table (bootstrap CI of the median difference,
pre-declared ±3 % margin; only a CI entirely inside the margin is `equivalent`).
No row is a regression:

| point | v0.3.1 | main | Δ | 95 % CI | call |
|---|---:|---:|---:|---|---|
| f4 TCP 64 B | 560.1 | 565.1 | +0.9 % | [−1.2, +2.2] | equivalent |
| f4 TCP 512 B | 752.5 | 748.5 | +0.5 % | [−6.4, +1.3] | inconclusive |
| f4 TCP 1514 B | 765.0 | 765.0 | −0.0 % | [−7.6, +6.7] | inconclusive |
| f6 TCP 64 B | 566.0 | 570.7 | −0.8 % | [−3.0, +2.2] | equivalent |
| f4 UDP 64 B @100 | 100.0 | 100.0 | −0.0 % | [−0.0, +0.0] | equivalent |
| f4 UDP 64 B @1000 | 158.9 | 161.2 | −1.4 % | [−3.8, +1.1] | inconclusive |
| qlen f4 q256 @2000 | 160.2 | 162.4 | −1.3 % | [−2.9, +0.0] | equivalent |

With 5 repetitions most ±3 % calls are `inconclusive`, exactly as the Phase 3
discipline predicts: this design cannot demonstrate ±3 % equivalence at that
margin — it can only show that nothing moved beyond the margin. **No regression
was detected; equivalence is claimed only where the interval is inside the
margin.**

## 7. Ranked bottlenecks (mechanism, not absolute numbers)

1. **Userspace drain of the NFQUEUE** — the dominant limiter. It caps 64-byte
   UDP at ≈160 Mbit/s/≈305 kpps and TCP at ≈0.57–0.77 Gbit/s (single pinned
   core, ≈78–96 % CPU) against 9.9–11.1 Gbit/s for the kernel-only path.
   Small packets cost the most; the CPU is the constraint, not the kernel queue.
2. **Per-packet cost grows as the payload shrinks** — 64 B UDP costs ≈2.6 µs of
   daemon CPU per packet at the ceiling (1 core / 305 kpps), whereas TCP's
   MSS-sized segments keep the same byte rate far cheaper.
3. **IPv6 overflow accounting** — not a throughput bottleneck, but the metric
   that operators would alert on is silent for IPv6 (§5).
4. Not observed as limits here: `queue_maxlen` (no effect, §5), memory (RSS flat
   at ≈15.5 MiB), conntrack state table (no errors in the metrics).

## 8. What the dedicated run must still do

Unchanged from the plan's §1/§4/§5, now with a baseline to compare against:

- run on a dedicated, idle host with a NIC in the path (T2) as well as T1, with
  `perf` counters available;
- sweep the offered load around the *measured* knee (the plan's 10/25/50/100 %,
  then 150/200 % for saturation) instead of this run's fixed ladder;
- re-measure the curves in §3–§4 there; the rank order of §7 is the hypothesis
  to confirm or falsify;
- treat §5's `user_drop` finding and the IPv6 accounting gap as candidates for a
  follow-up engineering issue — **no production optimization was implemented in
  this phase**.
