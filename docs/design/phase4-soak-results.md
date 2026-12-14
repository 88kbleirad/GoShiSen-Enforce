# Phase 4 — S0/S1 soak results (runner-grade)

**Status: S0 and S1 complete; S0 green on the tested revision, S1 green with one
open resource finding (§4.2).** This is the measurement record for approval gate 5
of [`phase4-reliability-investigation.md`](phase4-reliability-investigation.md) §8,
produced with the harness of §5.1. It changes no production code.

Per design §6 of `performance-phase3-layer-d.md`, everything here is
**runner-grade**: the numbers are relative to the GitHub-hosted `ubuntu-24.04`
runner that produced them, and they are not production performance evidence.
S2 (6 h) and S3 (24 h) need a dedicated idle host and remain deferred.

## 1. Revisions measured

| stage | minutes | run | revision | daemon sha256 | result |
|---|---|---:|---|---|---|
| S0a | 15 | [49059704829](https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/49059704829) | `4441ea7` | `08d69ace…` | green, but found harness defects F7/F8 |
| S0b | 15 | [49062506259](https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/49062506259) | `6097a9d` | `2e0f407e…` | red: found harness defect F9 |
| S0c | 15 | [49064486149](https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/49064486149) | `2f65348` | `d4cd0e41…` | **green** |
| S1 | 60 | [49066002694](https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/49066002694) | `2f65348` | `d4cd0e41…` | **green**, one open resource finding |

Toolchain: `go1.27.5` (the workflow pin and this workstation's toolchain).
Runner: `Linux 7.0.0-1018-aws` (S0b/S0c) and `7.0.0-1020-azure` (S1), x86_64,
4 vCPU, ~16 GiB, `CONFIG_NETFILTER_NETLINK_QUEUE=y`, uid 0.

The raw records of all four runs are committed under
[`evidence/perf-phase4/soak/`](../../../evidence/perf-phase4/soak/README.md)
(manifests, summaries, `timeseries.jsonl`, `controls.jsonl`, `workload.jsonl`,
gzipped `daemon.log` and iperf3 JSON); every number quoted below is reproduced
from those files. The uncompressed artifacts (including the policy store) stay in
the workflow run's artifact for 30 days. CI is green on every revision pushed
(`4441ea7`, `6097a9d`, `2f65348` — runs 49059704843, 49062506295, 49064486140,
including the privileged integration job).

The tested revision is the harness as it stands on `test/phase4-soak` at `2f65348`.
The three earlier runs are kept because the staged process is what produced the
findings in §2.

## 2. Harness defects the staged runs found (all fixed before S1)

| id | defect | how it showed | consequence if shipped |
|---|---|---|---|
| F7 | `window_stable` sent the **IPv4** server literal with `-6` (`iperf3 -c "$S4" -6`), so the TCP v6 generator died client-side with `EAI_ADDRFAMILY` in every window | S0a: `w-tcp6.json` held 5 identical `unable to connect … Address family for hostname not supported` objects, 0 bytes | the plausible cover story for an IPv6 enforcement bug — a "passing" soak that never sent one v6 TCP packet |
| F8 | generator evidence was lossy and unaccounted: `timeout <secs>` killed iperf3 in the same second as its own `-t <secs>` (truncated JSON, no server report), every window overwrote the same four filenames, and `\|\| true` discarded the exit status | S0a: TCP v4's JSON was unparsable, UDP `recv=0` for every run, and nothing recorded whether a generator produced traffic | silent generator failure (exactly F7), and no load-profile evidence |
| F9 | the new accounting read only `end.sum`, which iperf3 3.16 writes for UDP; **TCP** totals are `end.sum_sent` | S0b: all eight TCP records judged "produced nothing" while the runs had moved ≈1.1 GB each | the same bug class in reverse: a dead generator can be reported as alive |

F7/F8 are fixed in `6097a9d` and F9 in `2f65348`, each with its own verification in
the commit that introduced it. F7 is why S0 is reported at all: the first S0 looked
green while one of its eight generators never ran.

## 3. Measurement validity

| check | S0c (15 min) | S1 (60 min) |
|---|---|---|
| IPv4 **and** IPv6 connectivity | tcp4 4.45 GB, tcp6 4.29 GB, udp4/udp6 750 MB each sent | tcp4 9.35 GB, tcp6 9.19 GB, udp4/udp6 2.81 GB each sent |
| TCP and UDP reach live listeners | UDP `recv == sent` to within 0.003 % (server-reported 0 loss); churn 25 647/25 647 answered | same, over 15 runs per iperf target; churn 74 386/74 386 answered |
| denied traffic stays blocked | 35/35 controls; every refusal at ≈8.01 s (the DROP, not a closed port) | 146/146 controls; refusals 8 005–8 013 ms (p50 8 012) |
| policy reloads | 14/14, 0 failures | 70/70, 0 failures |
| sampler alive for the whole period | 90 samples over 893 s, gaps 10–11 s | 360 samples over 3 610 s, gaps 10–11 s |
| missing samples / unavailable metrics reported | 0 gaps; the absent F2 gauge reported as `stats_available=-1` in all 90 samples | 0 gaps; `-1` in all 360 samples |
| workload matches the documented profile | stable 5×, saturated 10×, churn 10×, api+reload 25× | stable 15×, saturated 30×, churn 30×, api+reload 70×; see §6.1 for the phase-selection deviation |

Generator accounting (S1): 220 records, **0 failed** — tcp4/tcp6/udp4/udp6 15 runs
each, sat-udp4 30 (3.19 GB offered, 1.59 GB delivered), flood-deny-udp 30 ×
20 000 packets, churn 74 386 connections, api-reads 70 × 40 requests. Each record
carries the exit status, the bytes iperf3 itself reported and any error string.

## 4. Reliability analysis

### 4.1 S0 smoke (15 min) — no resource claims

S0 exists to prove the harness, counters and crash-freedom, so only the shape of the
series is read here. The series is complete (90 samples, max gap 11 s) and every
counter moves in the windows that should move it.

| quantity | S0c first → last | shape |
|---|---|---|
| RSS | 10,580 → 16,612 KiB | +5.1 MiB warm-up in the first 10 s, then a plateau (second-half mean 16,448 KiB, stdev 183) |
| open FDs | 9 → 9 | flat |
| CPU | 1 → 37,059 jiffies | 0.42 cores average over 893 s; peaks 1.4 cores (saturated windows), ~0.02 cores idle |
| verdicts | 284 → 23,249,285 | 23.19 M accepted, 59,342 dropped by policy |
| queue drops | kernel 0; userspace 0 → 27,143,456 | userspace-backlog drops only in saturated windows (1.4–2.25 M per 10 s sample) |
| backend errors | 2 → 51,561 | all `receive` (`parse_errors=0` at shutdown), concentrated in saturated windows |
| queue instances | 2 → 2 | both NFQUEUE instances bound in every sample |
| policy store | 0 → 17,883 B | 14 immutable version files, one per SIGHUP reload — expected persistent growth |
| readiness | 200 in 90/90 samples | 0 transitions |

### 4.2 S1 (60 min) — the finding

| quantity | S1 first → last | shape |
|---|---|---|
| RSS | 10,588 → 17,300 KiB | +5.1 MiB warm-up in the first 10 s, then a **steady upward drift of ≈+1.0 MiB/h** (5-minute medians: 15,976 → 17,128 KiB); range 15,968–17,784 |
| open FDs | 9 → 9 | flat for the whole hour — no descriptor leak |
| CPU | 1 → 159,048 jiffies | 1,590 s CPU over 3,610 s = 0.44 cores average; per-sample rate p50 15 jiffies/s, p90 126, max 148 (1.48 cores) |
| verdicts | 217 → 56,279,674 | 55.85 M accepted, 432,836 dropped by policy |
| queue drops | kernel 0; userspace 0 → 25,210,342 | userspace-backlog drops, saturated windows only |
| backend errors | 0 → 14,406 | all `receive` (`parse_errors=0`; the shutdown line reports 14,405 receiver errors, the last scrape precedes shutdown), 0.03 % of verdicts; no receiver gave up and the process never restarted |
| queue instances | 2 → 2 | both instances bound for all 360 samples |
| policy store | 0 → 89,227 B | 70 version files × 1,275 B — expected persistent growth |
| readiness | 200 in 360/360 samples | 0 transitions, while 70 reloads and 25 M backlog drops occurred |

**The open finding: a small, steady RSS drift of ≈+1 MiB/h that this run cannot
attribute.** It is reported rather than explained away:

- It is **not** the store: 87 KiB of version files per hour (70 × 1,275 B) is ~8 %
  of the drift, and samples in which a policy was published average **−0.7 KiB**.
- It is **not** an unbounded cache: per-sample change has median **0 KiB**, 125 of
  359 deltas are **negative** (mean +18.7, stdev 331 KiB), and RSS *falls* by an
  average of 67 KiB per sample during saturated windows — the runtime is returning
  memory, so nothing is monotonically retained within the hour.
- It is **not** a step: the largest single-sample increases (600–750 KiB) carry no
  store step and are spread across the hour, consistent with Go heap/scavenger
  behaviour rather than with a structure that grows per event.
- It **cannot be excluded as a slow leak**: the run has no idle tail and no Go
  heap/goroutine samples, so a persistent sub-MiB/h growth is indistinguishable
  from a rising heap watermark. At this rate 24 h would add ≈24 MiB to a ~17 MB
  resident set.

Decisive follow-ups (S2/S3 on a dedicated host, per design §5): add a 5-minute idle
tail after the load stops, and sample Go heap and goroutine counts (the harness's
documented gaps, §6.3) — with those, "returns to the post-load baseline" becomes a
measurable property instead of an inference from RSS.

Recovery after each burst: after every saturated window the CPU rate and the
userspace-drop rate return to the stable-window baseline within one sample, and the
policy-drop count stops — nothing is left queued, backed up or latched across the
70 reloads.

## 5. Security invariant results

| invariant | S0c | S1 |
|---|---|---|
| a denied flow never passes | 35/35 controls refused at the daemon's DROP | 146/146 controls refused, 8 005–8 013 ms |
| readiness is truthful while running | `/readyz` 200 in 90/90 samples | 200 in 360/360 samples, 0 transitions |
| fail-closed under overload | `goshisen_queue_overflow_total{cause="kernel_drop"}` stayed **0**: the kernel queue never had to drop; overload appeared as userspace-backlog drops and `receive` errors, dropped, never bypassed | same: kernel drops **0** for the whole hour against 25.2 M backlog drops |
| a reload cannot leave enforcement off | reloads 14/14; a control ran immediately after every reload window | reloads 70/70; a control after each of the 70 reload windows |
| no restart, no half-stop | one startup line, one shutdown line (`hook left in place (fail-closed)`), no recovery/offload warnings | same; 105 rate-limited overflow WARNs, no ERROR |

## 6. Known deviations and follow-ups

Not fixed in this PR, deliberately: the harness must stay identical to the revision
that was measured, so the numbers above stay reproducible.

1. **Phase selection is clock-bucketed, not round-robin.** `phase = elapsed/60 % 4`
   lets a window that runs longer or shorter than 60 s repeat or skip its own phase,
   so the cycle is ~3.7 min and the fast windows repeat (S1: stable 15×, saturated
   30×, churn 30×, api+reload 70×) instead of the "repeating 10 min" written in
   §5 of the investigation. Every documented load type ran repeatedly, so no profile
   is missing; the cycle length is not the documented one. Fix: carry a counter
   (`phase=$(( (phase + 1) % 4 ))`).
2. **Backend errors are not split by kind.** The sampler sums
   `goshisen_backend_errors_total` over `kind`; the shutdown line proves they were
   all `receive` here, but a `send` or `parse` error would only be visible at the
   end of the run.
3. **Go heap, goroutines and GC are not sampled** (§5 of the investigation lists
   them as candidates): RSS is the only memory signal, which is exactly what makes
   §4.2 unattributable.
4. **`manifest.txt`'s `churn_connections` is the last window's count**, not the
   run's total (S1: 2,543 in the manifest vs 74,386 in `workload.jsonl`). The
   per-window records carry the truth; the manifest line should accumulate.
5. **The F2 gauge is absent from this revision** (`stats_available=-1` in every
   sample): the queue-stats watcher remediation was proposed at measurement time
   and has since been implemented (a separate PR) — the harness already samples
   `goshisen_queue_stats_available` / `..._read_errors_total`, so the next run
   reports them, and the absence was reported explicitly rather than read as
   "monitoring is off".
6. **No idle tail** in the load profile, which is why §4.2 cannot separate a leak
   from a heap watermark — and no Go heap/goroutine samples, for the same reason.
   Both are addressed by the S2/S3 harness revision
   ([`phase4-soak-v2.md`](phase4-soak-v2.md)), which is prepared and **not
   executed**.

## 7. Status of the other Phase 4 items (unchanged by this run)

| item | status |
|---|---|
| F1 hook drift | **reproduced** (#269, privileged run 48848334700): the table can vanish while `/readyz` stays 200; remediation options in §2/F1, none implemented |
| F2 queue-stats watcher | characterization tests merged (#268); **remediation implemented** (separate PR): the watcher survives a read error with a bounded 1 s→30 s backoff, re-baselines conservatively, rate-limits its WARN and exports `goshisen_queue_stats_available` / `..._read_errors_total{phase=initial|poll}` |
| F3 readiness backend-exit window | narrowed, **not reproduced**; the one-line clear-before-publish fix is proposed, not implemented |
| F4 audit gate eviction cost | measured (162–183 µs/op at the 4096 bound); the churn window pushed 74,386 flows through the gate in S1 (64,482 audited `log: true` lines) with no readiness or enforcement impact and no verdict-counter stall — no latency claim is made |
| F5 publication fault injection | write-path/disk-full injection **still missing**; only the read-permission path is covered |
| lifecycle tests still missing | **done except**: goroutine counts across restarts (needs the runtime metrics of the S2/S3 harness, §6.3) and mid-drain readiness sampling (the SIGTERM 503 window is not reliably observable from outside; the ordered shutdown log and the post-exit endpoint state are). Covered now: SIGTERM under traffic, 20 restart cycles, both receivers failing, offload toggles under traffic, queue/socket/process cleanup after SIGTERM and SIGKILL (`tests/integration/lifecycle_test.go`, `internal/packet/run_failure_test.go`) |

## 8. Status of the remaining Phase 4 acceptance gates

1. F2 remediation (production change) — approval gate 2 — **merged** (`a672e64`).
2. F1 remediation (production change) — approval gate 3, after the reproduction merged — **implemented**; the contract and its decided parameters are in [`phase4-f1-contract.md`](phase4-f1-contract.md).
3. F3 one-line fix + doc correction — approval gate 4 — **not applied** (retained as a documented residual risk, §2/F3).
4. F5 documentation + injection test — **merged** (`21cc1f3`).
5. S2 (6 h) and S3 (24 h) on a dedicated idle host — approval gate 5's second half; **not started**. The harness revision for it (idle tail, Go heap/goroutines/GC, per-kind backend errors, round-robin phases, cumulative churn, completeness gates) is prepared in [`phase4-soak-v2.md`](phase4-soak-v2.md). The host's kernel must provide `nfnetlink_queue` (a container inherits its host's kernel, so a sandbox whose kernel lacks it cannot run the soak).

S0/S1 are runner-grade smoke/stability evidence and never a merge gate.
