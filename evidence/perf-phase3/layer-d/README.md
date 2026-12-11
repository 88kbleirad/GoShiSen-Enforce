# Layer D evidence — shared-runner execution

**Status: runner-grade only. NOT the Layer D acceptance evidence.** See
`docs/design/performance-phase3-layer-d-results.md` and §6 of
`docs/design/performance-phase3-layer-d.md`: numbers from a shared CI runner may
not be presented as production throughput or latency, and the plan's §1 requires
a dedicated, idle host.

## Provenance

| Field | Value |
| --- | --- |
| workflow | `.github/workflows/bench-layer-d.yml` |
| run | `48741656478` (matrix) — https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/48741656478 |
| run | `48794894697` (overload validation) — https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/48794894697 |
| runner | GitHub-hosted `ubuntu-24.04` (4 vCPU, 16 GiB, virtualised, shared) |
| kernel | stock Ubuntu kernel, `CONFIG_NETFILTER_NETLINK_QUEUE=m` (see each `manifest.txt`) |
| harness | `scripts/bench-layer-d.sh`, reduced by `scripts/bench-layer-d-reduce.py` |
| topology | T1 — three namespaces (`gsh_client` → `gsh_fw` → `gsh_server`) over veth pairs, no NIC in the path |
| paths | `native` (no filtering), `nft` (equivalent nftables ruleset, no queue), `v031` (`goshisen` v0.3.1 `13f930c`), `main` (`goshisen` `10dd101`) |
| load | iperf3, absolute offered UDP rates 10/50/100/250/500/1000 Mbit/s and TCP unlimited; `-w 2M`, `--pacing-timer 100` |
| repetitions | 5 per point, forwarder pinned to one core (`taskset -c 3`) |

## Layout

```
layer-d/
  README.md                     this file
  runner-48741656478/
    <path>/manifest.txt         environment + provenance of that shard
    <path>/points.tsv           one row per repetition (status)
    <path>/results.jsonl        one JSON object per repetition, raw + derived
    <path>/summary.txt          medians, dispersion, loss knee, controls, saturation
    compare.txt                 main vs native / nft / v031 (equivalence calls)
    layerd-<path>.tar.gz        the complete raw tree of that shard, exactly as
                                uploaded: raw/<point>/repN/ with the iperf3 JSON
                                and stdout, metrics and queue snapshots, sampler
                                series and the control outcomes of that run
  overload-48794894697/
    manifest.txt                environment + provenance (same shape as above)
    exhaust/exhaust.tsv         one row per overload phase
    exhaust/<phase>/phase.kv    every value the phase recorded
    exhaust/<phase>/q.before|q.after
                                the kernel's own rows: queue_total,
                                queue_dropped, queue_user_dropped per queue
    exhaust/<phase>/ruleset.before|after
                                the queue rule and its packet counter (nft)
    exhaust/<phase>/metrics.before|after[-resume]
                                the daemon's counters (empty where the daemon
                                was stopped or gone, which is the point)
    exhaust/<phase>/flood.out   what the generator actually sent
    meta/                       policy, daemon logs, queue-probe output
```

The per-repetition raw trees are committed as the four tarballs (≈2.5 MiB total);
unpack them next to the summaries to re-run the reducer over the raw data.

`summary.txt` is the reduced view: per-point medians and dispersion, the derived
UDP loss knee (highest offered rate with median loss < 1 %), the queue
occupancy/drop columns, the controls, and the fail-closed-under-saturation rows.

## Reading the numbers

- `offered` is the `-b` target, `sent` is what the generator actually pushed and
  `received` is what the peer got; "achieved" always means received. At 64-byte
  payloads the generator cannot reach the higher targets, so `sent < offered`.
- `processed pps` is the daemon's accepted verdicts per sampler second (the
  metrics window includes the warm-up); `recv pps` is delivered datagrams per
  second for UDP, and an estimate from the wire MSS (1460/1440 B) for TCP, never
  from the nominal `-l` payload.
- `µs/pkt` is window-averaged daemon CPU per accepted packet. No profiler was
  available in this environment, so it does not separate netlink receive cost
  from verdict-engine cost.
- verdict-latency p50/p95/p99 are the histogram bucket edges containing the
  quantile — upper bounds, not interpolated quantiles.
- `kernel drops` is `queue_dropped` (the kernel's NFQUEUE filled); `user drops` is
  `queue_user_dropped` (the kernel's backlog *for userspace* filled — i.e. the
  daemon could not drain the queue fast enough). `queue_dropped` was 0 in every
  repetition of this run, so kernel queue exhaustion is not exercised here.
- a denied flow that is refused while its listener is up, after ≥1 s, is a policy
  DROP; a refusal in a few milliseconds would be a TCP RST and would not be
  evidence of enforcement.

## Overload validation (`overload-48794894697/`)

Four phases, one cause each, run by `--points exhaust` on the same topology:
`userspace-saturation` (listener running, 2000 Mbit/s of 64-byte UDP),
`kernel-queue-exhaustion` (listener SIGSTOPped, `queue_maxlen` 4),
`netlink-delivery-failure` (listener SIGKILLed, queue rule left installed) and
`recovery-restart` (fresh daemon). Two recovery rows are recorded in addition:
`recovery-resume` (the *same* daemon, after SIGCONT — the row appears between
the stopped and killed phases, and its controls live in the
kernel-queue-exhaustion directory as `resume_*`) and `recovery-restart` (a
*different* process). Reading rules:

- `kernel_dropped_delta` is `queue_dropped` (the queue filled); `user_dropped_delta`
  is `queue_user_dropped` (the kernel's backlog toward the listening socket
  filled). The first is what `queue_maxlen` bounds; the second is the listener
  being too slow. §8 of the results doc tabulates both.
- `n/a` in `kernel_dropped_delta` means the queue instance no longer existed when
  the counter was read (the listener was killed) — not zero. The observable for
  that phase is the queue rule: it must still be present and its nft packet
  counter must have moved (`queue_rule_packets_after`).
- `flood_packets_sent=n/a` marks the phase that used iperf3 instead of the probe
  flood; `none` would mean the flood produced no output at all (a failed phase).
- The positive control is an allowed flow: it must complete while the listener
  decides, and must be refused in the two no-listener phases — that refusal is
  the fail-closed property, not a failure of the phase.
- A refusal only counts when it took a drop, not an RST: every negative control
  (phase-level and after SIGCONT) must show `>= 1000 ms`, because a closed port
  answers in milliseconds. A fast refusal fails the run instead of passing as
  "enforcement".
- `resume_*` in the kernel-queue-exhaustion `phase.kv` is the same daemon after
  SIGCONT: `resume_positive_allowed_flow` must be 1 (it decides traffic again)
  and `resume_negative_refused`/`resume_negative_elapsed_ms` must show a drop.
  Its tsv row is `recovery-resume`.
- `metrics.after` is empty for the stopped and killed phases: a frozen or dead
  daemon cannot answer `/metrics`, and the phase does not pretend otherwise.

The run fails if a phase produces no signal (no user drops, no kernel drops, no
packets on the queue rule, or an allowed flow decided with no listener).

## Reproducing

```bash
gh run download 48741656478 --dir /tmp/layerd      # or unpack the tarballs here
python3 scripts/bench-layer-d-reduce.py /tmp/layerd/runner-48741656478-{native,nft,v031,main}

gh run download 48794894697 --dir /tmp/layerd-ovl  # the overload run
cat /tmp/layerd-ovl/*/exhaust/exhaust.tsv
```

On a dedicated host (the acceptance gate), the same command instead of the
workflow:

```bash
sudo -E bash scripts/bench-layer-d.sh --path main --bin /path/to/goshisen-main \
  --out evidence/perf-phase3/layer-d/dedicated-main --reps 5 --points core,qlen,sat,ctl

# the overload validation (four causes; needs no repetitions)
sudo -E bash scripts/bench-layer-d.sh --path main --bin /path/to/goshisen-main \
  --out evidence/perf-phase3/layer-d/overload-dedicated --points exhaust
```
