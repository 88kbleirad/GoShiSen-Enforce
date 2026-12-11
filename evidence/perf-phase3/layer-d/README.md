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
| run | `48741656478` — https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/48741656478 |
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
```

The per-repetition raw trees are committed as the four tarballs (≈2.5 MiB total);
unpack them next to the summaries to re-run the reducer over the raw data.

`summary.txt` is the reduced view: per-point medians and dispersion, the derived
UDP loss knee (highest offered rate with median loss < 1 %), the queue
occupancy/drop columns, the controls, and the fail-closed-under-saturation rows.

## Reading the numbers

- `pps` is the datagram rate for UDP. For TCP it is derived from the wire MSS
  (1460/1440 B), never from the nominal `-l` payload, because `-l` on TCP only
  sizes the writes.
- verdict-latency p50/p95/p99 are the histogram bucket edges containing the
  quantile — upper bounds, not interpolated quantiles.
- `kernel drops` is `queue_dropped` (the kernel's NFQUEUE filled);
  `user drops` is `queue_user_dropped` (the kernel's backlog *for userspace*
  filled — i.e. the daemon could not drain the queue fast enough).
- a denied flow that is refused while its listener is up, after ≥1 s, is a policy
  DROP; a refusal in a few milliseconds would be a TCP RST and would not be
  evidence of enforcement.

## Reproducing

```bash
gh run download 48741656478 --dir /tmp/layerd      # or unpack the tarballs here
python3 scripts/bench-layer-d-reduce.py /tmp/layerd/runner-48741656478-{native,nft,v031,main}
```

On a dedicated host (the acceptance gate), the same command instead of the
workflow:

```bash
sudo -E bash scripts/bench-layer-d.sh --path main --bin /path/to/goshisen-main \
  --out evidence/perf-phase3/layer-d/dedicated-main --reps 5 --points core,qlen,sat,ctl
```
