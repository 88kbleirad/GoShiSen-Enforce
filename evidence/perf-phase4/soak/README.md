# Phase 4 soak evidence (S0/S1)

Archived evidence for the runtime-reliability soak of the harness in
`scripts/soak-layer4.sh`. The analysis lives in
[`docs/design/phase4-soak-results.md`](../../../docs/design/phase4-soak-results.md);
this directory holds the raw records every number there is reproduced from.

| directory | stage | minutes | revision | result |
|---|---|---:|---|---|
| `runner-49059704829-15` | S0a | 15 | `4441ea7` | green run, found harness defects F7/F8 (TCP v6 generator never ran; generator evidence lossy) |
| `runner-49062506259-15` | S0b | 15 | `6097a9d` | **red**: found harness defect F9 (`end.sum` is UDP-only; TCP totals are `end.sum_sent`) |
| `runner-49064486149-15` | S0c | 15 | `2f65348` | **green** |
| `runner-49066002694-60` | S1 | 60 | `2f65348` | **green**, one open RSS-drift finding |

Each run is a workflow run of `.github/workflows/soak.yml` on the GitHub-hosted
`ubuntu-24.04` runner; the run id in the directory name is the Actions run id, so
`https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/<id>` is the job log
(the window-by-window trace) and holds the *uncompressed* artifact for 30 days.

## Files

| file | content |
|---|---|
| `manifest.txt` | environment, revision, binary/probe sha256, per-run counters (controls, readiness, reloads, workload) |
| `summary.txt` | the driver's reduction: growth trends, readiness transitions, control and generator outcomes |
| `timeseries.jsonl` | one JSON object per 10 s sample: RSS, FDs, CPU jiffies, verdict/overflow/backend-error counters, queue instances, `/readyz`, store bytes |
| `controls.jsonl` | the positive and negative control of every window, with the refusal latency (a DROP shows up as the ≈8 s connect timeout) |
| `workload.jsonl` | one row per generator run: label, unit, exit status, bytes/units iperf3 or the probe itself reported, error string, `failed` |
| `daemon.log.gz` | the daemon's full log at `debug` (gzipped: 64 000+ lines in S1) |
| `iperf-server-f{4,6}.log.gz` | the iperf3 servers in `gsh_server` — server-side proof that each test was accepted and how much it carried |
| `churn.count` | the last churn window's connection count (the per-window truth is in `workload.jsonl`) |
| `iperf-json.tar.gz` | one iperf3 JSON per generator run (unique per window), including the failure objects of S0a/S0b |
| `policy.yaml` | the policy the daemon ran; the policy store itself stays in the workflow artifact |

Two runs predate parts of the current harness, so their files differ:

* **S0a** has no `workload.jsonl` (generator accounting did not exist yet — that
  run is what found the defect); its generator evidence is `iperf-json.tar.gz`,
  where the five `EAI_ADDRFAMILY` objects are the F7 reproduction.
* **S0b**'s `workload.jsonl` uses the pre-F9 field names (`sent_bytes`/`recv_bytes`,
  before the `unit` column existed), so only its run-time `summary.txt` is
  authoritative for it.
* **S0c and S1** regenerate byte-for-byte: running the current
  `scripts/soak-layer4-summarize.py` over their archived raw files reproduces
  their `summary.txt` exactly (verified), which is what makes the numbers in the
  results document re-derivable from this directory.

## Reproducing

```bash
sudo -E bash scripts/soak-layer4.sh --duration-minutes 15 --out /tmp/soak --label local
python3 scripts/soak-layer4-summarize.py /tmp/soak   # writes /tmp/soak/summary.txt
```

The harness needs root, `nfnetlink_queue`, `ip`/`nft`/`iperf3`/`curl`/`python3`,
and builds `tests/integration/probe` itself. Runner-grade: these numbers are
relative to the host that produced them, never production performance evidence
(design §6 of `performance-phase3-layer-d.md`).
