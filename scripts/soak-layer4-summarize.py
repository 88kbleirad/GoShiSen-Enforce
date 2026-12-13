#!/usr/bin/env python3
"""soak-layer4-summarize.py — reduce a soak run into summary.txt.

Reads the harness's timeseries.jsonl, controls.jsonl, workload.jsonl and
windows.jsonl (+ manifest.txt) and reports what the Phase 4 plan asks for: growth
trends (RSS, Go heap, goroutines, GC, file descriptors, queue counters, backend
errors by kind, the statistics watcher's availability), readiness transitions,
the executed load profile, the idle tail, and control/generator outcomes.

Runner-grade: the numbers are relative to the host that produced them.

The idle tail is the part that separates a memory-retention trend from a GC heap
watermark: a series that keeps climbing while no workload runs is retained state;
one that falls back has simply not been returned yet by the runtime.
"""

import json
import os
import sys

# Series whose -1 value means "this build does not export it".
RUNTIME_KEYS = [
    ("goroutines", "goroutines"),
    ("heap_alloc_bytes", "Go heap alloc B"),
    ("heap_inuse_bytes", "Go heap inuse B"),
    ("heap_sys_bytes", "Go heap sys B"),
    ("gc_cycles", "GC cycles (cumulative)"),
    ("gc_pause_ms", "GC pause ms (cumulative)"),
]

COUNTER_KEYS = [
    ("rss_kib", "RSS KiB"),
    ("fds", "open FDs"),
    ("cpu_jiffies", "CPU jiffies"),
    ("verdicts", "verdicts (packets decided)"),
    ("accepted", "accepted"),
    ("dropped", "dropped"),
    ("overflow_kernel", "kernel queue drops"),
    ("overflow_user", "userspace-backlog drops"),
    ("backend_errors", "backend errors (total)"),
    ("backend_receive", "backend errors kind=receive"),
    ("backend_send", "backend errors kind=send"),
    ("backend_parse", "backend errors kind=parse"),
    ("backend_panic", "backend errors kind=panic"),
    ("stats_read_errors", "queue-stats read errors"),
    ("store_bytes", "policy store bytes"),
    ("queue_rows", "queue instances"),
]

TAIL_METRICS = [
    ("rss_kib", "RSS KiB"),
    ("heap_alloc_bytes", "Go heap alloc B"),
    ("heap_inuse_bytes", "Go heap inuse B"),
    ("heap_sys_bytes", "Go heap sys B"),
    ("goroutines", "goroutines"),
    ("fds", "open FDs"),
]


def load(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def read_manifest(path):
    out = {}
    if not os.path.exists(path):
        return out
    for line in open(path):
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        out[key.strip()] = value.strip()
    return out


def cadence_seconds(manifest):
    """Sampling cadence from the manifest, defaulting to the harness default.

    The harness records --sample-seconds; deriving the tail length and the
    "last five minutes of load" window from a hardcoded 10 s would be wrong for
    any other cadence (the option is supported).
    """
    try:
        return max(1, int(manifest.get("sample_seconds") or 10))
    except (TypeError, ValueError):
        return 10


def exported(rows, key):
    """Values of key that are not the -1 'not exported' sentinel."""
    return [r[key] for r in rows if r.get(key, -1) != -1]


def trend(rows, key):
    vals = exported(rows, key)
    if not vals:
        return None
    return (vals[0], vals[-1])


def describe(rows, key):
    vals = exported(rows, key)
    if not vals:
        return "not exported"
    return f"mean {sum(vals) / len(vals):.0f} min {min(vals)} max {max(vals)}"


def main():
    if len(sys.argv) != 2:
        print("usage: soak-layer4-summarize.py DIR", file=sys.stderr)
        return 2
    out = sys.argv[1]
    series = load(os.path.join(out, "timeseries.jsonl"))
    controls = load(os.path.join(out, "controls.jsonl"))
    workload = load(os.path.join(out, "workload.jsonl"))
    windows = load(os.path.join(out, "windows.jsonl"))
    manifest = read_manifest(os.path.join(out, "manifest.txt"))
    cadence = cadence_seconds(manifest)
    idle = [r for r in series if r.get("idle") == 1]
    load_rows = [r for r in series if r.get("idle") != 1]

    with open(os.path.join(out, "summary.txt"), "w") as fh:
        fh.write(f"# Soak summary — {out}\n\n")
        fh.write(f"samples: {len(series)} ({len(load_rows)} under load, {len(idle)} in the idle tail)\n\n")
        if series:
            fh.write(f"window: {series[0].get('ts')} .. {series[-1].get('ts')}\n\n")

        # ------------------------------------------------ completeness ----
        expected = manifest.get("expected_samples")
        fh.write("## Completeness\n\n")
        if expected:
            fh.write(f"- samples: {len(series)} of an expected {expected} ({cadence} s cadence over the run)\n")
        fh.write(f"- load windows recorded: {len([w for w in windows if w.get('phase', 0) >= 0])}\n")
        fh.write(f"- phases executed:{manifest.get('phases_executed', ' (not recorded by this harness revision)')}\n")
        for key in ("missing_phases", "empty_windows", "daemon_starts", "completeness_gate_failures",
                    "idle_tail_minutes", "runtime_metrics_available_samples"):
            if key in manifest:
                fh.write(f"- {key}: {manifest[key]}\n")
        if not windows:
            fh.write("- **no windows.jsonl**: this evidence predates the explicit per-window record "
                      "(workload attribution then rests on the per-sample `phase` field and the controls)\n")

        # ---------------------------------------------------- capacity ----
        if series:
            fh.write("\n## Growth trends (first → last)\n\n")
            fh.write("| quantity | first | last | delta | shape |\n|---|---:|---:|---:|---|\n")
            for key, label in COUNTER_KEYS + RUNTIME_KEYS:
                first_last = trend(series, key)
                if first_last is None:
                    fh.write(f"| {label} | — | — | — | not exported by this build |\n")
                    continue
                first, last = first_last
                vals = exported(series, key)
                shape = f"min {min(vals)} max {max(vals)}"
                if key in dict(RUNTIME_KEYS):
                    shape = "cumulative, " + shape if (key.startswith("gc_")) else shape
                fh.write(f"| {label} | {first} | {last} | {last - first} | {shape} |\n")

            ready_false = sum(1 for r in series if r.get("ready") not in (200, "200"))
            transitions = 0
            prev = None
            for r in series:
                cur = r.get("ready")
                if prev is not None and cur != prev:
                    transitions += 1
                prev = cur
            stats_absent = sum(1 for r in series if r.get("stats_available") == -1)
            stats_down = sum(1 for r in series if r.get("stats_available") == 0)
            fh.write(f"\nreadiness samples not 200: {ready_false} (of {len(series)} samples; a transition "
                     "between samples cannot be excluded by sampled evidence)\n")
            fh.write(f"readiness transitions observed: {transitions}\n")
            fh.write(f"samples with the statistics gauge not exported: {stats_absent}\n")
            fh.write(f"samples with queue statistics unavailable (gauge 0): {stats_down}\n")
            runtime_absent = len(series) - len(exported(series, "goroutines"))
            fh.write(f"samples with the Go runtime series not exported: {runtime_absent}\n")

        # -------------------------------------------------- idle tail ------
        fh.write("\n## Idle tail (load removed)\n\n")
        if not idle:
            fh.write("No idle tail in this run: a slow retention trend cannot be separated from a heap the "
                     "runtime has not returned yet. Re-run with `--idle-tail-minutes N` (S2/S3 default 5).\n")
        else:
            tail_seconds = len(idle) * cadence
            fh.write(f"{len(idle)} samples (~{tail_seconds} s) with no workload after "
                     f"{len(load_rows)} under load.\n\n")
            # Last five minutes of load, for a like-for-like comparison.
            five_minutes = max(1, 300 // cadence)
            recent = load_rows[-five_minutes:] if len(load_rows) > five_minutes else load_rows
            fh.write("| quantity | last ~5 min of load (mean/min/max) | idle tail (mean/min/max) | tail mean − load mean |\n")
            fh.write("|---|---|---|---:|\n")
            for key, label in TAIL_METRICS:
                a, b = exported(recent, key), exported(idle, key)
                if not a or not b:
                    fh.write(f"| {label} | — | — | not exported |\n")
                    continue
                mean_a, mean_b = sum(a) / len(a), sum(b) / len(b)
                fh.write(f"| {label} | {mean_a:.0f} / {min(a)} / {max(a)} | "
                         f"{mean_b:.0f} / {min(b)} / {max(b)} | {mean_b - mean_a:+.0f} |\n")
            fh.write("\nReading: a series that keeps rising through the idle tail is retained state (a "
                     "finding); one that falls back towards its pre-load level was a working-set heap the "
                     "runtime had not returned yet (GC behaviour, not a leak). The tail length bounds what "
                     "can be seen, so a leak slower than the trend this window resolves stays unproven.\n")

        # ---------------------------------------------------- workload -----
        fh.write(f"\n## Workload\n\ncontrols recorded: {len(controls)}\n")
        for c in controls:
            fh.write(f"- {c.get('ts')} {c.get('control')}: allowed={c.get('allowed')} "
                     f"denied_refused={c.get('denied_refused')} ({c.get('denied_ms')} ms)\n")
        if windows:
            fh.write("\nexecuted profile:\n")
            fh.write("| window | phase | label | seconds | generators | failures |\n|---:|---:|---|---:|---:|---:|\n")
            for w in windows:
                fh.write(f"| {w.get('window')} | {w.get('phase')} | {w.get('label')} | {w.get('seconds')} | "
                         f"{w.get('generator_records')} | {w.get('generator_failures')} |\n")
        fh.write(f"\nworkload records: {len(workload)}\n")
        if workload:
            by_label = {}
            for w in workload:
                run = by_label.setdefault(w.get("label"), [0, 0, 0, 0, w.get("unit", "bytes")])
                run[0] += 1
                run[1] += 1 if w.get("failed") else 0
                run[2] += int(w.get("sent") or 0)
                run[3] += int(w.get("recv") or 0)
            fh.write("| generator | unit | runs | failed | sent | recv |\n|---|---|---:|---:|---:|---:|\n")
            for label in sorted(by_label):
                runs, failed, sent, recv, unit = by_label[label]
                fh.write(f"| {label} | {unit} | {runs} | {failed} | {sent} | {recv} |\n")
            failed = [w for w in workload if w.get("failed")]
            if failed:
                fh.write(f"\nfailed generators ({len(failed)}):\n")
                for w in failed:
                    fh.write(f"- window {w.get('window')} {w.get('label')}: rc={w.get('rc')} "
                             f"sent={w.get('sent')} recv={w.get('recv')} error={w.get('error')}\n")

        fh.write("\nRunner-grade: these numbers are relative to the host that produced them "
                 "and are not production performance evidence (design §6).\n")
    print(f"wrote {os.path.join(out, 'summary.txt')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
