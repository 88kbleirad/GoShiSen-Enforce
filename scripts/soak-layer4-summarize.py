#!/usr/bin/env python3
"""soak-layer4-summarize.py — reduce a soak run into summary.txt.

Reads the harness's timeseries.jsonl and controls.jsonl and reports the growth
trends the Phase 4 plan asks for: RSS, file descriptors, queue counters, backend
errors, readiness transitions, store growth and control outcomes. Runner-grade:
the numbers are relative to the host that produced them.
"""

import json
import os
import sys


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


def trend(rows, key):
    vals = [r.get(key, 0) for r in rows]
    if not vals:
        return (0, 0)
    return (vals[0], vals[-1])


def main():
    if len(sys.argv) != 2:
        print("usage: soak-layer4-summarize.py DIR", file=sys.stderr)
        return 2
    out = sys.argv[1]
    series = load(os.path.join(out, "timeseries.jsonl"))
    controls = load(os.path.join(out, "controls.jsonl"))
    workload = load(os.path.join(out, "workload.jsonl"))

    with open(os.path.join(out, "summary.txt"), "w") as fh:
        fh.write(f"# Soak summary — {out}\n\n")
        fh.write(f"samples: {len(series)} (every sample is one JSONL row in timeseries.jsonl)\n\n")
        if series:
            fh.write(f"window: {series[0].get('ts')} .. {series[-1].get('ts')}\n\n")
            fh.write("| quantity | first | last | delta |\n|---|---:|---:|---:|\n")
            for key, label in [
                ("rss_kib", "RSS KiB"),
                ("fds", "open FDs"),
                ("cpu_jiffies", "CPU jiffies"),
                ("verdicts", "verdicts (packets decided)"),
                ("accepted", "accepted"),
                ("dropped", "dropped"),
                ("overflow_kernel", "kernel queue drops"),
                ("overflow_user", "userspace-backlog drops"),
                ("backend_errors", "backend errors"),
                ("stats_read_errors", "queue-stats read errors"),
                ("store_bytes", "policy store bytes"),
                ("queue_rows", "queue instances"),
            ]:
                first, last = trend(series, key)
                fh.write(f"| {label} | {first} | {last} | {last - first} |\n")

            ready_false = sum(1 for r in series if r.get("ready") not in (200, "200"))
            stats_down = sum(1 for r in series if r.get("stats_available") == 0)
            stats_absent = sum(1 for r in series if r.get("stats_available") == -1)
            transitions = 0
            prev = None
            for r in series:
                cur = r.get("ready")
                if prev is not None and cur != prev:
                    transitions += 1
                prev = cur
            fh.write(f"\nreadiness samples not 200: {ready_false}\n")
            fh.write(f"readiness transitions during the run: {transitions}\n")
            fh.write(f"samples with queue statistics unavailable: {stats_down}\n")
            fh.write(
                f"samples with the statistics gauge not exported: {stats_absent} "
                "(a pre-F2 build: goshisen_queue_stats_available is absent, so "
                "'unavailable' above is 0 for real)\n"
            )
            fh.write(
                "\nIntentional growth: the policy store holds one immutable file per "
                "published version (operator-owned cleanup); the audit table is bounded "
                "at 4096 entries. Any other monotonic growth after the workload stops "
                "would be a leak.\n"
            )
        fh.write(f"\ncontrols recorded: {len(controls)}\n")
        for c in controls:
            fh.write(
                f"- {c.get('ts')} {c.get('control')}: allowed={c.get('allowed')} "
                f"denied_refused={c.get('denied_refused')} ({c.get('denied_ms')} ms)\n"
            )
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
                    fh.write(
                        f"- window {w.get('window')} {w.get('label')}: rc={w.get('rc')} "
                        f"sent={w.get('sent')} recv={w.get('recv')} error={w.get('error')}\n"
                    )
        fh.write(
            "\nRunner-grade: these numbers are relative to the host that produced them "
            "and are not production performance evidence (design §6).\n"
        )
    print(f"wrote {os.path.join(out, 'summary.txt')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
