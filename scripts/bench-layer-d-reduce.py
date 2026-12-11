#!/usr/bin/env python3
"""Reduce Layer D evidence produced by scripts/bench-layer-d.sh.

For every evidence directory given, writes:

  results.jsonl   one JSON object per repetition (raw + derived fields)
  summary.txt     per-point medians/dispersion, the derived loss knee, the
                  queue/CPU/RSS/overflow block and the control outcomes

With two or more directories it also writes compare.txt: for every point
present in the first directory and in another one, the median delta and the
equivalence call against the pre-declared margin (default +-3 %), using the
same discipline as scripts/bench-phase3-compare.py: only a bootstrap CI that
lies entirely inside (-margin, +margin) is reported as `equivalent`; a CI
entirely above +margin is a `regression`; anything else is `inconclusive`.

Usage: scripts/bench-layer-d-reduce.py DIR [DIR ...] [--margin-pct 3]
"""

import argparse
import json
import os
import random
import re
import statistics
import sys

HIST = "goshisen_packet_verdict_latency_seconds"


def kv_read(path):
    out = {}
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                out[k] = v
    except OSError:
        return {}
    return out


def jload(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return {}


def parse_metrics(path):
    """-> {"counters": {key: value}, "gauges": {...}, "hist": {name: [(le, cum), ...]}}"""
    counters, gauges, hist = {}, {}, {}
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = re.match(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*)\})?\s+([0-9.eE+-]+)$", line)
                if not m:
                    continue
                name, _, labels, value = m.groups()
                value = float(value)
                if name.endswith("_bucket") and name.startswith(HIST):
                    le = re.search(r'le="([^"]+)"', labels or "")
                    if le:
                        hist.setdefault(HIST, []).append((le.group(1), value))
                elif labels is not None:
                    counters[f"{name}{{{labels}}}"] = value
                else:
                    gauges[name] = value
    except OSError:
        pass
    return {"counters": counters, "gauges": gauges, "hist": hist}


def counter_delta(before, after, key):
    """Delta of one labelled counter between two /metrics snapshots."""
    a, b = after.get("counters", {}), before.get("counters", {})
    if key not in a:
        return None
    return a[key] - b.get(key, 0.0)


def hist_quantiles(before, after):
    """Percentiles (µs) from the cumulative bucket deltas of one histogram.

    Bucket labels are Prometheus floats ("1e-05", "+Inf"), so they are parsed as
    floats; a quantile landing in +Inf is reported as unknown rather than guessed.
    """
    def bounds_of(sample):
        out = {}
        for le, cumulative in sample["hist"].get(HIST, []):
            try:
                out[float(le)] = cumulative
            except ValueError:
                continue
        return out

    b, a = bounds_of(before), bounds_of(after)
    # Bucket counts are cumulative: subtract the cumulative series of each
    # snapshot first, then difference the two series. Differencing the
    # cumulative values directly would report the whole histogram in every
    # bucket (the counts are saturated in the first one).
    delta, prev_b, prev_a = [], 0.0, 0.0
    for bound in sorted(set(b) | set(a)):
        cum_b, cum_a = b.get(bound, prev_b), a.get(bound, prev_a)
        delta.append((bound, max(0.0, (cum_a - prev_a) - (cum_b - prev_b))))
        prev_b, prev_a = cum_b, cum_a
    total = sum(c for _, c in delta)
    if total <= 0:
        return {}
    out = {}
    for q, label in ((0.50, "p50_us"), (0.95, "p95_us"), (0.99, "p99_us")):
        target = q * total
        seen = 0.0
        for bound, count in delta:
            if seen + count >= target and count > 0:
                out[label] = None if bound == float("inf") else round(bound * 1e6, 3)
                break
            seen += count
    return out


def read_cpu_rss(path):
    """-> (cpu_pct_of_one_core, rss_max_kib, window_seconds) from a sampler series."""
    rows = []
    try:
        with open(path) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 3:
                    try:
                        rows.append((float(parts[0]), float(parts[1]), float(parts[2])))
                    except ValueError:
                        pass
    except OSError:
        return None, None, None
    if len(rows) < 2:
        return None, (max((r[2] for r in rows), default=None)), None
    (t0, j0, _), (t1, j1, _) = rows[0], rows[-1]
    rss_max = max(r[2] for r in rows)
    wall = t1 - t0
    if wall <= 0:
        return None, rss_max, None
    cpu = (j1 - j0) / 100.0 / wall * 100.0  # kernels report USER_HZ = 100
    return round(cpu, 2), rss_max, round(wall, 3)


def read_queue(path_sum, path_after):
    """-> dict(queue_max_occupancy, queue_kernel_drops, queue_user_drops, queue_samples)"""
    occ_max, kd_first, kd_last, ud_first, ud_last, n = 0, None, None, None, None, 0
    try:
        with open(path_sum) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 5:
                    continue
                occ, kd, ud = int(parts[1]), int(parts[2]), int(parts[3])
                n += 1
                occ_max = max(occ_max, occ)
                if kd_first is None:
                    kd_first, ud_first = kd, ud
                kd_last, ud_last = kd, ud
    except OSError:
        pass
    return {
        "queue_max_occupancy": occ_max,
        "queue_kernel_drops": (kd_last - kd_first) if kd_first is not None else 0,
        "queue_user_drops": (ud_last - ud_first) if ud_first is not None else 0,
        "queue_samples": n,
    }


def loss_ok(row):
    loss = row.get("loss_pct")
    ach, off = row.get("achieved_mbit") or 0, row.get("offered_mbit") or 0
    return loss is not None and loss < 1.0 and ach < 0.9 * off


def read_rep(point_dir, point, rep):
    d = os.path.join(point_dir, f"rep{rep}")
    meta = kv_read(os.path.join(d, "meta.kv"))
    if not meta:
        return None
    iperf = jload(os.path.join(d, "cli.json"))
    end = iperf.get("end") or {}
    payload = int(meta.get("payload", 0))
    proto = meta.get("proto", "")
    offered = int(meta.get("offered_mbit", 0))
    row = {
        "point": point,
        "path": meta.get("path"),
        "kind": meta.get("kind"),
        "family": int(meta.get("family", 0)),
        "proto": proto,
        "payload_bytes": payload,
        "qlen": int(meta.get("qlen", 0)),
        "offered_mbit": offered,
        "rep": int(meta.get("rep", rep)),
        "rc": int(meta.get("rc", 0)),
        "duration_s": float(meta.get("duration", 0)),
        "error": iperf.get("error"),
    }
    if proto == "udp":
        # iperf3's `sum` is the *sender's* summary (== sum_sent) with the
        # receiver's loss report attached; the successfully received rate is
        # `sum_received`. `offered_mbit` is only the -b target: at 64-byte
        # payloads the generator cannot reach it, so sent < offered.
        sent = end.get("sum_sent") or end.get("sum") or {}
        recv = end.get("sum_received") or {}
        s = end.get("sum") or {}
        row.update({
            "sent_mbit": (sent.get("bits_per_second") or 0) / 1e6 if sent else None,
            "received_mbit": (recv.get("bits_per_second") or 0) / 1e6 if recv else None,
            "sent_pps": (sent.get("packets") or 0) / sent["seconds"] if sent and sent.get("seconds") else None,
            # iperf3's `packets` field counts expected datagrams, not delivered
            # ones, so the delivered rate is derived from the sent rate and the
            # loss report instead.
            "received_pps": ((sent.get("packets") or 0) / sent["seconds"] * (1 - (s.get("lost_percent") or 0) / 100.0))
            if sent and sent.get("seconds") else None,
            "loss_pct": s.get("lost_percent"),
            "lost_packets": s.get("lost_packets"),
            "jitter_ms": s.get("jitter_ms"),
        })
        ach, off = row.get("received_mbit"), row.get("offered_mbit")
        # The iperf3 UDP sender is pps-limited at small payloads: an unattained
        # offered rate with no loss is a sender limit, not a path measurement.
        row["sender_limited"] = 1 if (off and ach and loss_ok(row)) else 0
    else:
        s = end.get("sum_received") or end.get("sum_sent") or {}
        sent = end.get("sum_sent") or {}
        row.update({
            "sent_mbit": (sent.get("bits_per_second") or 0) / 1e6 if sent else None,
            "received_mbit": (s.get("bits_per_second") or 0) / 1e6 if s else None,
            "pps_est_mss": ((s.get("bits_per_second") or 0) / ((1440 if row["family"] == 6 else 1460) * 8)) if s else None,
            "retransmits": sent.get("retransmits"),
            "bytes": s.get("bytes"),
        })
    cpu, rss, window = read_cpu_rss(os.path.join(d, "cpu.sum"))
    # "achieved" always means successfully received throughput.
    row["achieved_mbit"] = row.get("received_mbit")
    row["pps"] = row.get("received_pps")
    row["daemon_cpu_pct"] = cpu
    row["daemon_rss_kib"] = rss
    # The metrics window is the whole run (warm-up included), so per-second
    # figures must use the sampler window, not iperf3's reported test window.
    row["sampler_seconds"] = window
    row.update(read_queue(os.path.join(d, "q.sum"), os.path.join(d, "q.after")))
    mb = parse_metrics(os.path.join(d, "metrics.before"))
    ma = parse_metrics(os.path.join(d, "metrics.after"))
    row["verdicts_accept"] = counter_delta(mb, ma, 'goshisen_packets_total{action="accept",protocol="%s"}' % proto)
    row["verdicts_drop"] = counter_delta(mb, ma, 'goshisen_packets_total{action="drop",protocol="%s"}' % proto)
    # These two counters are only printed once the daemon has observed the
    # cause, so an absent series means "never happened in this window" (0), not
    # "unknown".
    row["overflow_kernel_drops"] = counter_delta(mb, ma, 'goshisen_queue_overflow_total{cause="kernel_drop"}') or 0.0
    row["overflow_user_drops"] = counter_delta(mb, ma, 'goshisen_queue_overflow_total{cause="user_drop"}') or 0.0
    row["flow_offload_state"] = ma["gauges"].get("goshisen_flow_offload_state")
    if window and row.get("verdicts_accept") is not None:
        row["processed_pps"] = row["verdicts_accept"] / window
        row["cpu_us_per_accepted_packet"] = (row["daemon_cpu_pct"] / 100.0 * window / row["verdicts_accept"] * 1e6) \
            if row["verdicts_accept"] else None
    else:
        row["processed_pps"] = None
        row["cpu_us_per_accepted_packet"] = None
    row.update(hist_quantiles(mb, ma))
    rec = kv_read(os.path.join(d, "recovery.kv"))
    row["recovery_positive"] = rec.get("recovery_positive")
    row["recovery_ms"] = rec.get("recovery_ms")
    ul = kv_read(os.path.join(d, "underload.kv"))
    row["pos_under_load"] = ul.get("pos_under_load")
    row["neg_refused_under_load"] = ul.get("neg_refused_under_load")
    row["neg_elapsed_ms_under_load"] = ul.get("neg_elapsed_ms_under_load")
    return row


def collect(dirpath):
    rows = []
    raw = os.path.join(dirpath, "raw")
    if not os.path.isdir(raw):
        return rows
    for point in sorted(os.listdir(raw)):
        pdir = os.path.join(raw, point)
        if not os.path.isdir(pdir):
            continue
        rep = 1
        while True:
            row = read_rep(pdir, point, rep)
            if row is None:
                break
            rows.append(row)
            rep += 1
    return rows


def median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def pstdev(values):
    values = [v for v in values if v is not None]
    return statistics.pstdev(values) if len(values) > 1 else 0.0


def bootstrap_ci_delta(base, new, iters=2000, seed=7):
    """95 % CI of the median difference (new - base), percent of the base median."""
    if len(base) < 2 or len(new) < 2:
        return None
    rnd = random.Random(seed)
    bm = median(base)
    if not bm:
        return None
    deltas = []
    for _ in range(iters):
        bs = [rnd.choice(base) for _ in base]
        ns = [rnd.choice(new) for _ in new]
        deltas.append((median(ns) - median(bs)) / bm * 100.0)
    deltas.sort()
    lo = deltas[int(0.025 * len(deltas))]
    hi = deltas[int(0.975 * len(deltas)) - 1]
    return lo, hi


def key_of(row):
    # kind is part of the identity: a qlen point and a sat point at the same
    # (family, payload, qlen, rate) are different points.
    return (row["kind"], row["family"], row["proto"], row["payload_bytes"], row["qlen"], row["offered_mbit"])


def group(rows):
    out = {}
    for row in rows:
        out.setdefault(key_of(row), []).append(row)
    return out


def metrics_of(rows, name):
    return [r.get(name) for r in rows if r.get("rc") == 0]


def write_summary(dirpath, rows):
    lines = []
    label = os.path.basename(dirpath.rstrip("/"))
    manifest = kv_read_text(os.path.join(dirpath, "manifest.txt"))
    lines.append(f"# Layer D summary — {label}")
    lines.append("")
    for k in ("path", "host", "kernel_release", "virt", "cpus", "memory_kib", "nft", "iperf3",
              "go", "daemon_binary", "daemon_sha256", "daemon_go_version", "reps", "duration_s",
              "warmup_s", "udp_rates_mbit", "sat_rates_mbit", "qlens", "queue_functional",
              "failed_points_or_controls"):
        if k in manifest:
            lines.append(f"{k}: {manifest[k]}")
    lines.append("")
    path = manifest.get("path", label)
    lines.append(f"## Points (path={path}, median over {manifest.get('reps', '?')} repetitions)")
    lines.append("")
    lines.append("| point | family | proto | payload B | qlen | offered Mbit/s | sent Mbit/s | received Mbit/s | σ | loss % | processed pps | recv pps | daemon cpu % | µs/pkt | queue occ | kernel drops | user drops | verdict latency p50/p95/p99 µs |")
    lines.append("|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for key in sorted(group(rows)):
        grows = group(rows)[key]
        name = grows[0]["point"]
        ach = metrics_of(grows, "received_mbit")
        sn = metrics_of(grows, "sent_mbit")
        loss = metrics_of(grows, "loss_pct")
        pps = metrics_of(grows, "received_pps") + metrics_of(grows, "pps_est_mss")
        spps = metrics_of(grows, "processed_pps")
        cupp = metrics_of(grows, "cpu_us_per_accepted_packet")
        ud = metrics_of(grows, "queue_user_drops")
        cpu = metrics_of(grows, "daemon_cpu_pct")
        rss = metrics_of(grows, "daemon_rss_kib")
        occ = metrics_of(grows, "queue_max_occupancy")
        kd = metrics_of(grows, "queue_kernel_drops")
        p50 = metrics_of(grows, "p50_us")
        p95 = metrics_of(grows, "p95_us")
        p99 = metrics_of(grows, "p99_us")

        def fmt(v, nd=2):
            return "—" if v is None else f"{v:,.{nd}f}"

        def bound(v):
            return "—" if v is None else "≤" + f"{v:,.1f}"

        lines.append("| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {}/{}/{} |".format(
            name, key[1], key[2], key[3], key[4], key[5], fmt(median(sn)), fmt(median(ach)), fmt(pstdev(ach)),
            fmt(median(loss)), fmt(median(spps), 0), fmt(median(pps), 0), fmt(median(cpu)), fmt(median(cupp), 2),
            fmt(median(occ), 0), fmt(median(kd), 0), fmt(median(ud), 0),
            bound(median(p50)), bound(median(p95)), bound(median(p99))))
    lines.append("")
    lines.append("offered = the -b target; sent = what the generator actually pushed (at 64-byte payloads")
    lines.append('it cannot reach the target); received = what the peer got, i.e. what "achieved" means here.')
    lines.append("processed pps = verdicts the daemon handled per sampler second; recv pps = delivered")
    lines.append("datagrams per second (UDP) or an MSS estimate (TCP, never the nominal -l payload).")
    lines.append("µs/pkt = window-averaged daemon CPU per accepted packet (no profiler was available).")
    lines.append("Verdict latency cells are bucket edges (the daemon's histogram is coarse): upper bounds.")
    lines.append("")
    lines.append("## Derived UDP loss knee (highest offered rate with median loss < 1 %)")
    lines.append("")
    lines.append("| family | payload B | qlen | knee Mbit/s | achieved at knee | loss at knee |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    knees = {}
    for key, grows in sorted(group(rows).items()):
        kind, fam, proto, payload, qlen, _ = key
        if proto != "udp" or kind != "core":
            continue
        loss = median(metrics_of(grows, "loss_pct"))
        if loss is None:
            continue
        slot = (fam, payload, qlen)
        current = knees.get(slot)
        if loss < 1.0 and (current is None or key[5] > current[0]):
            knees[slot] = (key[5], median(metrics_of(grows, "achieved_mbit")), loss)
    for (fam, payload, qlen), (knee, ach, loss) in sorted(knees.items()):
        lines.append(f"| {fam} | {payload} | {qlen} | {knee} | {ach:,.1f} | {loss:.2f} |"
                     if ach is not None else f"| {fam} | {payload} | {qlen} | {knee} | — | {loss:.2f} |")
    lines.append("")
    lines.append("## Controls")
    lines.append("")
    lines.append("| family | path enforces | positive allowed flow | negative refused | negative elapsed ms | expectation | ok |")
    lines.append("|---|---|---|---:|---:|---|---|")
    for fam in (4, 6):
        kv = kv_read(os.path.join(dirpath, "controls", f"f{fam}", "control.kv"))
        if not kv:
            continue
        lines.append("| {} | {} | {} | {} | {} | {} | {} |".format(
            fam, kv.get("path_enforces"), kv.get("positive_allowed_flow"), kv.get("negative_refused"),
            kv.get("negative_elapsed_ms"), kv.get("negative_expectation"), kv.get("control_ok")))
    lines.append("")
    sat = [r for r in rows if r["kind"] == "sat"]
    if sat:
        lines.append("## Fail-closed under saturation (sat points)")
        lines.append("")
        lines.append("| point | rep | neg refused under load | neg elapsed ms | pos under load | kernel queue drops | daemon user-drop counter |")
        lines.append("|---|---:|---|---:|---:|---:|---:|")
        for r in sat:
            lines.append("| {} | {} | {} | {} | {} | {} | {} |".format(
                r["point"], r["rep"], r.get("neg_refused_under_load"), r.get("neg_elapsed_ms_under_load"),
                r.get("pos_under_load"), r.get("queue_kernel_drops"), r.get("overflow_user_drops")))
        lines.append("")
    rec = [r for r in rows if r.get("recovery_positive") == "1"]
    lines.append(f"recovery: {len(rec)}/{len(rows)} repetitions completed an allowed flow after the load stopped")
    lines.append("")
    with open(os.path.join(dirpath, "summary.txt"), "w") as fh:
        fh.write("\n".join(lines) + "\n")


def kv_read_text(path):
    out = {}
    try:
        with open(path) as fh:
            for line in fh:
                if ":" in line:
                    k, v = line.split(":", 1)
                    out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def write_compare(dirpaths, margin):
    base_dir, base_rows = dirpaths[0]
    base_label = os.path.basename(base_dir.rstrip("/"))
    lines = [f"# Layer D comparison (base={base_label}, equivalence margin ±{margin} %)",
             "",
             "Only a bootstrap CI that lies entirely inside (−margin, +margin) is `equivalent`; a CI",
             "entirely above +margin is a `regression`; anything else is `inconclusive` (wider intervals",
             "from few repetitions are not evidence of equivalence).",
             "",
             "| point | base median | new median | delta % | 95 % CI % | verdict | n base/new |",
             "|---|---:|---:|---:|---|---|---|"]
    for other_dir, other_rows in dirpaths[1:]:
        label = os.path.basename(other_dir.rstrip("/"))
        lines.append("")
        lines.append(f"## {label}")
        lines.append("")
        bg, og = group(base_rows), group(other_rows)
        for key in sorted(set(bg) & set(og)):
            bvals = metrics_of(bg[key], "achieved_mbit")
            ovals = metrics_of(og[key], "achieved_mbit")
            bm, om = median(bvals), median(ovals)
            if not bm or om is None:
                continue
            ci = bootstrap_ci_delta(bvals, ovals)
            delta = (om - bm) / bm * 100.0
            verdict = "n/a"
            if ci:
                if ci[1] < -margin or ci[0] > margin:
                    verdict = "regression" if ci[0] > margin else "improvement"
                elif ci[0] > -margin and ci[1] < margin:
                    verdict = "equivalent"
                else:
                    verdict = "inconclusive"
            lines.append("| {} | {:,.1f} | {:,.1f} | {:+.1f} | {} | {} | {}/{} |".format(
                bg[key][0]["point"], bm, om, delta,
                "—" if not ci else f"[{ci[0]:+.1f}, {ci[1]:+.1f}]", verdict, len(bvals), len(ovals)))
    with open(os.path.join(dirpaths[0][0], "compare.txt"), "w") as fh:
        fh.write("\n".join(lines) + "\n")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dirs", nargs="+")
    ap.add_argument("--margin-pct", type=float, default=3.0)
    args = ap.parse_args()
    dirpaths = []
    for d in args.dirs:
        if not os.path.isdir(d):
            print(f"skip (not a directory): {d}", file=sys.stderr)
            continue
        rows = collect(d)
        with open(os.path.join(d, "results.jsonl"), "w") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=True) + "\n")
        write_summary(d, rows)
        dirpaths.append((d, rows))
        print(f"{d}: {len(rows)} repetitions")
    if len(dirpaths) > 1:
        print(write_compare(dirpaths, args.margin_pct))
    return 0


if __name__ == "__main__":
    sys.exit(main())
