#!/usr/bin/env python3
"""Compare two `go test -bench` logs produced by scripts/bench-phase3.sh.

Reports, per benchmark: n, median ns/op, min, max, population sigma, coefficient
of variation, B/op and allocs/op, and the median of every metric the benchmark
reports itself (MB/s, p50-us, verdicts, ...). With two logs it also reports the
ratio and a 3-sigma significance call.

The 3-sigma rule is the one docs/design/performance.md used. On a shared host it
produces false positives: run the same revision twice to measure the noise floor
before trusting a call (see the Phase 3 methodology, "noise floor").
"""

import argparse
import random
import re
import statistics
import sys

# go test appends -<GOMAXPROCS> to each benchmark name only when GOMAXPROCS > 1.
# A harness run pinned with taskset has affinity for one CPU, so GOMAXPROCS is 1
# and the suffix is absent; it must stay optional or a pinned log never parses.
#
# Everything after ns/op is a flat sequence of `value unit` pairs; the units the
# benchmark reported itself (SetBytes → MB/s, ReportMetric → p50-us, ...) are
# kept as metrics rather than being confused with B/op and allocs/op.
LINE = re.compile(
    r"^Benchmark(?P<name>\S+?)(?:/(?P<sub>[^-\s]+))?(?:-\d+)?\s+"
    r"(?P<n>\d+)\s+(?P<ns>[\d.]+) ns/op(?P<tail>.*)$"
)

# Units that are per-operation costs rather than reporter metrics.
PEROP = ("B/op", "allocs/op")


def load(path):
    """Return {benchmark: {"ns": [...], "B/op": int, "allocs/op": int,
    "metrics": {unit: [...]}}}."""
    out = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        m = LINE.match(line.strip())
        if not m:
            continue
        name = m.group("name")
        if m.group("sub"):
            name = f"{name}/{m.group('sub')}"
        rec = out.setdefault(name, {"ns": [], "metrics": {}})
        rec["ns"].append(float(m.group("ns")))
        toks = m.group("tail").split()
        for value, unit in zip(toks[0::2], toks[1::2]):
            if unit in PEROP:
                rec[unit] = int(value)
                continue
            try:
                rec["metrics"].setdefault(unit, []).append(float(value))
            except ValueError:
                pass
    return out


def med(v):
    return statistics.median(v)


def stats(v):
    m = statistics.median(v)
    sd = statistics.pstdev(v) if len(v) > 1 else 0.0
    return m, sd, min(v), max(v), (100.0 * sd / m if m else 0.0)


def boot_ci(a, b, resamples=10000, seed=20261211):
    """95% bootstrap CI of (median(b) - median(a)), fixed seed.

    The 3-sigma rule only says whether a shift is larger than the spread of
    single runs; this says how precisely the *difference* is estimated at the
    sample sizes in hand, which is what a claim like "no regression" needs.
    """
    rng = random.Random(seed)
    diffs = []
    for _ in range(resamples):
        ra = [a[rng.randrange(len(a))] for _ in a]
        rb = [b[rng.randrange(len(b))] for _ in b]
        diffs.append(statistics.median(rb) - statistics.median(ra))
    diffs.sort()
    lo = diffs[int(0.025 * resamples)]
    hi = diffs[int(0.975 * resamples) - 1]
    return lo, hi


def print_metrics(sides, names):
    """Print the median of each reported metric, per benchmark."""
    rows = []
    for name in names:
        units = sorted(set().union(*(set(sides[s].get(name, {}).get("metrics", {}))
                                     for s in sides)))
        for unit in units:
            vals = [sides[s].get(name, {}).get("metrics", {}).get(unit, []) for s in sides]
            if all(vals):
                rows.append((name, unit) + tuple(med(v) for v in vals))
    if not rows:
        return
    heads = [f"{s} med" for s in sides]
    print(f"\n{'reported metric':42} " + " ".join(f"{h:>12}" for h in heads))
    for row in rows:
        vals = " ".join(f"{v:>12.3f}" for v in row[2:])
        print(f"{row[0] + ' ' + row[1]:42} {vals}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base", help="baseline log (e.g. v0.3.1)")
    ap.add_argument("new", nargs="?", help="comparison log (e.g. main)")
    ap.add_argument("--sigma", type=float, default=3.0,
                    help="significance threshold in combined sigma (default 3)")
    ap.add_argument("--ci", action="store_true",
                    help="add the 95%% bootstrap CI of the median difference "
                         "(10k resamples, fixed seed) and whether it excludes 0")
    ap.add_argument("--margin-pct", type=float, default=None,
                    help="pre-declared equivalence margin, as a %% of the base "
                         "median (e.g. 3). Requires --ci. A row is 'equivalent' "
                         "only when the whole CI lies inside +-margin; "
                         "'regression' when it lies entirely above +margin; "
                         "otherwise 'inconclusive'")
    ap.add_argument("--margin-ns", type=float, default=None,
                    help="pre-declared equivalence margin in ns (overrides --margin-pct)")
    args = ap.parse_args()

    if (args.margin_pct is not None or args.margin_ns is not None) and not args.ci:
        ap.error("--margin-pct/--margin-ns need --ci: an equivalence call needs an interval")

    a = load(args.base)
    b = load(args.new) if args.new else None

    if b is None:
        print(f"{'benchmark':44} {'n':>2} {'median ns':>10} {'pstdev':>8} {'cv%':>6} "
              f"{'B/op':>6} {'allocs':>6} {'min':>9} {'max':>9}")
        for name in sorted(a):
            m, sd, lo, hi, cv = stats(a[name]["ns"])
            r = a[name]
            print(f"{name:44} {len(r['ns']):>2} {m:>10.2f} {sd:>8.2f} {cv:>6.1f} "
                  f"{str(r.get('B/op')):>6} {str(r.get('allocs/op')):>6} "
                  f"{lo:>9.2f} {hi:>9.2f}")
        print_metrics({args.base: a}, sorted(a))
        return 0

    calls = []
    head = (f"{'benchmark':40} {'base med':>10} {'new med':>10} {'delta%':>8} "
            f"{'base σ':>8} {'new σ':>8} {'verdict':>12} {'allocs':>7}")
    if args.ci:
        head += f" {'Δ 95% CI':>22} {'excludes0':>10}"
    if args.margin_pct is not None or args.margin_ns is not None:
        head += f" {'margin(±ns)':>12} {'vs margin':>12}"
    print(head)
    only_a = sorted(set(a) - set(b))
    only_b = sorted(set(b) - set(a))
    for name in sorted(set(a) & set(b)):
        ma, sa, _, _, _ = stats(a[name]["ns"])
        mb, sb, _, _, _ = stats(b[name]["ns"])
        delta = 100.0 * (mb - ma) / ma if ma else 0.0
        moved = abs(mb - ma) > args.sigma * max(sa, sb)
        verdict = "moved" if moved else "within noise"
        allocs = a[name].get("allocs/op")
        if allocs is None:
            allocs = b[name].get("allocs/op")
        row = (f"{name:40} {ma:>10.2f} {mb:>10.2f} {delta:>+8.1f} "
               f"{sa:>8.2f} {sb:>8.2f} {verdict:>12} {str(allocs):>7}")
        if args.ci:
            lo, hi = boot_ci(a[name]["ns"], b[name]["ns"])
            row += f" {'[' + format(lo, '+.2f') + ', ' + format(hi, '+.2f') + ']':>22}"
            row += f" {('yes' if (lo > 0 or hi < 0) else 'no'):>10}"
            if args.margin_ns is not None:
                margin = args.margin_ns
            elif args.margin_pct is not None:
                margin = args.margin_pct / 100.0 * ma
            else:
                margin = None
            if margin is not None:
                if lo > margin:
                    call = "regression"
                elif hi < -margin:
                    call = "improvement"
                elif lo > -margin and hi < margin:
                    call = "equivalent"
                else:
                    call = "inconclusive"
                row += f" {margin:>12.1f} {call:>12}"
                calls.append((name, call))
        print(row)
    if only_a:
        print(f"\nonly in {args.base}: {', '.join(only_a)}")
    if only_b:
        print(f"\nonly in {args.new}: {', '.join(only_b)}")
    print_metrics({args.base: a, args.new: b}, sorted(set(a) & set(b)))
    if calls:
        tally = {}
        for _, call in calls:
            tally[call] = tally.get(call, 0) + 1
        print(f"\nvs margin ({len(calls)} rows): " +
              ", ".join(f"{k}={tally[k]}" for k in sorted(tally)))
        print("'equivalent' needs the whole CI inside the margin; 'inconclusive' is "
              "not equivalence and not a regression.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
