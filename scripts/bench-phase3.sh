#!/usr/bin/env bash
# Phase 3 performance harness: the unprivileged benchmark layers (A: packet
# parsing, B: policy engine, C: userspace pipeline), with an environment
# manifest and raw per-run logs.
#
# Layer D (real NFQUEUE forwarding, latency, saturation) is NOT covered here:
# it needs CAP_NET_ADMIN and a kernel with NFQUEUE. See
# docs/design/performance-phase3.md for the plan and the NOT RUN markers.
#
# Usage:
#   scripts/bench-phase3.sh [--out DIR] [--label NAME] [--count N]
#                           [--benchtime D] [--pin CPU] [--bench REGEX]
#                           [--pkgs "PKG..."] [--repo DIR] [--profiles]
#
# --repo measures a checkout other than the one holding this script, which is
# how a release tag is measured with the same harness: the v0.3.1 comparison
# runs with --repo <worktree at v0.3.1> --label v0.3.1. The label defaults to
# the measured tree's HEAD, so a clean release checkout is named for its
# commit. Benchmarks added after the release exist only in the new tree and
# are reported as "only in <label>" by bench-phase3-compare.py.
#
# Every run writes:
#   $OUT/$LABEL/manifest.txt        environment + provenance
#   $OUT/$LABEL/packet.txt          raw `go test -bench` output
#   $OUT/$LABEL/policy.txt          raw `go test -bench` output
#   $OUT/$LABEL/profiles/*.txt      go tool pprof -top for the profile run
#
# The script records, it does not judge: compare runs with
# scripts/bench-phase3-compare.py (median + population sigma, 3-sigma rule).
set -euo pipefail

OUT="evidence/perf-phase3"
LABEL=""
COUNT=5
BENCHTIME="1s"
PIN=""
BENCH="."
PKGS="./internal/packet ./internal/policy"
REPO=""
PROFILES=0

while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2 ;;
    --label) LABEL=$2; shift 2 ;;
    --count) COUNT=$2; shift 2 ;;
    --benchtime) BENCHTIME=$2; shift 2 ;;
    --pin) PIN=$2; shift 2 ;;
    --bench) BENCH=$2; shift 2 ;;
    --pkgs) PKGS=$2; shift 2 ;;
    --repo) REPO=$2; shift 2 ;;
    --profiles) PROFILES=1; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

repo=${REPO:-$(cd "$(dirname "$0")/.." && pwd)}
repo=$(cd "$repo" && pwd)
cd "$repo"

if [ -z "$LABEL" ]; then
  LABEL="$(git rev-parse --short HEAD)$(git diff --quiet || echo '-dirty')"
fi
dir="$OUT/$LABEL"
mkdir -p "$dir"

# The pin is applied to every measurement so a shared host cannot move the
# benchmark between CPUs mid-run. Record it even when it is unset.
run() {
  if [ -n "$PIN" ]; then
    taskset -c "$PIN" "$@"
  else
    "$@"
  fi
}

{
  echo "date: $(date -Is)"
  echo "label: $LABEL"
  echo "tree: $repo"
  echo "commit: $(git rev-parse HEAD)"
  echo "commit_short: $(git rev-parse --short HEAD)"
  echo "describe: $(git describe --tags --always --dirty 2>/dev/null || echo n/a)"
  echo "branch: $(git rev-parse --abbrev-ref HEAD)"
  echo "worktree_dirty: $(git diff --quiet && echo no || echo yes)"
  echo "go: $(go version)"
  echo "goos/goarch: $(go env GOOS)/$(go env GOARCH)"
  echo "gomaxprocs_default: $(nproc)"
  echo "kernel: $(uname -srm)"
  echo "cpu_model: $(grep -m1 'model name' /proc/cpuinfo | sed 's/^.*: //' || echo unknown)"
  echo "cpus: $(nproc)"
  echo "mem_total: $(grep -m1 MemTotal /proc/meminfo | sed 's/^.*: *//')"
  echo "loadavg_before: $(cat /proc/loadavg)"
  echo "pin_cpu: ${PIN:-none}"
  echo "count: $COUNT"
  echo "benchtime: $BENCHTIME"
  echo "bench_regex: $BENCH"
  echo "pkgs: $PKGS"
} > "$dir/manifest.txt"

echo "== $LABEL: $COUNT runs, benchtime $BENCHTIME, pin ${PIN:-none} =="
for pkg in $PKGS; do
  name=$(basename "$pkg")
  out="$dir/$name.txt"
  echo "-- $pkg -> $out"
  run go test -run '^$' -bench="$BENCH" -benchmem -benchtime="$BENCHTIME" \
    -count="$COUNT" "$pkg" > "$out" 2>&1
  tail -3 "$out" | sed 's/^/   /'
done

if [ "$PROFILES" = "1" ]; then
  pdir="$dir/profiles"
  mkdir -p "$pdir"
  # One profile per interesting stage: the full pipeline (allocations), the
  # stateful accepted-set path, and the worst-case rule walk.
  set -- \
    "pipeline:./internal/packet:BenchmarkPipelineNewAccept" \
    "king:./internal/policy:BenchmarkKingProcessNewAccept" \
    "rules1000:./internal/policy:BenchmarkDecideRuleScale/rules=1000/last"
  for spec in "$@"; do
    pname=${spec%%:*}; rest=${spec#*:}; pkg=${rest%%:*}; bench=${rest#*:}
    echo "-- profile $pname ($bench)"
    run go test -o "$pdir/$pname.test" \
      -run '^$' -bench="^${bench}$" -benchtime=2s -count=1 \
      -cpuprofile "$pdir/$pname.cpu.prof" -memprofile "$pdir/$pname.mem.prof" \
      "$pkg" > "$pdir/$pname.bench.txt" 2>&1
    go tool pprof -top -nodecount=25 "$pdir/$pname.cpu.prof" \
      > "$pdir/$pname.cpu.top.txt" 2>&1
    go tool pprof -top -nodecount=25 -sample_index=alloc_objects "$pdir/$pname.mem.prof" \
      > "$pdir/$pname.mem.top.txt" 2>&1
    # -cpuprofile makes go test keep the instrumented binary; keep it in the
    # evidence dir while pprof reads it, then drop it rather than littering the
    # measured tree's root (which is where it otherwise lands).
    rm -f "$pdir/$pname.test"
  done
fi

echo "loadavg_after: $(cat /proc/loadavg)" >> "$dir/manifest.txt"
echo "== done: $dir =="