package metrics

import (
	"bytes"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRegistryVerdicts(t *testing.T) {
	r := New()
	r.ObservePacket(VerdictLabels{ActionIdx: ActionAcceptIdx, ProtocolIdx: ProtoTCPIdx, StateIdx: StateNewIdx}, time.Microsecond)
	r.ObservePacket(VerdictLabels{ActionIdx: ActionAcceptIdx, ProtocolIdx: ProtoTCPIdx, StateIdx: StateNewIdx}, time.Microsecond)
	r.ObservePacket(VerdictLabels{ActionIdx: ActionDropIdx, ProtocolIdx: ProtoUDPIdx, StateIdx: StateEstablishedIdx}, time.Microsecond)

	var buf bytes.Buffer
	r.WritePrometheus(&buf)
	out := buf.String()

	if !strings.Contains(out, `goshisen_packets_total{action="accept",protocol="tcp"} 2`) {
		t.Errorf("missing accepted tcp counter:\n%s", out)
	}
	if !strings.Contains(out, `goshisen_packets_total{action="drop",protocol="udp"} 1`) {
		t.Errorf("missing dropped udp counter:\n%s", out)
	}
	if !strings.Contains(out, `goshisen_packets_by_state_total{state="new"} 2`) {
		t.Errorf("missing state counter:\n%s", out)
	}
	// No unbounded labels (no IPs/ports).
	if strings.Contains(out, "10.") || strings.Contains(out, "src=") || strings.Contains(out, "dst=") {
		t.Errorf("unbounded label leaked:\n%s", out)
	}
}

func TestRegistryBounds(t *testing.T) {
	r := New()
	// Cardinality is bounded by the fixed enum; hammer a few and ensure
	// the registry stays small.
	for i := 0; i < 100; i++ {
		r.ObservePacket(VerdictLabels{ActionIdx: ActionDropIdx, ProtocolIdx: ProtoTCPIdx, StateIdx: StateInvalidIdx}, 10*time.Microsecond)
	}
	r.ObserveBackendError(BackendErrParse)
	r.ObserveBackendError(BackendErrParse)
	r.ObservePacket(VerdictLabels{ActionIdx: ActionDropIdx, ProtocolIdx: ProtoTCPIdx, StateIdx: StateInvalidIdx}, 2*time.Millisecond)
	r.SetActivePolicyVersion(7)

	var buf bytes.Buffer
	r.WritePrometheus(&buf)
	out := buf.String()
	if !strings.Contains(out, "goshisen_backend_errors_total{kind=\"parse\"} 2") {
		t.Errorf("missing backend error counter:\n%s", out)
	}
	if !strings.Contains(out, "goshisen_active_policy_version 7") {
		t.Errorf("missing active version gauge:\n%s", out)
	}
	if !strings.Contains(out, "goshisen_packet_verdict_latency_seconds_count 101") {
		t.Errorf("missing histogram count:\n%s", out)
	}
	assertHistogramContract(t, out)
}

// assertHistogramContract enforces the Prometheus histogram contract that
// histogram_quantile relies on: finite buckets are non-decreasing and never
// exceed the +Inf bucket, and +Inf equals _count.
func assertHistogramContract(t *testing.T, out string) {
	t.Helper()
	const name = "goshisen_packet_verdict_latency_seconds"
	var prev, inf, count int64 = -1, -1, -1
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, name+"_count "):
			count = lastIntField(t, line)
		case strings.HasPrefix(line, name+"_bucket"):
			v := lastIntField(t, line)
			if strings.Contains(line, `le="+Inf"`) {
				inf = v
				continue
			}
			if prev >= 0 && v < prev {
				t.Errorf("histogram buckets not monotonic: %d after %d (%q)", v, prev, line)
			}
			prev = v
		}
	}
	if inf < 0 || count < 0 {
		t.Fatalf("histogram missing +Inf bucket or _count:\n%s", out)
	}
	if prev > inf {
		t.Errorf("last finite bucket %d exceeds +Inf %d:\n%s", prev, inf, out)
	}
	if inf != count {
		t.Errorf("+Inf bucket %d != _count %d:\n%s", inf, count, out)
	}
}

func lastIntField(t *testing.T, line string) int64 {
	t.Helper()
	f := strings.Fields(line)
	v, err := strconv.ParseInt(f[len(f)-1], 10, 64)
	if err != nil {
		t.Fatalf("bad metric line %q: %v", line, err)
	}
	return v
}

func TestRegistryNoSecretValues(t *testing.T) {
	// The registry never carries token material by construction; this is
	// a guard that WritePrometheus output never contains a plausible
	// secret pattern.
	r := New()
	var buf bytes.Buffer
	r.WritePrometheus(&buf)
	if strings.Contains(buf.String(), "token") {
		t.Errorf("token appeared in metrics:\n%s", buf.String())
	}
}

func TestRegistryQueueOverflow(t *testing.T) {
	r := New()
	r.ObserveQueueOverflow(OverflowKernelDrop, 3)
	r.ObserveQueueOverflow(OverflowUserDrop, 1)
	r.ObserveQueueOverflow(OverflowKernelDrop, 2)

	var buf bytes.Buffer
	r.WritePrometheus(&buf)
	out := buf.String()
	if !strings.Contains(out, `goshisen_queue_overflow_total{cause="kernel_drop"} 5`) {
		t.Errorf("kernel_drop counter wrong:\n%s", out)
	}
	if !strings.Contains(out, `goshisen_queue_overflow_total{cause="user_drop"} 1`) {
		t.Errorf("user_drop counter wrong:\n%s", out)
	}
	// Zero increments must not create entries.
	r.ObserveQueueOverflow(OverflowKernelDrop, 0)
	var buf2 bytes.Buffer
	r.WritePrometheus(&buf2)
	if buf2.String() != out {
		t.Errorf("zero increment changed output:\n%s", buf2.String())
	}
}

// TestQueueStatsObservabilitySeries (ported from #272) pins the two series that
// let an operator tell "no drops" from "not measuring", and that a failed read
// fabricates no overflow increment. The failure phase is part of the contract
// (#270): a startup failure and a mid-run one are distinguishable.
func TestQueueStatsObservabilitySeries(t *testing.T) {
	r := New()
	var buf bytes.Buffer
	r.WritePrometheus(&buf)
	// The gauge is exported from the start, at 0: a scrape must be able to
	// tell "no drops" from "not measuring" even before the first read.
	if !strings.Contains(buf.String(), "goshisen_queue_stats_available 0") {
		t.Fatalf("availability gauge missing at startup:\n%s", buf.String())
	}
	// A counter that has never moved gets no value line (the registry's rule),
	// though its HELP/TYPE are always present.
	if strings.Contains(buf.String(), "goshisen_queue_stats_read_errors_total{") {
		t.Fatalf("read-error counter has a value before the first failure:\n%s", buf.String())
	}

	r.SetQueueStatsAvailable(true)
	r.ObserveQueueStatsReadError(QueueStatsPhaseInitial)
	r.ObserveQueueStatsReadError(QueueStatsPhasePoll)
	buf.Reset()
	r.WritePrometheus(&buf)
	out := buf.String()
	if !strings.Contains(out, "goshisen_queue_stats_available 1") {
		t.Errorf("availability gauge did not flip to 1:\n%s", out)
	}
	if !strings.Contains(out, `goshisen_queue_stats_read_errors_total{phase="initial"} 1`) {
		t.Errorf("initial-phase read-error counter = missing or wrong:\n%s", out)
	}
	if !strings.Contains(out, `goshisen_queue_stats_read_errors_total{phase="poll"} 1`) {
		t.Errorf("poll-phase read-error counter = missing or wrong:\n%s", out)
	}
	// The failures are failed reads only: no other series may move with them.
	if strings.Contains(out, `goshisen_queue_overflow_total{`) {
		t.Errorf("a read failure fabricated an overflow increment:\n%s", out)
	}
}

// TestHookObservabilitySeries pins the hook-drift series: the presence gauge is
// exported from the start at 0 (never claiming the hook is intact before the
// first evaluation, and letting a scrape tell "not present" from "not
// measured"), and the repair counter gets no value line until an attempt
// happened. A repair is a success only after the verification read proved it
// effective, which the daemon decides before calling the recorder.
func TestHookObservabilitySeries(t *testing.T) {
	r := New()
	var buf bytes.Buffer
	r.WritePrometheus(&buf)
	if !strings.Contains(buf.String(), "goshisen_hook_present 0") {
		t.Fatalf("hook presence gauge missing at startup:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "goshisen_hook_reconcile_total{") {
		t.Fatalf("repair counter has a value before any attempt:\n%s", buf.String())
	}

	r.SetHookPresent(true)
	buf.Reset()
	r.WritePrometheus(&buf)
	if !strings.Contains(buf.String(), "goshisen_hook_present 1") {
		t.Errorf("hook presence gauge did not flip to 1:\n%s", buf.String())
	}

	r.ObserveHookReconcile(false)
	r.ObserveHookReconcile(true)
	buf.Reset()
	r.WritePrometheus(&buf)
	out := buf.String()
	if !strings.Contains(out, `goshisen_hook_reconcile_total{outcome="failed"} 1`) {
		t.Errorf("failed repair not counted:\n%s", out)
	}
	if !strings.Contains(out, `goshisen_hook_reconcile_total{outcome="success"} 1`) {
		t.Errorf("successful repair not counted:\n%s", out)
	}
	// Bounded cardinality: exactly the two documented outcomes.
	if strings.Count(out, "goshisen_hook_reconcile_total{") != 2 {
		t.Errorf("repair counter has an unexpected number of series:\n%s", out)
	}
}

func TestFlowOffloadStateMetrics(t *testing.T) {
	r := New()
	r.SetFlowOffloadState(1) // enabled
	r.RecordFlowOffloadDisable(true)
	r.RecordFlowOffloadDisable(false)
	r.RecordFlowOffloadDisable(false)

	var buf bytes.Buffer
	r.WritePrometheus(&buf)
	out := buf.String()

	if !strings.Contains(out, "goshisen_flow_offload_state 1") {
		t.Errorf("missing state gauge value:\n%s", out)
	}
	if !strings.Contains(out, `goshisen_flow_offload_disables_total{result="success"} 1`) {
		t.Errorf("missing disable success counter:\n%s", out)
	}
	if !strings.Contains(out, `goshisen_flow_offload_disables_total{result="failed"} 2`) {
		t.Errorf("missing disable failed counter:\n%s", out)
	}
}

func TestFlowTableHitsMetrics(t *testing.T) {
	r := New()
	r.SetFlowTableHits(true, 1234)

	var buf bytes.Buffer
	r.WritePrometheus(&buf)
	out := buf.String()

	if !strings.Contains(out, "goshisen_flowtable_hits_packets 1234") {
		t.Errorf("missing hits packets gauge:\n%s", out)
	}
	if !strings.Contains(out, "goshisen_flowtable_hits_available 1") {
		t.Errorf("missing hits available gauge:\n%s", out)
	}

	r.SetFlowTableHits(false, 0)
	buf.Reset()
	r.WritePrometheus(&buf)
	out = buf.String()
	if !strings.Contains(out, "goshisen_flowtable_hits_packets -1") {
		t.Errorf("missing -1 unavailable gauge:\n%s", out)
	}
	if !strings.Contains(out, "goshisen_flowtable_hits_available 0") {
		t.Errorf("missing hits unavailable gauge:\n%s", out)
	}
}

// TestRuntimeSamplesExported pins the Go-runtime health series the S2/S3 soak
// harness measures: heap bytes, goroutines, and the two cumulative GC counters.
// They must be readable from a plain scrape (no profiling endpoint) and the
// counters must be monotonic across scrapes.
func TestRuntimeSamplesExported(t *testing.T) {
	r := New()
	r.runtimeInterval = 0 // every scrape samples; the throttle is not the subject
	runtime.GC()          // guarantee at least one completed cycle

	var buf bytes.Buffer
	r.WritePrometheus(&buf)
	out := buf.String()
	for _, line := range []string{"goshisen_runtime_goroutines ", "goshisen_runtime_heap_alloc_bytes ",
		"goshisen_runtime_heap_inuse_bytes ", "goshisen_runtime_heap_sys_bytes "} {
		if !strings.Contains(out, line) {
			t.Errorf("missing runtime gauge %q:\n%s", line, out)
		}
	}
	if !strings.Contains(out, "goshisen_runtime_gc_cycles_total{} ") {
		t.Errorf("missing completed-GC counter:\n%s", out)
	}
	if strings.Contains(out, "goshisen_runtime_heap_alloc_bytes 0") {
		t.Errorf("heap_alloc reported as zero in a live process:\n%s", out)
	}

	first := runtimeCounter(t, out, "goshisen_runtime_gc_cycles_total{} ")
	runtime.GC()
	buf.Reset()
	r.WritePrometheus(&buf)
	second := runtimeCounter(t, buf.String(), "goshisen_runtime_gc_cycles_total{} ")
	if second < first {
		t.Errorf("gc cycles went backwards: %d then %d", first, second)
	}
	if second == first {
		t.Errorf("gc cycles did not move after an explicit runtime.GC(): %d", first)
	}
	if !strings.Contains(buf.String(), "goshisen_runtime_gc_pause_millis_total{} ") {
		t.Errorf("missing cumulative GC pause counter:\n%s", buf.String())
	}
}

func runtimeCounter(t *testing.T, body, prefix string) int64 {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, prefix) {
			n, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, prefix)), 10, 64)
			if err != nil {
				t.Fatalf("parse %q: %v", line, err)
			}
			return n
		}
	}
	t.Fatalf("series %q not exported:\n%s", prefix, body)
	return 0
}
