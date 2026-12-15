// Package metrics exposes the daemon's Prometheus metrics. Label
// cardinality is bounded by design: verdict labels come from a fixed
// enum (action, protocol, state); never from addresses, ports, or flow
// IDs.
package metrics

import (
	"fmt"
	"io"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Label enum tables. The per-packet verdict counters are fixed arrays
// indexed by these values, so the hot path (ObservePacket) does no
// string construction and no map lookup — only a mutex and integer
// increments.
var (
	actionNames     = [2]string{"drop", "accept"}
	protocolNames   = [3]string{"any", "tcp", "udp"}
	stateNames      = [5]string{"unknown", "new", "established", "related", "invalid"}
	backendErrNames = [4]string{"receive", "send", "parse", "panic"}
	overflowNames   = [2]string{"kernel_drop", "user_drop"}
	outcomeNames    = [3]string{"success", "failure", "conflict"}
)

const (
	// ActionDropIdx and ActionAcceptIdx index actionNames.
	ActionDropIdx = iota
	ActionAcceptIdx
)

const (
	// ProtoAnyIdx, ProtoTCPIdx, ProtoUDPIdx index protocolNames.
	ProtoAnyIdx = iota
	ProtoTCPIdx
	ProtoUDPIdx
)

const (
	// StateUnknownIdx .. StateInvalidIdx index stateNames.
	StateUnknownIdx = iota
	StateNewIdx
	StateEstablishedIdx
	StateRelatedIdx
	StateInvalidIdx
)

// Registry is a small, hand-rolled Prometheus text-format registry. It
// deliberately avoids a third-party client library (stdlib-first).
type Registry struct {
	mu sync.Mutex

	counters  map[string]*counter
	gauges    map[string]*gauge
	histogram *histogram

	// Per-packet verdict counters: fixed arrays, indexed by the label
	// enums above. No allocation, no string keys, no map growth.
	packetsTotal   [2][3]int64
	packetsByState [5]int64

	// Runtime sampling state (see RefreshRuntimeSamples): the throttle and
	// the last values the cumulative counters were derived from.
	runtimeInterval  time.Duration
	lastRuntimeAt    time.Time
	lastRuntimeGC    uint32
	lastRuntimePause uint64
}

// New creates a registry with all daemon metrics registered.
func New() *Registry {
	r := &Registry{
		counters:        make(map[string]*counter),
		gauges:          make(map[string]*gauge),
		runtimeInterval: time.Second,
	}
	r.counters["goshisen_backend_errors_total"] = newCounter("goshisen_backend_errors_total",
		"Backend errors (receive/send/parse/panic).", "kind")
	r.counters["goshisen_queue_overflow_total"] = newCounter("goshisen_queue_overflow_total",
		"Packets dropped by the kernel before reaching the daemon, by cause. fail-closed by design.", "cause")
	r.counters["goshisen_queue_stats_read_errors_total"] = newCounter("goshisen_queue_stats_read_errors_total",
		"Failed reads of the kernel queue statistics, by phase. Monitoring only: the queue, the verdicts and readiness are unaffected.", "phase")
	r.gauges["goshisen_queue_stats_available"] = newGauge("goshisen_queue_stats_available",
		"1 when the last read of the kernel queue statistics succeeded, 0 while they are unreadable (the overflow metric is only updated while 1).")
	r.counters["goshisen_policy_updates_total"] = newCounter("goshisen_policy_updates_total",
		"Policy publish attempts, by bounded outcome.", "outcome")
	r.counters["goshisen_policy_recovery_failures_total"] = newCounter("goshisen_policy_recovery_failures_total",
		"Startup recovery failures for the durable active policy, by bounded kind (the configured policy file was used instead).", "kind")
	r.gauges["goshisen_active_policy_version"] = newGauge("goshisen_active_policy_version",
		"Active policy version (0 when none).")
	r.gauges["goshisen_flow_offload_active"] = newGauge("goshisen_flow_offload_active",
		"1 when flow offloading is configured in nftables (established flows bypass the queue; enforcement is not applied to them), 0 otherwise.")
	r.gauges["goshisen_flow_offload_state"] = newGauge("goshisen_flow_offload_state",
		"Flow-offload state: 0 disabled, 1 enabled (enforcement gap), 2 unknown (cannot prove safe), 3 failed (disable did not close the gap).")
	r.gauges["goshisen_flowtable_hits_packets"] = newGauge("goshisen_flowtable_hits_packets",
		"Cumulative packets offloaded by the nftables flowtable (bypass evidence; monotonic). -1 when counters are unavailable.")
	r.gauges["goshisen_flowtable_hits_available"] = newGauge("goshisen_flowtable_hits_available",
		"1 when flowtable hit counters could be read (measurement supported), 0 otherwise.")
	r.counters["goshisen_flow_offload_disables_total"] = newCounter("goshisen_flow_offload_disables_total",
		"Flow-offload disable attempts and their outcome (bounded, by result).", "result")
	// Hook drift (Phase 4, F1): the presence fact and the bounded repair.
	r.gauges["goshisen_hook_present"] = newGauge("goshisen_hook_present",
		"1 when table inet goshisen was last observed present, application-owned and matching the configured ruleset; 0 while it is absent, modified, in an ownership conflict or unverifiable (last evaluation).")
	r.counters["goshisen_hook_reconcile_total"] = newCounter("goshisen_hook_reconcile_total",
		"Hook repair attempts and their outcome (bounded, by result: an install counts as success only after the verification read proves it effective).", "outcome")
	// Go runtime health (see RefreshRuntimeSamples). The gauges answer "is the
	// process retaining memory it should have returned, and is it leaking
	// goroutines?" without exposing a profiling endpoint.
	r.gauges["goshisen_runtime_goroutines"] = newGauge("goshisen_runtime_goroutines",
		"Live goroutines in the daemon (runtime.NumGoroutine).")
	r.gauges["goshisen_runtime_heap_alloc_bytes"] = newGauge("goshisen_runtime_heap_alloc_bytes",
		"Bytes of allocated heap objects (live plus not-yet-collected dead objects).")
	r.gauges["goshisen_runtime_heap_inuse_bytes"] = newGauge("goshisen_runtime_heap_inuse_bytes",
		"Bytes in in-use heap spans (allocated objects plus unused space in them).")
	r.gauges["goshisen_runtime_heap_sys_bytes"] = newGauge("goshisen_runtime_heap_sys_bytes",
		"Bytes of heap memory obtained from the OS (what a resident-set trend is worth comparing against).")
	r.counters["goshisen_runtime_gc_cycles_total"] = newCounter("goshisen_runtime_gc_cycles_total",
		"Completed garbage-collection cycles.")
	r.counters["goshisen_runtime_gc_pause_millis_total"] = newCounter("goshisen_runtime_gc_pause_millis_total",
		"Cumulative stop-the-world GC pause in milliseconds (the registry is integer-valued; the unit is in the name).")
	r.histogram = newHistogram("goshisen_packet_verdict_latency_seconds",
		"Per-packet processing latency.")
	return r
}

type counter struct {
	name   string
	help   string
	labels []string
	values map[string]int64
}

func newCounter(name, help string, labels ...string) *counter {
	return &counter{name: name, help: help, labels: labels, values: make(map[string]int64)}
}

type gauge struct {
	name  string
	help  string
	value int64
}

func newGauge(name, help string) *gauge { return &gauge{name: name, help: help} }

type histogram struct {
	name    string
	help    string
	buckets []float64
	counts  []int64
	sum     float64
	count   int64
}

var defaultBuckets = []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1}

func newHistogram(name, help string) *histogram {
	return &histogram{name: name, help: help, buckets: defaultBuckets, counts: make([]int64, len(defaultBuckets))}
}

// VerdictLabels is the per-packet verdict label tuple as enum indexes.
// Indexes (not strings) keep the hot path allocation-free.
type VerdictLabels struct {
	ActionIdx   int
	ProtocolIdx int
	StateIdx    int
}

// ObservePacket records one packet decision: verdict counters, state
// counter, and processing latency under a single lock acquisition. This
// is the per-packet hot path of the daemon.
func (r *Registry) ObservePacket(v VerdictLabels, d time.Duration) {
	secs := d.Seconds()
	r.mu.Lock()
	r.packetsTotal[v.ActionIdx][v.ProtocolIdx]++
	r.packetsByState[v.StateIdx]++
	h := r.histogram
	h.sum += secs
	h.count++
	for i, b := range h.buckets {
		if secs <= b {
			h.counts[i]++
			break // buckets ascend: one observation lands in exactly one bucket
		}
	}
	r.mu.Unlock()
}

// ObserveBackendError records a backend error by bounded kind.
func (r *Registry) ObserveBackendError(kind BackendErrorKind) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counters["goshisen_backend_errors_total"].values[backendErrNames[kind]]++
}

// QueueStatsPhase names the phase of the read that failed, so a startup
// unavailability is distinguishable from a mid-run one.
type QueueStatsPhase int

const (
	// QueueStatsPhaseInitial is a read failure before the first success.
	QueueStatsPhaseInitial QueueStatsPhase = iota
	// QueueStatsPhasePoll is a read failure after at least one success.
	QueueStatsPhasePoll
)

var queueStatsPhaseNames = [2]string{"initial", "poll"}

// ObserveQueueStatsReadError records one failed read of the kernel queue
// statistics. It is a monitoring failure, never an enforcement one.
func (r *Registry) ObserveQueueStatsReadError(phase QueueStatsPhase) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counters["goshisen_queue_stats_read_errors_total"].values[queueStatsPhaseNames[phase]]++
}

// SetQueueStatsAvailable records whether the last read of the kernel queue
// statistics succeeded, so an operator can tell "no drops" from "not
// measuring".
func (r *Registry) SetQueueStatsAvailable(available bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var v int64
	if available {
		v = 1
	}
	r.gauges["goshisen_queue_stats_available"].value = v
}

// ObserveQueueOverflow records one or more packets dropped by the
// kernel queue. The cause is a fixed enum; cardinality stays bounded.
func (r *Registry) ObserveQueueOverflow(cause OverflowCause, n uint64) {
	if n == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counters["goshisen_queue_overflow_total"].values[overflowNames[cause]] += int64(n) // #nosec G115 -- n comes from delta32, so it is <= 2^32-1
}

// ObservePolicyUpdate records one policy publish attempt outcome.
func (r *Registry) ObservePolicyUpdate(outcome PolicyUpdateOutcome) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counters["goshisen_policy_updates_total"].values[outcomeNames[outcome]]++
}

// SetActivePolicyVersion sets the active policy version gauge (0 = none).
func (r *Registry) SetActivePolicyVersion(version int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gauges["goshisen_active_policy_version"].value = version
}

// SetHookPresent records the last hook inspection: 1 when the application
// table is present, application-owned and matches the configured ruleset.
// It is the last evaluation, not a history: a repairable drift reads 0 until
// a verified repair turns it back to 1.
func (r *Registry) SetHookPresent(present bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := int64(0)
	if present {
		v = 1
	}
	r.gauges["goshisen_hook_present"].value = v
}

// ObserveHookReconcile counts one repair attempt outcome. ok means the
// install succeeded AND the verification read proved it effective.
func (r *Registry) ObserveHookReconcile(ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := "failed"
	if ok {
		result = "success"
	}
	r.counters["goshisen_hook_reconcile_total"].values[result]++
}

// SetFlowOffloadActive records the result of the flow-offload
// detection (1 = offloading configured, 0 = not).
func (r *Registry) SetFlowOffloadActive(active bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := int64(0)
	if active {
		v = 1
	}
	r.gauges["goshisen_flow_offload_active"].value = v
}

// SetFlowOffloadState records the richer flow-offload state (0
// disabled, 1 enabled, 2 unknown).
func (r *Registry) SetFlowOffloadState(state int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gauges["goshisen_flow_offload_state"].value = int64(state)
}

// RecordFlowOffloadDisable counts a disable attempt outcome.
func (r *Registry) RecordFlowOffloadDisable(ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := "failed"
	if ok {
		result = "success"
	}
	r.counters["goshisen_flow_offload_disables_total"].values[result]++
}

// SetFlowTableHits records the observed flowtable hit counters. When
// hitsAvailable is false, the packets gauge is set to -1 (unavailable).
func (r *Registry) SetFlowTableHits(hitsAvailable bool, packets uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := int64(-1)
	if hitsAvailable {
		v = int64(packets) // #nosec G115 -- accepted risk: u64 kernel counter, -1 is the documented sentinel
	}
	r.gauges["goshisen_flowtable_hits_packets"].value = v
	avail := int64(0)
	if hitsAvailable {
		avail = 1
	}
	r.gauges["goshisen_flowtable_hits_available"].value = avail
}

// PolicyUpdateOutcome is a bounded enum of policy publish results. Using
// a typed enum keeps the metric's label cardinality bounded by
// construction.
type PolicyUpdateOutcome uint8

const (
	// PolicyUpdateSuccess is a policy that was validated and published.
	PolicyUpdateSuccess PolicyUpdateOutcome = iota
	// PolicyUpdateFailure is a publish rejected because the policy was
	// invalid or the durable write failed; the previous policy stays
	// active.
	PolicyUpdateFailure
	// PolicyUpdateConflict is a publish rejected by optimistic
	// concurrency (base_version mismatch). Nothing changed.
	PolicyUpdateConflict
)

// String renders the outcome as its metric label spelling.
func (o PolicyUpdateOutcome) String() string { return outcomeNames[o] }

// PolicyRecoveryFailureKind is a bounded enum of durable active-policy
// recovery failures (the daemon enforced an in-memory deny-all policy
// instead of substituting the configured file). Three values keep the
// label cardinality fixed.
type PolicyRecoveryFailureKind uint8

const (
	// PolicyRecoveryPointer: active.json could not be read or validated.
	PolicyRecoveryPointer PolicyRecoveryFailureKind = iota
	// PolicyRecoveryRead: the active version's file could not be read.
	PolicyRecoveryRead
	// PolicyRecoveryInvalid: the active version's file did not compile.
	PolicyRecoveryInvalid
)

var policyRecoveryNames = [3]string{"pointer", "read", "invalid"}

// String renders the kind as its metric label spelling.
func (k PolicyRecoveryFailureKind) String() string { return policyRecoveryNames[k] }

// ObservePolicyRecoveryFailure counts one failure to use the durable
// active policy, by bounded kind. The daemon keeps enforcing (deny-all)
// and stays not-ready until an explicit publish replaces it.
func (r *Registry) ObservePolicyRecoveryFailure(kind PolicyRecoveryFailureKind) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counters["goshisen_policy_recovery_failures_total"].values[policyRecoveryNames[kind]]++
}

// OverflowCause is a bounded enum of kernel queue-drop causes.
type OverflowCause uint8

const (
	// OverflowKernelDrop is a packet dropped because the queue was full
	// (queue_maxlen exhausted) — the kernel's fail-closed path.
	OverflowKernelDrop OverflowCause = iota
	// OverflowUserDrop is a packet dropped because netlink unicast to
	// the daemon's socket failed (no listener / socket error). The
	// kernel still drops the packet — never fail-open.
	OverflowUserDrop
)

// String renders the cause as its metric label spelling.
func (c OverflowCause) String() string { return overflowNames[c] }

// BackendErrorKind is a bounded enum of backend error kinds. Using a
// typed enum (not a free-form string) keeps metric label cardinality
// bounded by construction.
type BackendErrorKind uint8

const (
	// BackendErrReceive is a netlink receive error in the queue loop.
	BackendErrReceive BackendErrorKind = iota
	// BackendErrSend is a netlink send (verdict) error.
	BackendErrSend
	// BackendErrParse is a packet parse failure.
	BackendErrParse
	// BackendErrPanic is a recovered engine panic.
	BackendErrPanic
)

// String renders the kind as its metric label spelling.
func (k BackendErrorKind) String() string { return backendErrNames[k] }

// Counters returns a race-safe snapshot of the total packets-decided
// counter (all action/protocol label combinations). It exists for tests
// and benchmarks that need an observable counter without parsing the
// Prometheus text form.
func (r *Registry) Counters() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var total int64
	for a := range r.packetsTotal {
		for p := range r.packetsTotal[a] {
			total += r.packetsTotal[a][p]
		}
	}
	return total
}

// RefreshRuntimeSamples reads the Go runtime's own counters and publishes them
// as the goshisen_runtime_* series. It is called from the metrics writer, i.e.
// off the packet path, and throttled by runtimeInterval: runtime.ReadMemStats
// stops the world briefly, so a scrape storm must not become a pause storm.
//
// The gauges are absolute; the two counters are derived from the runtime's
// cumulative values (NumGC, PauseTotalNs), so a scrape sequence can be summed
// or rate()d like any other counter.
func (r *Registry) RefreshRuntimeSamples() {
	r.mu.Lock()
	due := r.lastRuntimeAt.IsZero() || time.Since(r.lastRuntimeAt) >= r.runtimeInterval
	if due {
		r.lastRuntimeAt = time.Now()
	}
	r.mu.Unlock()
	if !due {
		return
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	goroutines := int64(runtime.NumGoroutine())

	r.mu.Lock()
	defer r.mu.Unlock()
	r.gauges["goshisen_runtime_goroutines"].value = goroutines
	// The heap byte counters cannot overflow int64: the runtime bounds the heap
	// to maxAlloc = (1<<heapAddrBits)-1, i.e. 2^48-1 on 64-bit and below 2^32 on
	// 32-bit (runtime/malloc.go), and HeapAlloc/HeapInuse <= HeapSys.
	r.gauges["goshisen_runtime_heap_alloc_bytes"].value = int64(ms.HeapAlloc) // #nosec G115 -- < 2^48 (runtime maxAlloc): exact
	r.gauges["goshisen_runtime_heap_inuse_bytes"].value = int64(ms.HeapInuse) // #nosec G115 -- < 2^48 (runtime maxAlloc): exact
	r.gauges["goshisen_runtime_heap_sys_bytes"].value = int64(ms.HeapSys)     // #nosec G115 -- < 2^48 (runtime maxAlloc): exact
	// NumGC wraps as a uint32; the subtraction stays correct across the wrap,
	// and PauseTotalNs is monotonic (guarded in case it is not). The delta is
	// therefore non-negative, and accumulating it in milliseconds cannot reach
	// 2^63-1 without ~2.9e8 years of accumulated pause time.
	cycles := ms.NumGC - r.lastRuntimeGC
	if ms.PauseTotalNs >= r.lastRuntimePause {
		r.counters["goshisen_runtime_gc_pause_millis_total"].values[""] += int64((ms.PauseTotalNs - r.lastRuntimePause) / 1e6) // #nosec G115 -- < 2^63 ms of pause time: non-negative ns delta
		r.lastRuntimePause = ms.PauseTotalNs
	}
	r.lastRuntimeGC = ms.NumGC
	r.counters["goshisen_runtime_gc_cycles_total"].values[""] += int64(cycles)
}

// WritePrometheus renders the registry in Prometheus text exposition
// format.
func (r *Registry) WritePrometheus(w io.Writer) {
	// Refresh first: every scrape carries the runtime health of the moment,
	// and the throttle keeps the cost independent of the scrape rate.
	r.RefreshRuntimeSamples()

	r.mu.Lock()
	defer r.mu.Unlock()

	// Fixed per-packet verdict counters.
	fmt.Fprintf(w, "# HELP goshisen_packets_total %s\n", "Packets decided, by action and protocol.")
	fmt.Fprintf(w, "# TYPE goshisen_packets_total counter\n")
	for a := range r.packetsTotal {
		for p := range r.packetsTotal[a] {
			if n := r.packetsTotal[a][p]; n != 0 {
				fmt.Fprintf(w, "goshisen_packets_total{action=%q,protocol=%q} %d\n",
					actionNames[a], protocolNames[p], n)
			}
		}
	}
	fmt.Fprintf(w, "# HELP goshisen_packets_by_state_total %s\n", "Packets decided, by state.")
	fmt.Fprintf(w, "# TYPE goshisen_packets_by_state_total counter\n")
	for s := range r.packetsByState {
		if n := r.packetsByState[s]; n != 0 {
			fmt.Fprintf(w, "goshisen_packets_by_state_total{state=%q} %d\n", stateNames[s], n)
		}
	}

	names := make([]string, 0, len(r.counters)+len(r.gauges))
	for n := range r.counters {
		names = append(names, n)
	}
	for n := range r.gauges {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if c, ok := r.counters[n]; ok {
			fmt.Fprintf(w, "# HELP %s %s\n", c.name, c.help)
			fmt.Fprintf(w, "# TYPE %s counter\n", c.name)
			keys := make([]string, 0, len(c.values))
			for k := range c.values {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				parts := strings.Split(k, "|")
				fmt.Fprintf(w, "%s{", c.name)
				for i, l := range c.labels {
					if i > 0 {
						fmt.Fprint(w, ",")
					}
					fmt.Fprintf(w, "%s=%q", l, parts[i])
				}
				fmt.Fprintf(w, "} %d\n", c.values[k])
			}
			continue
		}
		if g, ok := r.gauges[n]; ok {
			fmt.Fprintf(w, "# HELP %s %s\n", g.name, g.help)
			fmt.Fprintf(w, "# TYPE %s gauge\n", g.name)
			fmt.Fprintf(w, "%s %d\n", g.name, g.value)
		}
	}
	h := r.histogram
	fmt.Fprintf(w, "# HELP %s %s\n", h.name, h.help)
	fmt.Fprintf(w, "# TYPE %s histogram\n", h.name)
	cum := int64(0)
	for i, b := range h.buckets {
		cum += h.counts[i]
		fmt.Fprintf(w, "%s_bucket{le=%q} %d\n", h.name, fmt.Sprintf("%g", b), cum)
	}
	fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} %d\n", h.name, h.count)
	fmt.Fprintf(w, "%s_sum %g\n", h.name, h.sum)
	fmt.Fprintf(w, "%s_count %d\n", h.name, h.count)
}
