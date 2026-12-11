package app

import (
	"fmt"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
)

// The `log: true` audit line is gated by flowAudit.first, which runs inside the
// decider on every packet whose verdict carries Log (internal/app/app.go), on
// both socket goroutines. These benchmarks measure that gate by itself:
//
//   - Hit: the steady state, a packet of an already-audited flow — one mutex
//     acquisition and one map lookup on top of the decision pipeline.
//   - NewFlow: one new flow per iteration with the table saturated at max, so
//     every iteration runs evictLocked's full scan before the insert. This is
//     the worst case the packet rate can drive, and it scales with the table
//     bound rather than with anything the packet carries.
//
// The slog emission itself happens at most once per flow per TTL (not once per
// packet), so it is not on the per-packet path these benchmarks cover.

// benchAuditKey returns a distinct key per i (the source port is the varying
// field), all within one /24 so the keys stay plausible.
func benchAuditKey(i int) flowKey {
	return flowKey{
		src:   netip.MustParseAddr("10.0.0.1"),
		dst:   netip.MustParseAddr("10.0.0.2"),
		sport: uint16(i),
		dport: 80,
		proto: policy.ProtoTCP,
	}
}

// BenchmarkFlowAuditFirstHit is the steady-state per-packet cost for a packet
// that matches a logging rule after its flow has already been audited.
func BenchmarkFlowAuditFirstHit(b *testing.B) {
	now := time.Unix(0, 0)
	a := newFlowAudit(maxAuditedFlows, auditFlowTTL, func() time.Time { return now })
	k := benchAuditKey(1)
	if !a.first(k) {
		b.Fatal("first call must audit a new flow")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if a.first(k) {
			b.Fatal("already-audited flow reported as first")
		}
	}
}

// BenchmarkFlowAuditFirstNewFlow is the per-new-flow cost with the table
// saturated: one record insert, and — because the table is full and nothing has
// expired (the clock is fixed) — evictLocked's full scan of every entry.
func BenchmarkFlowAuditFirstNewFlow(b *testing.B) {
	for _, max := range []int{256, 1024, maxAuditedFlows} {
		b.Run(fmt.Sprintf("max=%d", max), func(b *testing.B) {
			now := time.Unix(0, 0)
			a := newFlowAudit(max, auditFlowTTL, func() time.Time { return now })
			for i := range max {
				a.first(benchAuditKey(i + 1))
			}
			if len(a.seen) != max {
				b.Fatalf("prefill: %d entries, want %d", len(a.seen), max)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; b.Loop(); i++ {
				// Ports below max+1 are already in the table; stay above it.
				a.first(benchAuditKey(max + 1 + i%(65535-max)))
			}
		})
	}
}

// benchAuditWideKey returns a distinct key per i spread over a /16 (different
// source address and port per i), the shape a sweep or a busy NAT produces.
func benchAuditWideKey(i int) flowKey {
	return flowKey{
		src:   netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}),
		dst:   netip.MustParseAddr("10.0.0.2"),
		sport: uint16(i*7 + 1),
		dport: 80,
		proto: policy.ProtoTCP,
	}
}

// BenchmarkFlowAuditHitCardinality measures the steady-state gate on a
// saturated table whose *hot* keys are few (one flow, cache-resident) versus
// many (every lookup a different entry). High cardinality is what makes the
// per-packet lookup cost depend on the table rather than on the map header.
func BenchmarkFlowAuditHitCardinality(b *testing.B) {
	for _, hot := range []int{1, 1024, maxAuditedFlows} {
		b.Run(fmt.Sprintf("hot-keys=%d", hot), func(b *testing.B) {
			now := time.Unix(0, 0)
			a := newFlowAudit(maxAuditedFlows, auditFlowTTL, func() time.Time { return now })
			for i := range maxAuditedFlows {
				a.first(benchAuditWideKey(i))
			}
			if len(a.seen) != maxAuditedFlows {
				b.Fatalf("prefill: %d entries, want %d", len(a.seen), maxAuditedFlows)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; b.Loop(); i++ {
				if a.first(benchAuditWideKey(i % hot)) {
					b.Fatal("prefilled flow reported as first")
				}
			}
		})
	}
}

// BenchmarkFlowAuditConcurrent runs the saturated new-flow path from N
// goroutines, which is the shape the daemon has: two socket goroutines share the
// table, and both take flowAudit.mu. It is not pinned to one CPU (these benches
// are run outside the pinned harness) and GOMAXPROCS is set to N so the report
// is per-CPU contention, not scheduler oversubscription.
func BenchmarkFlowAuditConcurrent(b *testing.B) {
	for _, goroutines := range []int{1, 2, 4} {
		b.Run(fmt.Sprintf("goroutines=%d", goroutines), func(b *testing.B) {
			prev := runtime.GOMAXPROCS(goroutines)
			defer runtime.GOMAXPROCS(prev)
			b.SetParallelism(1)

			now := time.Unix(0, 0)
			a := newFlowAudit(maxAuditedFlows, auditFlowTTL, func() time.Time { return now })
			for i := range maxAuditedFlows {
				a.first(benchAuditWideKey(i))
			}
			var seq atomic.Int64
			base := int64(maxAuditedFlows)
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					// Every call is a new flow: the table stays saturated, so
					// each one scans it under the lock.
					a.first(benchAuditWideKey(int(base + seq.Add(1))))
				}
			})
		})
	}
}

// BenchmarkFlowAuditMixedLoad amortizes the eviction over the packet mix the
// gate actually sees: `hitsPerNew` calls on already-audited flows, then one new
// flow. With a saturated table the new flow scans max entries under the lock, so
// the per-call cost is the hit cost plus that scan divided by the mix.
func BenchmarkFlowAuditMixedLoad(b *testing.B) {
	for _, hitsPerNew := range []int{1, 10, 100} {
		b.Run(fmt.Sprintf("hits-per-new=%d", hitsPerNew), func(b *testing.B) {
			now := time.Unix(0, 0)
			a := newFlowAudit(maxAuditedFlows, auditFlowTTL, func() time.Time { return now })
			for i := range maxAuditedFlows {
				a.first(benchAuditWideKey(i))
			}
			hot := benchAuditWideKey(0)
			var seq atomic.Int64
			var hits, news int64
			base := int64(maxAuditedFlows)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; b.Loop(); i++ {
				if i%hitsPerNew == hitsPerNew-1 {
					// A saturated table evicts an arbitrary entry when the
					// clock is fixed (equal timestamps), which may be the hot
					// one; the call is the same shape either way.
					a.first(benchAuditWideKey(int(base + seq.Add(1))))
					news++
					continue
				}
				if !a.first(hot) {
					hits++
				}
			}
			// Reported so the mix is verifiable, not assumed.
			b.ReportMetric(float64(hits)/float64(hits+news), "hit-ratio")
		})
	}
}
