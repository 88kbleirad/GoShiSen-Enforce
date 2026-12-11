package app

import (
	"fmt"
	"net/netip"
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
