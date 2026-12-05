package app

import (
	"net/netip"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
)

func TestFlowKeyOfNormalizesDirection(t *testing.T) {
	a := policy.Packet{
		Protocol: policy.ProtoTCP,
		Src:      netip.MustParseAddr("10.0.0.5"), SrcPort: 40000,
		Dst: netip.MustParseAddr("10.0.0.2"), DstPort: 80,
	}
	b := a
	b.Src, b.Dst = a.Dst, a.Src
	b.SrcPort, b.DstPort = a.DstPort, a.SrcPort
	if flowKeyOf(a) != flowKeyOf(b) {
		t.Errorf("both directions must map to one key: %+v vs %+v", flowKeyOf(a), flowKeyOf(b))
	}
	other := a
	other.DstPort = 443
	if flowKeyOf(a) == flowKeyOf(other) {
		t.Error("different ports must not share a key")
	}
}

func TestFlowAuditOncePerFlow(t *testing.T) {
	now := time.Unix(0, 0)
	a := newFlowAudit(4, time.Minute, func() time.Time { return now })
	k := flowKey{proto: policy.ProtoTCP, sport: 1, dport: 2}

	if !a.first(k) {
		t.Fatal("the first packet of a flow must be audited")
	}
	if a.first(k) {
		t.Error("a repeat packet of the same flow must not be audited again")
	}
	other := k
	other.dport = 3
	if !a.first(other) {
		t.Error("a different flow must be audited")
	}

	now = now.Add(2 * time.Minute) // past the TTL
	if !a.first(k) {
		t.Error("a flow must be audited again once its TTL expired")
	}
}

// TestFlowAuditIsBounded pins the bound: the table never exceeds max and a
// flood of distinct flows cannot grow it without limit.
func TestFlowAuditIsBounded(t *testing.T) {
	const max = 8
	now := time.Unix(0, 0)
	a := newFlowAudit(max, time.Hour, func() time.Time { return now })

	for i := range 100 {
		k := flowKey{proto: policy.ProtoUDP, sport: uint16(i), dport: 53}
		a.first(k) // first() returning false would still be a miss, but the bound is the point
		if got := len(a.seen); got > max {
			t.Fatalf("audit table grew to %d, want <= %d", got, max)
		}
	}
	// Entries age out: after the TTL the table is reclaimable.
	now = now.Add(2 * time.Hour)
	a.first(flowKey{proto: policy.ProtoUDP, sport: 1, dport: 53})
	if got := len(a.seen); got == 0 {
		t.Error("expected the refreshed entry to be present")
	}
}
