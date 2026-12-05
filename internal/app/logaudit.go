package app

import (
	"net/netip"
	"sync"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
)

// Bounds for the `log: true` audit line. A rule that sets log: true is
// audited once per flow (5-tuple, both directions), NOT once per packet: a
// packet flood would otherwise force one log line per packet, and on OpenWrt
// those lines go to logd's in-RAM ring buffer, evicting everything else.
// With these bounds the sustained audit rate per rule is at most
// maxAuditedFlows/auditFlowTTL (~13.7 lines/s) and memory is capped.
const (
	maxAuditedFlows = 4096
	auditFlowTTL    = 5 * time.Minute
)

// flowKey identifies a connection for the once-only audit. The endpoints are
// normalized so both halves of a connection produce one key.
type flowKey struct {
	src, dst     netip.Addr
	sport, dport uint16
	proto        policy.Proto
}

// flowKeyOf builds the normalized key for a packet.
func flowKeyOf(p policy.Packet) flowKey {
	k := flowKey{src: p.Src, sport: p.SrcPort, dst: p.Dst, dport: p.DstPort, proto: p.Protocol}
	if k.dst.Compare(k.src) < 0 || (k.dst == k.src && k.dport < k.sport) {
		k.src, k.dst = k.dst, k.src
		k.sport, k.dport = k.dport, k.sport
	}
	return k
}

// flowAudit remembers which flows have already been audited. The table is
// bounded: when it is full it drops entries older than ttl, and if none have
// expired it evicts the oldest, so neither memory nor the log rate can be
// driven by the packet rate.
type flowAudit struct {
	mu   sync.Mutex
	seen map[flowKey]time.Time
	now  func() time.Time
	max  int
	ttl  time.Duration
}

func newFlowAudit(max int, ttl time.Duration, now func() time.Time) *flowAudit {
	if now == nil {
		now = time.Now
	}
	return &flowAudit{seen: make(map[flowKey]time.Time), now: now, max: max, ttl: ttl}
}

// first reports whether k has not been audited within the TTL, and records it.
// It is safe for concurrent use (the decider runs on both socket goroutines).
func (a *flowAudit) first(k flowKey) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if t, ok := a.seen[k]; ok && now.Sub(t) <= a.ttl {
		return false
	}
	if len(a.seen) >= a.max {
		a.evictLocked(now)
	}
	a.seen[k] = now
	return true
}

// evictLocked frees room: expired entries first, then the oldest.
func (a *flowAudit) evictLocked(now time.Time) {
	var (
		oldestKey flowKey
		oldest    time.Time
		found     bool
	)
	for k, t := range a.seen {
		if now.Sub(t) > a.ttl {
			delete(a.seen, k)
			continue
		}
		if !found || t.Before(oldest) {
			oldestKey, oldest, found = k, t, true
		}
	}
	if len(a.seen) >= a.max && found {
		delete(a.seen, oldestKey)
	}
}
