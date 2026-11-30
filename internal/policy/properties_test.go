package policy

// ---------------------------------------------------------------------------
// Must not break: the policy decision surface (kind: properties).
//
// The one thing: if the engine's verdict for a packet is wrong -- a packet
// the policy drops gets forwarded, or the reply of a connection the policy
// accepted gets dropped -- the owner stops using it.
//
// This is an explicit-state checker over the project's own functions
// (Compile, Snapshot.Decide, Rule.matches, King.Process/IsAccepted/
// MarkAccepted/Replace, newTupleKey). It enumerates every reachable state
// of a small model (snapshot x accepted-connection set), applies every
// packet in the universe, and checks the six property kinds on every state
// and every transition.
//
//   State         (init)         a King holds one Snapshot plus a set of
//                                accepted 5-tuples; the model state is
//                                (snapshot index, accepted bitmask).
//   Transitions   (actions[])    King.Process(p) for each packet p in the
//                                universe, King.Replace for each snapshot.
//   Preconditions (action.pre)   a rule whose StateMask covers ESTABLISHED
//                                or RELATED may match only when the packet's
//                                connection was already accepted.
//   Postconditions(action.post)  Process returns exactly what Decide returns
//                                on the refreshed packet, and an accepted
//                                verdict is recorded in the accepted set.
//   Invariants    (invariants[]) fail-closed initial state, reply
//                                canonicalization, accepted set survives a
//                                reload, snapshots and packets are never
//                                mutated, and distinct connections never
//                                share an accepted-set key.
//   Liveness      (liveness[])   from any state, a NEW original-direction
//                                packet the policy accepts is recorded.
//
// Level: exhaustive for this model (3 snapshots x 8 accepted-sets = 24
// states, 18 packet transitions each). Assumptions -- not covered: the
// concurrent path (see TestKingConcurrentReplace), the NFQUEUE/kernel
// boundary, and packets outside the universe below.

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"
)

// --- model ------------------------------------------------------------------

type mnbConn struct {
	name  string
	proto Proto
	src   netip.Addr
	dst   netip.Addr
	sport uint16
	dport uint16
}

func (c mnbConn) orig(state State) Packet {
	return Packet{Protocol: c.proto, Src: c.src, Dst: c.dst,
		SrcPort: c.sport, DstPort: c.dport, State: state, Direction: DirOriginal}
}

func (c mnbConn) reply(state State) Packet {
	return Packet{Protocol: c.proto, Src: c.dst, Dst: c.src,
		SrcPort: c.dport, DstPort: c.sport, State: state, Direction: DirReply}
}

func mnbAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

// mnbSnapshots compiles the policies the checker swaps between. They go
// through Compile, so the rules (including StateMask) are the real ones.
var mnbSnapshotYAML = []string{
	// 0: the fail-closed initial policy (an empty, all-DROP snapshot).
	"version: 1\nrules: []\n",
	// 1: stateful filtering: accept the lab flows on NEW, replies on
	// ESTABLISHED/RELATED, everything else dropped.
	`
version: 1
default_action: DROP
rules:
  - id: allow-new
    action: ACCEPT
    protocol: tcp
    src: 10.0.0.0/24
    dst: 10.0.0.2
    dst_port: 8080
    state: [NEW]
  - id: allow-estab
    action: ACCEPT
    protocol: tcp
    state: [ESTABLISHED, RELATED]
  - id: allow-dns
    action: ACCEPT
    protocol: udp
    src: 10.0.0.0/24
    dst_port: 53
    state: [NEW]
  - id: drop-rest
    action: DROP
`,
	// 2: a reload target with a different rule set.
	`
version: 1
default_action: DROP
rules:
  - id: allow-all-tcp
    action: ACCEPT
    protocol: tcp
  - id: drop-rest
    action: DROP
`,
}

var mnbConns = []mnbConn{
	{"c1-tcp-allownew", ProtoTCP, mnbAddr("10.0.0.5"), mnbAddr("10.0.0.2"), 12345, 8080},
	{"c2-tcp-outsidesrc", ProtoTCP, mnbAddr("10.0.1.5"), mnbAddr("10.0.0.2"), 12345, 8080},
	{"c3-udp-allowdns", ProtoUDP, mnbAddr("10.0.0.5"), mnbAddr("10.0.0.2"), 12345, 53},
	{"c4-tcp6", ProtoTCP, mnbAddr("fd00::1"), mnbAddr("fd00::2"), 12345, 8080},
	{"c5-udp6", ProtoUDP, mnbAddr("fd00::5"), mnbAddr("fd00::2"), 12345, 53},
}

// mnbPackets is the per-connection packet universe.
func mnbPackets() []Packet {
	var ps []Packet
	for _, c := range mnbConns {
		ps = append(ps,
			c.orig(StateNew),
			c.reply(StateNew),
			c.orig(StateEstablished),
			c.reply(StateEstablished),
			c.reply(StateRelated),
			c.orig(StateInvalid),
		)
	}
	return ps
}

// --- checker ----------------------------------------------------------------

type mnbChecker struct {
	t      *testing.T
	checks int
	fails  []string
}

func (c *mnbChecker) check(ok bool, format string, args ...any) {
	c.checks++
	if ok {
		return
	}
	msg := fmt.Sprintf(format, args...)
	c.fails = append(c.fails, msg)
	fmt.Printf("FAIL: %s\n", msg)
}

func mnbBuildKing(snaps []*Snapshot, snapIdx, mask int) *King {
	k := NewKing()
	k.Replace(snaps[snapIdx])
	for i, c := range mnbConns {
		if mask&(1<<uint(i)) != 0 {
			k.MarkAccepted(c.orig(StateNew))
		}
	}
	return k
}

func mnbMask(k *King) int {
	mask := 0
	for i, c := range mnbConns {
		if k.IsAccepted(c.orig(StateNew)) {
			mask |= 1 << uint(i)
		}
	}
	return mask
}

// mnbFirstMatch is the specification: the earliest rule in evaluation order
// whose matches() accepts the packet. It uses the project's own matcher.
func mnbFirstMatch(s *Snapshot, p Packet) (Rule, bool) {
	for _, r := range s.Rules() {
		if r.matches(p) {
			return r, true
		}
	}
	return Rule{}, false
}

type mnbState struct{ snap, acc int }

func TestMustNotBreakPolicyProperties(t *testing.T) {
	snaps := make([]*Snapshot, len(mnbSnapshotYAML))
	for i, y := range mnbSnapshotYAML {
		s, err := Compile([]byte(y))
		if err != nil {
			t.Fatalf("Compile(snapshot %d): %v", i, err)
		}
		snaps[i] = s
	}
	packets := mnbPackets()

	// Distinct 5-tuples: the accepted bitmask is only a faithful model of
	// the accepted set if no two connections alias.
	for i := range mnbConns {
		for j := i + 1; j < len(mnbConns); j++ {
			if newTupleKey(mnbConns[i].orig(StateNew)) == newTupleKey(mnbConns[j].orig(StateNew)) {
				t.Fatalf("model unsound: connections %s and %s share a tuple key",
					mnbConns[i].name, mnbConns[j].name)
			}
		}
	}

	c := &mnbChecker{t: t}

	// P4 fail-closed initial state (invariant).
	fresh := NewKing()
	c.check(fresh.Snapshot().DefaultAction() == ActionDrop && fresh.Snapshot().Len() == 0,
		"P4 fail-closed: a fresh King must be an empty all-DROP policy, got default=%v rules=%d",
		fresh.Snapshot().DefaultAction(), fresh.Snapshot().Len())
	for _, p := range packets {
		v := fresh.Snapshot().Decide(p)
		c.check(!v.Matched && v.Action == ActionDrop && v.RuleID == "",
			"P4 fail-closed: fresh King forwarded/claimed a match for %s: %+v", mnbPkt(p), v)
	}

	// P9 tuple-key injectivity (invariant): two distinct connections must
	// never share an accepted-set key, or one connection's accept leaks to
	// the other. The IPv4/IPv6 pairs below pack to identical words unless
	// the key carries an address-family tag (both addresses inside
	// 0.0.0.0/8 and ::/32).
	mk := func(proto Proto, s, d string, sp, dp uint16) Packet {
		return Packet{Protocol: proto, Src: mnbAddr(s), Dst: mnbAddr(d), SrcPort: sp, DstPort: dp}
	}
	keyUniverse := []Packet{
		mnbConns[0].orig(StateNew), mnbConns[1].orig(StateNew), mnbConns[2].orig(StateNew),
		mnbConns[3].orig(StateNew), mnbConns[4].orig(StateNew),
		mk(ProtoTCP, "10.0.0.5", "10.0.0.2", 12345, 80),
		mk(ProtoTCP, "0:0:a00:5:1:2:3:4", "0:0:a00:2:5:6:7:8", 12345, 80),
		mk(ProtoUDP, "0.0.0.0", "255.255.255.255", 68, 67),
		mk(ProtoUDP, "::", "0:0:ffff:ffff:1:2:3:4", 68, 67),
		mk(ProtoUDP, "2001:db8::9", "fd00::2", 9, 53),
		mk(ProtoTCP, "192.168.1.9", "192.168.1.1", 40000, 22),
	}
	for i := range keyUniverse {
		for j := i + 1; j < len(keyUniverse); j++ {
			ki, kj := newTupleKey(keyUniverse[i]), newTupleKey(keyUniverse[j])
			c.check(ki != kj,
				"P9 key-injectivity: %s and %s share the accepted-set key %+v",
				mnbPkt(keyUniverse[i]), mnbPkt(keyUniverse[j]), ki)
		}
	}

	// Exhaustive exploration of the reachable state space.
	visited := map[mnbState]bool{}
	queue := []mnbState{{0, 0}}
	transitions := 0

	for len(queue) > 0 {
		st := queue[0]
		queue = queue[1:]
		if visited[st] {
			continue
		}
		visited[st] = true

		k := mnbBuildKing(snaps, st.snap, st.acc)
		snap := k.Snapshot()
		rulesBefore := snap.Rules()

		// --- postconditions of the stateless decision core, both accepted
		// flags, on every packet (P1 consistency, P2 first-match-wins).
		for _, p := range packets {
			for _, acc := range []bool{false, true} {
				pp := p
				pp.Accepted = acc
				want, ok := mnbFirstMatch(snap, pp)
				v := snap.Decide(pp)

				if ok {
					c.check(v.Matched && v.RuleID == want.ID && v.Action == want.Action,
						"P1 decision-consistency: Decide(%s acc=%v) = %+v, want rule %s action %v",
						mnbPkt(pp), acc, v, want.ID, want.Action)
					// P2 order: the earliest matching rule must be the one
					// Decide returns; a rule that matched before it makes it
					// unreachable, which is the ordering contract.
					if v.Matched {
						for _, earlier := range snap.Rules() {
							if earlier.ID == v.RuleID {
								break
							}
							c.check(!earlier.matches(pp),
								"P2 first-match-wins: Decide(%s acc=%v) returned %s though %s matched earlier",
								mnbPkt(pp), acc, v.RuleID, earlier.ID)
						}
					}
				} else {
					c.check(!v.Matched && v.RuleID == "" && v.Action == snap.DefaultAction(),
						"P1 decision-consistency: Decide(%s acc=%v) = %+v, want unmatched default %v",
						mnbPkt(pp), acc, v, snap.DefaultAction())
				}
			}
		}

		// --- invariants of the state itself.
		// P6 reply canonicalization: a connection and its reply map to the
		// same accepted key.
		for _, cn := range mnbConns {
			c.check(k.IsAccepted(cn.reply(StateEstablished)) == k.IsAccepted(cn.orig(StateNew)),
				"P6 reply-canonicalization: accepted(reply) != accepted(original) for %s in state %+v",
				cn.name, st)
		}
		// P8 immutability: the snapshot's rules are unchanged by the checks.
		c.check(reflect.DeepEqual(rulesBefore, snap.Rules()),
			"P8 immutability: snapshot rules changed while checking state %+v", st)

		// --- transitions: Process each packet from this state.
		for _, p := range packets {
			transitions++
			k2 := mnbBuildKing(snaps, st.snap, st.acc)
			before := p
			acceptedBefore := p.State != StateNone && p.State != StateInvalid && k2.IsAccepted(p)
			want := p
			want.Accepted = acceptedBefore

			v := k2.Process(p)
			next := mnbState{st.snap, mnbMask(k2)}

			// P3 postcondition: Process is Decide on the refreshed packet,
			// and an accepted verdict is recorded.
			c.check(v == k2.Snapshot().Decide(want),
				"P3 process-vs-decide: Process(%s) = %+v, Decide(refreshed) = %+v",
				mnbPkt(p), v, k2.Snapshot().Decide(want))
			c.check(!v.Accepted || k2.IsAccepted(p),
				"P3 accepted-recorded: Process(%s) returned Accepted but the connection is not in the accepted set",
				mnbPkt(p))
			c.check(!v.Accepted || (v.Matched && v.Action == ActionAccept &&
				p.State == StateNew && p.Direction == DirOriginal),
				"P3 accepted-shape: Process(%s) = %+v, an accepted verdict must be a matched NEW original ACCEPT",
				mnbPkt(p), v)

			// P5 precondition: a stateful rule for ESTABLISHED/RELATED may
			// match only an accepted connection -- the five-tuple alone is
			// never proof that the connection is real.
			if (p.State == StateEstablished || p.State == StateRelated) && !acceptedBefore && v.Matched {
				for _, r := range k2.Snapshot().Rules() {
					if r.ID == v.RuleID && r.StateMask&(1<<uint(p.State)) != 0 {
						c.check(false,
							"P5 no-five-tuple-only-proof: %s matched stateful rule %s without the connection being accepted (state %+v)",
							mnbPkt(p), r.ID, st)
					}
				}
			}

			// L1 liveness: a NEW original packet the policy accepts is
			// recorded, so its reply can pass later.
			if v.Action == ActionAccept && v.Matched && p.State == StateNew && p.Direction == DirOriginal {
				c.check(k2.IsAccepted(p),
					"L1 accept-recorded: accepted NEW original %s was not recorded (state %+v)", mnbPkt(p), st)
			}

			// P8 immutability: Process must not mutate the packet.
			c.check(p == before, "P8 immutability: Process mutated its packet: %+v -> %+v", before, p)

			if !visited[next] {
				queue = append(queue, next)
			}
		}

		// --- transitions: reload to each snapshot.
		for j := range snaps {
			transitions++
			k2 := mnbBuildKing(snaps, st.snap, st.acc)
			acceptedBefore := mnbMask(k2)
			k2.Replace(snaps[j])
			next := mnbState{j, mnbMask(k2)}
			c.check(mnbMask(k2) == acceptedBefore,
				"P7 reload-keeps-accepted: Replace(snapshot %d) changed the accepted set %d->%d from state %+v",
				j, acceptedBefore, mnbMask(k2), st)
			if !visited[next] {
				queue = append(queue, next)
			}
		}
	}

	if len(c.fails) > 0 {
		t.Errorf("must-not-break properties: %d violation(s) over %d states, %d transitions, %d checks",
			len(c.fails), len(visited), transitions, c.checks)
		return
	}
	fmt.Printf("PASS: must-not-break policy properties (exhaustive): %d states, %d transitions, %d checks, 0 violations\n",
		len(visited), transitions, c.checks)
}

// mnbPkt renders a packet compactly for failure messages.
func mnbPkt(p Packet) string {
	return fmt.Sprintf("%s %s:%d->%s:%d state=%s dir=%s acc=%v",
		p.Protocol, p.Src, p.SrcPort, p.Dst, p.DstPort, p.State, p.Direction, p.Accepted)
}
