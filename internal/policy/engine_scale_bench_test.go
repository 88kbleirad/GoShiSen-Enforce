package policy

import (
	"fmt"
	"testing"
)

// Rule-count scaling, rule position and stateless/stateful comparison.
//
// The pre-existing benchmarks cover one small policy, a 200-rule worst case
// (BenchmarkDecideLargePolicy) and the no-match default. These add the
// dimensions the Phase 3 measurement plan needs: sizes 1/10/100/1000, the
// first/last/no-match/drop paths at each size, and the cost of an ESTABLISHED
// reply as a function of where the ESTABLISHED rule sits in the list.

// scaleSnapshot builds a stateless policy of `size` per-service ACCEPT rules
// on consecutive destination ports starting at 1024, plus one DROP rule on
// port 9000 (never reached by the ports the ACCEPT rules cover, so it is the
// tail of the walk), and a default DROP.
//
// Ports select the rule the packet must walk to, which is what makes rule
// position measurable: 1024 is the first rule, 1024+size-1 the last one,
// 9000 the tail DROP rule, and any other port matches nothing.
func scaleSnapshot(size int) *Snapshot {
	rules := make([]Rule, 0, size+1)
	for i := range size {
		port := uint16(1024 + i)
		rules = append(rules, Rule{
			ID: fmt.Sprintf("allow-%d", i), Action: ActionAccept, Protocol: ProtoTCP,
			DstPort: PortRange{Lo: port, Hi: port}, HasDstPort: true,
		})
	}
	rules = append(rules, Rule{
		ID: "drop-admin", Action: ActionDrop, Protocol: ProtoTCP,
		DstPort: PortRange{Lo: 9000, Hi: 9000}, HasDstPort: true,
	})
	return NewSnapshot(ActionDrop, rules)
}

func BenchmarkDecideRuleScale(b *testing.B) {
	for _, size := range []int{1, 10, 100, 1000} {
		s := scaleSnapshot(size)
		cases := []struct {
			name  string
			dport uint16
			want  Action
		}{
			{"first", 1024, ActionAccept},
			{"last", uint16(1024 + size - 1), ActionAccept},
			{"drop", 9000, ActionDrop},
			{"no-match", 65000, ActionDrop},
		}
		for _, c := range cases {
			p := benchTCPPacket("10.0.0.1", "10.0.0.2", 12345, c.dport, StateNew, DirOriginal)
			b.Run(fmt.Sprintf("rules=%d/%s", size, c.name), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if v := s.Decide(p); v.Action != c.want {
						b.Fatalf("verdict = %v, want %v", v.Action, c.want)
					}
				}
			})
		}
	}
}

// statefulScaleSnapshot puts the two stateful rules of a typical policy at the
// end of a `size`-rule list (the worst case for every established packet) when
// establishedLast is true, and at the front (the shape the other benchmarks
// use) when it is false.
func statefulScaleSnapshot(size int, establishedLast bool) *Snapshot {
	tail := []Rule{
		{ID: "drop-invalid", Action: ActionDrop, StateMask: maskOf(StateInvalid)},
		{ID: "allow-established", Action: ActionAccept, StateMask: maskOf(StateEstablished, StateRelated)},
	}
	rules := make([]Rule, 0, size+len(tail))
	if !establishedLast {
		rules = append(rules, tail...)
	}
	for i := range size {
		port := uint16(1024 + i)
		rules = append(rules, Rule{
			ID: fmt.Sprintf("allow-%d", i), Action: ActionAccept, Protocol: ProtoTCP,
			DstPort: PortRange{Lo: port, Hi: port}, HasDstPort: true,
			StateMask: maskOf(StateNew),
		})
	}
	if establishedLast {
		rules = append(rules, tail...)
	}
	return NewSnapshot(ActionDrop, rules)
}

// BenchmarkDecideEstablishedRulePosition measures an ESTABLISHED reply (the
// per-packet path for the bulk of a long-lived flow) with the ESTABLISHED rule
// first versus last in a 1000-rule policy. The reply is matched by a stateful
// rule, so its position in the list decides how many rules are walked for
// every packet of every established connection.
func BenchmarkDecideEstablishedRulePosition(b *testing.B) {
	for _, c := range []struct {
		name            string
		establishedLast bool
	}{
		{"established-first", false},
		{"established-last", true},
	} {
		s := statefulScaleSnapshot(1000, c.establishedLast)
		p := benchTCPPacket("10.0.0.2", "10.0.0.1", 1024, 12345, StateEstablished, DirReply)
		p.Accepted = true
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if v := s.Decide(p); v.Action != ActionAccept || v.RuleID != "allow-established" {
					b.Fatalf("verdict = %+v, want allow-established accept", v)
				}
			}
		})
	}
}

// BenchmarkDecideStatefulVsStateless isolates the cost of the state matcher:
// the same 1000-rule list with and without StateMask on the matching rule,
// evaluated for a NEW packet that matches the last rule.
func BenchmarkDecideStatefulVsStateless(b *testing.B) {
	build := func(stateful bool) *Snapshot {
		rules := make([]Rule, 0, 1000)
		for i := range 1000 {
			port := uint16(1024 + i)
			r := Rule{
				ID: fmt.Sprintf("allow-%d", i), Action: ActionAccept, Protocol: ProtoTCP,
				DstPort: PortRange{Lo: port, Hi: port}, HasDstPort: true,
			}
			if stateful {
				r.StateMask = maskOf(StateNew)
			}
			rules = append(rules, r)
		}
		return NewSnapshot(ActionDrop, rules)
	}
	for _, c := range []struct {
		name     string
		stateful bool
	}{{"stateful", true}, {"stateless", false}} {
		s := build(c.stateful)
		p := benchTCPPacket("10.0.0.1", "10.0.0.2", 12345, 2023, StateNew, DirOriginal)
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if v := s.Decide(p); v.Action != ActionAccept {
					b.Fatalf("verdict = %v, want accept", v.Action)
				}
			}
		})
	}
}
