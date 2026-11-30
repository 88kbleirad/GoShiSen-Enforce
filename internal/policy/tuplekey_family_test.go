package policy

// The accepted-set key must never alias across address families. The fix tags
// ppm bit 63 for every non-IPv4 source, which makes the collision
// unobservable; these tests therefore pin the mechanism and the packing
// arithmetic, not one hand-picked pair:
//
//   - TestTupleKeyFamilyDisjoint: the canonical IPv4/IPv6 pair packs identical
//     address words and differs only in bit 63; a sweep over the lead/mid
//     bytes of both endpoints and the free tails finds no alias and shows
//     exactly which candidates pack to the IPv4 words.
//   - TestTupleKeyProtocolStaysBelowTheFamilyTag: the protocol is shifted into
//     bit 32 and up, so every valid Proto value must stay below 1<<31 (the
//     family tag's bit). ProtoAny/TCP/UDP are 0/1/2; a new constant above the
//     bound must fail here instead of silently re-opening the alias.

import (
	"net/netip"
	"testing"
)

// famPkt4 / famPkt6 build packets from raw address bytes, so the address
// family is exactly the one the constructor implies: AddrFrom4 is IPv4,
// AddrFrom16 is IPv6 (no text parsing involved).
func famPkt4(proto Proto, src, dst [4]byte, sport, dport uint16) Packet {
	return Packet{Protocol: proto, Src: netip.AddrFrom4(src), Dst: netip.AddrFrom4(dst),
		SrcPort: sport, DstPort: dport}
}

func famPkt6(proto Proto, leadS, midS, leadD, midD [4]byte, tailS, tailD uint64, sport, dport uint16) Packet {
	var s, d [16]byte
	copy(s[0:4], leadS[:])
	copy(s[4:8], midS[:])
	copy(d[0:4], leadD[:])
	copy(d[4:8], midD[:])
	for i := range 8 {
		s[8+i] = byte(tailS >> (56 - 8*i))
		d[8+i] = byte(tailD >> (56 - 8*i))
	}
	return Packet{Protocol: proto, Src: netip.AddrFrom16(s), Dst: netip.AddrFrom16(d),
		SrcPort: sport, DstPort: dport}
}

// famBit is the address-family tag in the key's ppm word.
const famBit = uint64(1) << 63

func TestTupleKeyFamilyDisjoint(t *testing.T) {
	v4src := [4]byte{10, 0, 0, 5}
	v4dst := [4]byte{10, 0, 0, 2}
	zero := [4]byte{}

	v4 := newTupleKey(famPkt4(ProtoTCP, v4src, v4dst, 12345, 8080))
	canon := newTupleKey(famPkt6(ProtoTCP, zero, v4src, zero, v4dst, 0, 0, 12345, 8080))

	// The colliding pair packs the same address words; only the tag separates
	// it. This is the regression itself.
	if canon.lo != v4.lo || canon.hi != v4.hi {
		t.Fatalf("expected identical address words, got lo %#x/%#x hi %#x/%#x",
			v4.lo, canon.lo, v4.hi, canon.hi)
	}
	if v4.ppm&famBit != 0 {
		t.Errorf("IPv4 key carries the family tag: ppm=%#x", v4.ppm)
	}
	if canon.ppm&famBit == 0 {
		t.Errorf("IPv6 key lacks the family tag: ppm=%#x", canon.ppm)
	}
	if v4 == canon {
		t.Errorf("IPv4 and IPv6 packets share the accepted-set key %+v", v4)
	}

	// Sweep both endpoints. Only leadS==0 && midS==v4src && leadD==0 &&
	// midD==v4dst can pack to the IPv4 words (both addresses inside ::/32 with
	// bytes 4..7 equal to the IPv4 addresses); none of them may alias.
	leads := [][4]byte{zero, {0, 0, 0, 1}, {255, 255, 255, 255}, {0, 1, 0, 0}}
	mids := [][4]byte{v4src, {10, 0, 0, 6}, {0, 0, 0, 0}, {255, 255, 255, 255}}
	dmids := [][4]byte{v4dst, {10, 0, 0, 3}, {0, 0, 0, 0}}
	tails := []uint64{0, 1, 0xffffffffffffffff, 0xdeadbeefcafebabe}

	packed, aliased := 0, 0
	for _, ls := range leads {
		for _, ms := range mids {
			for _, ld := range leads {
				for _, md := range dmids {
					for _, ts := range tails {
						for _, td := range tails {
							k := newTupleKey(famPkt6(ProtoTCP, ls, ms, ld, md, ts, td, 12345, 8080))
							if k.lo == v4.lo && k.hi == v4.hi {
								packed++
								if k.ppm&famBit == 0 {
									t.Errorf("candidate packs to the IPv4 words without the tag: leadS=%v midS=%v leadD=%v midD=%v",
										ls, ms, ld, md)
								}
							}
							if k == v4 {
								aliased++
								if aliased <= 3 {
									t.Errorf("alias: leadS=%v midS=%v leadD=%v midD=%v tails=%x/%x",
										ls, ms, ld, md, ts, td)
								}
							}
						}
					}
				}
			}
		}
	}
	if packed == 0 {
		t.Fatalf("sweep is vacuous: no candidate packed to the IPv4 address words")
	}
	if aliased != 0 {
		t.Errorf("%d of the %d candidates that pack to the IPv4 words alias the connection", aliased, packed)
	}
	t.Logf("sweep: %d candidate(s) pack to the IPv4 address words, %d alias", packed, aliased)
}

func TestTupleKeyProtocolStaysBelowTheFamilyTag(t *testing.T) {
	// The complete Proto domain: the rule compiler (ParseProto) and the packet
	// parser's mapping (internal/packet/parser.go) yield only these values.
	domain := []Proto{ProtoAny, ProtoTCP, ProtoUDP}

	// protocolMax is the largest Proto value whose shift into ppm still stops
	// below bit 63. 1<<31 shifted by 32 is exactly the family tag.
	const protocolMax = uint64(1) << 31

	src := [4]byte{10, 0, 0, 5}
	dst := [4]byte{10, 0, 0, 2}
	for _, pr := range domain {
		if uint64(pr) >= protocolMax {
			t.Errorf("Proto %d would set bit 63 (the family tag) in ppm", int(pr))
			continue
		}
		k := newTupleKey(famPkt4(pr, src, dst, 0, 0))
		if want := uint64(pr) << 32; k.ppm != want {
			t.Errorf("Proto %d: ppm = %#x, want %#x (the protocol must occupy bits 32+ only)",
				int(pr), k.ppm, want)
		}
		if k.ppm&famBit != 0 {
			t.Errorf("Proto %d: bit 63 set on an IPv4 packet", int(pr))
		}
	}

	// Both ports fit in bits 0..31 and never reach the protocol's range.
	k := newTupleKey(famPkt4(ProtoUDP, src, dst, 0xffff, 0xffff))
	if want := uint64(ProtoUDP)<<32 | 0xffff<<16 | 0xffff; k.ppm != want {
		t.Errorf("max ports: ppm = %#x, want %#x", k.ppm, want)
	}
}
