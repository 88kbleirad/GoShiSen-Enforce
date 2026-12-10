package packet

import (
	"context"
	"encoding/binary"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// TestEvaluateVerdicts exercises the backend's packet-decision logic
// without a kernel socket: it feeds synthetic NFQUEUE messages through
// evaluate and checks that every packet yields a verdict.
func TestEvaluateVerdicts(t *testing.T) {
	tcpOK := buildIPv4(0, 6, "10.0.0.1", "10.0.0.2", 0, 0, 5, tcp4(12345, 80, 0x02))
	udpOK := buildIPv4(0, 17, "10.0.0.1", "10.0.0.2", 0, 0, 5, udp4(12345, 53))
	garbage := []byte{0x45, 0x00}

	synth := func(id uint32, payload []byte) []byte {
		var data []byte
		hdr := make([]byte, 8)
		binary.BigEndian.PutUint32(hdr[0:], id)
		data = append(data, attr(nfqaPacketHdr, hdr)...)
		data = append(data, attr(nfqaPayload, payload)...)
		return data
	}

	cases := []struct {
		name    string
		payload []byte
		decide  func(policy.Packet) policy.Verdict
		want    int // nfAccept or nfDrop
	}{
		{
			name:    "accept tcp",
			payload: synth(1, tcpOK),
			decide:  func(policy.Packet) policy.Verdict { return policy.Verdict{Action: policy.ActionAccept} },
			want:    nfAccept,
		},
		{
			name:    "drop tcp",
			payload: synth(2, tcpOK),
			decide:  func(policy.Packet) policy.Verdict { return policy.Verdict{Action: policy.ActionDrop} },
			want:    nfDrop,
		},
		{
			name:    "udp",
			payload: synth(3, udpOK),
			decide:  func(policy.Packet) policy.Verdict { return policy.Verdict{Action: policy.ActionAccept} },
			want:    nfAccept,
		},
		{
			name:    "parse error drops",
			payload: synth(4, garbage),
			decide:  func(policy.Packet) policy.Verdict { return policy.Verdict{Action: policy.ActionAccept} },
			want:    nfDrop,
		},
		{
			name:    "no decider drops",
			payload: synth(5, tcpOK),
			want:    nfDrop,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &Backend{}
			b.decide = tc.decide
			id, v := b.evaluate(tc.payload)
			if v != tc.want {
				t.Errorf("verdict = %d, want %d", v, tc.want)
			}
			if id == 0 {
				t.Error("packet id not parsed")
			}
			if tc.name == "parse error drops" && b.Stats.ParseErrors.Load() != 1 {
				t.Error("ParseErrors not incremented")
			}
		})
	}
}

// TestEvaluatePanicSafety verifies the panic recovery: a misbehaving
// decider must never leave a packet without a DROP verdict.
func TestEvaluatePanicSafety(t *testing.T) {
	pkt := buildIPv4(0, 6, "10.0.0.1", "10.0.0.2", 0, 0, 5, tcp4(1, 2, 0))
	payload := append(attr(nfqaPacketHdr, []byte{0, 0, 0, 9}), attr(nfqaPayload, pkt)...)
	b := &Backend{}
	b.decide = func(policy.Packet) policy.Verdict { panic("boom") }
	id, v := b.evaluate(payload)
	if v != nfDrop {
		t.Errorf("verdict = %d, want drop on panic", v)
	}
	if id != 9 {
		t.Errorf("packet id = %d, want 9 (the verdicted packet, not 0)", id)
	}
	if b.Stats.Panics.Load() != 1 {
		t.Error("Panics not incremented")
	}
}

// synthCTAttr builds a fake NFQA_CT payload containing an original tuple
// with a TCP protoinfo state.
func synthCTAttr(tcpState int) []byte {
	state := attr(ctaProtoInfoTCPState, []byte{byte(tcpState)})
	tcpInfo := attr(ctaProtoInfoTCP, state)
	return attr(ctaProtoInfo, tcpInfo)
}

func TestApplyCTInfo(t *testing.T) {
	tcp := tcp4(1, 2, 0)
	base := buildIPv4(0, 6, "10.0.0.1", "10.0.0.2", 0, 0, 5, tcp)
	ctAttr := synthCTAttr(5) // TCP_CONNTRACK_ESTABLISHED

	cases := []struct {
		name         string
		ctInfo       byte
		present      bool
		ctAttr       []byte
		wantState    policy.State
		wantDir      policy.Direction
		wantTCPState int
	}{
		{"no ct attrs", 0, false, nil, policy.StateInvalid, policy.DirOriginal, -1},
		{"new original", ipCTNew, true, ctAttr, policy.StateNew, policy.DirOriginal, 5},
		{"established original", ipCTEstablished, true, ctAttr, policy.StateEstablished, policy.DirOriginal, 5},
		{"established reply", ipCTEstablished + ipCTIsReply, true, ctAttr, policy.StateEstablished, policy.DirReply, 5},
		{"related reply", ipCTRelated + ipCTIsReply, true, ctAttr, policy.StateRelated, policy.DirReply, 5},
		{"new reply", ipCTNew + ipCTIsReply, true, ctAttr, policy.StateNew, policy.DirReply, 5},
		{"no tcp protoinfo", ipCTEstablished, true, nil, policy.StateEstablished, policy.DirOriginal, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := policy.Packet{}
			applyCTInfo(&p, tc.ctInfo, tc.present, tc.ctAttr)
			if p.State != tc.wantState {
				t.Errorf("state = %v, want %v", p.State, tc.wantState)
			}
			if p.Direction != tc.wantDir {
				t.Errorf("direction = %v, want %v", p.Direction, tc.wantDir)
			}
			if p.TCPState != tc.wantTCPState {
				t.Errorf("tcp state = %d, want %d", p.TCPState, tc.wantTCPState)
			}
		})
	}

	// End-to-end: a packet with CT_INFO=ESTABLISHED|REPLY must reach the
	// decider with state/direction set.
	b := &Backend{}
	var got policy.Packet
	b.decide = func(p policy.Packet) policy.Verdict {
		got = p
		return policy.Verdict{Action: policy.ActionAccept}
	}
	hdr := attr(nfqaPacketHdr, []byte{0, 0, 0, 7})
	// NFQA_CT_INFO is a __be32 (ctnetlink_glue_build uses
	// nla_put_be32(..., htonl(ctinfo))), not a single byte.
	ctInfo := make([]byte, 4)
	binary.BigEndian.PutUint32(ctInfo, uint32(ipCTEstablished+ipCTIsReply))
	payload := append(append(hdr, attr(nfqaPayload, base)...), attr(nfqaCTInfo, ctInfo)...)
	id, v := b.evaluate(payload)
	if v != nfAccept {
		t.Fatalf("verdict = %d, want accept", v)
	}
	if id != 7 {
		t.Errorf("packet id = %d, want 7", id)
	}
	if got.State != policy.StateEstablished || got.Direction != policy.DirReply {
		t.Errorf("decider saw %+v, want established/reply", got)
	}
	_ = base
}

// TestFailClosedNeverRequestsFailOpen pins the fail-closed invariant:
// the backend must never set NFQA_CFG_F_FAIL_OPEN in its config flags.
// If it did, the kernel would ACCEPT packets the daemon never decided
// (queue full / unicast failure) — a bypass.
func TestFailClosedNeverRequestsFailOpen(t *testing.T) {
	flags, _ := ctConfigFlags()
	if flags&nfqaCfgFFailOpen != 0 {
		t.Fatalf("config flags request FAIL_OPEN (flags=%#x): queue overflow would bypass the firewall", flags)
	}
}

// TestHandlePacketKernelFraming verifies packetAttrs strips the 4-byte
// nfgenmsg prefix before attribute parsing, as the kernel frames packet
// messages (nlmsghdr + nfgenmsg + attributes). Without this, the parser
// reads the nfgenmsg as garbage attribute headers and drops every packet.
func TestHandlePacketKernelFraming(t *testing.T) {
	tcpOK := buildIPv4(0, 6, "10.0.0.1", "10.0.0.2", 0, 0, 5, tcp4(12345, 80, 0x02))
	// Kernel layout: nfgenmsg(4) + NFQA_PACKET_HDR + NFQA_PAYLOAD.
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr[0:], 42)
	var attrStream []byte
	attrStream = append(attrStream, attr(nfqaPacketHdr, hdr)...)
	attrStream = append(attrStream, attr(nfqaPayload, tcpOK)...)
	// Full kernel message Data (after nlmsghdr): nfgenmsg + attrs.
	kernelData := append([]byte{2, 0, 0, 0}, attrStream...)

	b := &Backend{}
	b.decide = func(policy.Packet) policy.Verdict { return policy.Verdict{Action: policy.ActionAccept} }
	id, v := b.evaluate(packetAttrs(kernelData))
	if v != nfAccept {
		t.Errorf("verdict = %d, want accept", v)
	}
	if id != 42 {
		t.Errorf("packet id = %d, want 42", id)
	}
	if b.Stats.ParseErrors.Load() != 0 {
		t.Errorf("ParseErrors = %d, want 0", b.Stats.ParseErrors.Load())
	}
}

// TestCTInfoWireEncoding pins the NFQA_CT_INFO wire format: a __be32
// (ctnetlink_glue_build writes nla_put_be32(..., htonl(ctinfo))).
// Parsing it as a single byte yields 0 for valid ctinfo values, which
// caused every packet to be classified INVALID.
func TestCTInfoWireEncoding(t *testing.T) {
	tcpOK := buildIPv4(0, 6, "10.0.0.1", "10.0.0.2", 0, 0, 5, tcp4(12345, 80, 0x02))
	cases := []struct {
		name      string
		ctinfo    uint32
		wantState policy.State
		wantDir   policy.Direction
	}{
		{"new original", ipCTNew, policy.StateNew, policy.DirOriginal},
		{"established original", ipCTEstablished, policy.StateEstablished, policy.DirOriginal},
		{"established reply", ipCTEstablished + ipCTIsReply, policy.StateEstablished, policy.DirReply},
		{"related reply", ipCTRelated + ipCTIsReply, policy.StateRelated, policy.DirReply},
		{"new reply", ipCTNew + ipCTIsReply, policy.StateNew, policy.DirReply},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctInfo := make([]byte, 4)
			binary.BigEndian.PutUint32(ctInfo, tc.ctinfo)
			b := &Backend{}
			var got policy.Packet
			b.decide = func(p policy.Packet) policy.Verdict {
				got = p
				return policy.Verdict{Action: policy.ActionAccept}
			}
			hdr := attr(nfqaPacketHdr, []byte{0, 0, 0, 1})
			payload := append(append(hdr, attr(nfqaPayload, tcpOK)...), attr(nfqaCTInfo, ctInfo)...)
			if _, v := b.evaluate(payload); v != nfAccept {
				t.Fatalf("verdict = %d, want accept", v)
			}
			if got.State != tc.wantState {
				t.Errorf("state = %v, want %v", got.State, tc.wantState)
			}
			if got.Direction != tc.wantDir {
				t.Errorf("direction = %v, want %v", got.Direction, tc.wantDir)
			}
		})
	}

	// Untracked: no NFQA_CT_INFO attribute -> INVALID (fail-closed).
	t.Run("untracked", func(t *testing.T) {
		b := &Backend{}
		var got policy.Packet
		b.decide = func(p policy.Packet) policy.Verdict {
			got = p
			return policy.Verdict{Action: policy.ActionAccept}
		}
		hdr := attr(nfqaPacketHdr, []byte{0, 0, 0, 1})
		payload := append(hdr, attr(nfqaPayload, tcpOK)...)
		if _, v := b.evaluate(payload); v != nfAccept {
			t.Fatalf("verdict = %d, want accept", v)
		}
		if got.State != policy.StateInvalid {
			t.Errorf("state = %v, want INVALID", got.State)
		}
	})
}

// TestParseAttrsTruncatedNoPanic verifies a malformed trailing attribute
// (aligned length beyond the buffer) is skipped without panicking. This
// previously crashed the daemon with "slice bounds out of range".
func TestParseAttrsTruncatedNoPanic(t *testing.T) {
	// A valid 12-byte attr followed by a truncated attr whose header
	// declares length 72 (payload extends past the buffer).
	stream := attr(nfqaPacketHdr, make([]byte, 8))
	stream = append(stream, 72, 0, 0, 0) // len=72, type=0
	count := 0
	parseAttrs(stream, func(typ uint16, p []byte) bool {
		count++
		return true
	})
	if count != 1 {
		t.Errorf("parsed %d attrs, want 1 (trailing truncated attr skipped)", count)
	}
}

// TestBackendErrorObserver pins that parse failures invoke the optional
// error observer, so the daemon can expose them as metrics.
func TestBackendErrorObserver(t *testing.T) {
	garbage := []byte{0x45, 0x00}
	synth := func(payload []byte) []byte {
		hdr := make([]byte, 8)
		binary.BigEndian.PutUint32(hdr[0:], 7)
		data := append(attr(nfqaPacketHdr, hdr), attr(nfqaPayload, payload)...)
		return data
	}
	b := &Backend{}
	var kinds []string
	b.SetErrorObserver(func(kind string) { kinds = append(kinds, kind) })
	b.decide = func(policy.Packet) policy.Verdict { return policy.Verdict{Action: policy.ActionAccept} }
	_, v := b.evaluate(synth(garbage))
	if v != nfDrop {
		t.Fatalf("verdict = %d, want drop", v)
	}
	if len(kinds) != 1 || kinds[0] != "parse" {
		t.Fatalf("observer kinds = %v, want [parse]", kinds)
	}
	if b.Stats.ParseErrors.Load() != 1 {
		t.Fatalf("ParseErrors = %d, want 1", b.Stats.ParseErrors.Load())
	}
}

// TestRunSocketReceiveErrorKind locks the backend error attribution: a
// receive-side failure (e.g. the netlink socket dying) must be reported
// to the error observer as "receive", matching the documented
// goshisen_backend_errors_total{kind=receive|send|parse|panic} contract.
// Previously the receive-error branch reported "send" and the "receive"
// kind was unreachable.
func TestRunSocketReceiveErrorKind(t *testing.T) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		t.Skipf("cannot open a netfilter netlink socket in this environment: %v", err)
	}
	c.Close() // subsequent Receive fails permanently (EBADF)

	var mu sync.Mutex
	var kinds []string
	b := &Backend{
		conn:   c,
		conn6:  nil,
		queue:  0,
		maxlen: 1024,
		observeErr: func(kind string) {
			mu.Lock()
			kinds = append(kinds, kind)
			mu.Unlock()
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = b.runSocket(ctx, c, afInet)
		close(done)
	}()

	// The receive error fires immediately; give the loop one iteration,
	// then stop it (runSocket only exits via ctx — see F-003).
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runSocket did not exit after context cancellation")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(kinds) == 0 {
		t.Fatal("no backend error observed for failed Receive")
	}
	for _, k := range kinds {
		if k == "send" {
			t.Fatalf("receive-side failure reported as %q; want %q", k, "receive")
		}
	}
	if kinds[0] != "receive" {
		t.Fatalf("first backend error kind = %q, want %q", kinds[0], "receive")
	}
	// The counter snapshot must attribute it the same way: a receive-side
	// failure must not land in SendErrors.
	if got := b.Stats.ReceiveErrors.Load(); got == 0 {
		t.Error("ReceiveErrors not incremented for a failed Receive")
	}
	if got := b.Stats.SendErrors.Load(); got != 0 {
		t.Errorf("SendErrors = %d, want 0 for a receive-side failure", got)
	}
}

// TestRunGoroutinesExitOnCancel guards the Run lifecycle (issue #205): the
// two per-family socket goroutines must exit once the context is cancelled,
// so a reload or daemon stop cannot leak one goroutine each time.
func TestRunGoroutinesExitOnCancel(t *testing.T) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		t.Skipf("cannot open a netfilter netlink socket: %v", err)
	}
	defer c.Close()
	c6, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		t.Skipf("cannot open a second netfilter netlink socket: %v", err)
	}
	defer c6.Close()

	b := &Backend{conn: c, conn6: c6, queue: 0, maxlen: 1024}
	before := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()
	time.Sleep(50 * time.Millisecond) // let both runSocket goroutines enter the loop
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the context was cancelled")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= before {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines leaked after Run: %d > %d", n, before)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fakeSocket is an in-memory netlink.Socket: it replays scripted receive
// batches and records what was sent. It exercises the config-ACK path
// without a kernel.
type fakeStep struct {
	msgs []netlink.Message
	err  error
}

type fakeSocket struct {
	steps []fakeStep
	sent  []netlink.Message
}

func (f *fakeSocket) Send(m netlink.Message) (netlink.Message, error) {
	f.sent = append(f.sent, m)
	return m, nil
}

func (f *fakeSocket) SetDeadline(time.Time) error { return nil }

func (f *fakeSocket) Receive() ([]netlink.Message, error) {
	if len(f.steps) == 0 {
		return nil, fakeTimeout{}
	}
	s := f.steps[0]
	f.steps = f.steps[1:]
	return s.msgs, s.err
}

// fakeTimeout implements net.Error with Timeout() true, like the deadline
// error a real netlink socket returns when no traffic arrives.
type fakeTimeout struct{}

func (fakeTimeout) Error() string   { return "fake: i/o timeout" }
func (fakeTimeout) Timeout() bool   { return true }
func (fakeTimeout) Temporary() bool { return true }

// TestClassifyConfigReply pins how a message read while waiting for a
// config ACK is classified: only an NFQUEUE packet message may be
// verdicted, everything else is ignored, and an NLMSG_ERROR ends the wait.
func TestClassifyConfigReply(t *testing.T) {
	cases := []struct {
		name string
		typ  netlink.HeaderType
		want configReply
	}{
		{"ack", netlink.Error, replyAck},
		{"packet", queueMsg(nfqnlMsgPacket), replyPacket},
		{"config", queueMsg(nfqnlMsgConfig), replyIgnore},
		{"verdict", queueMsg(nfqnlMsgVerdict), replyIgnore},
	}
	for _, c := range cases {
		m := netlink.Message{Header: netlink.Header{Type: c.typ}}
		if got := classifyConfigReply(m); got != c.want {
			t.Errorf("%s: classifyConfigReply = %d, want %d", c.name, got, c.want)
		}
	}
}

// TestSendVerdictsQueuedPacketsDuringConfigAck is the invariant the
// config-ACK fix exists for: conn.Send does not consume the reply, so an
// NFQUEUE packet message can be read before the ACK. It must be verdicted,
// never discarded — a discarded packet is never received again and sits
// unverdicted in the kernel queue until the daemon rebinds.
func TestSendVerdictsQueuedPacketsDuringConfigAck(t *testing.T) {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		t.Skipf("cannot open a netfilter netlink socket: %v", err)
	}
	defer conn.Close()

	packet := netlink.Message{
		Header: netlink.Header{Type: queueMsg(nfqnlMsgPacket)},
		Data: append(attr(nfqaPacketHdr, []byte{0, 0, 0, 7}),
			attr(nfqaPayload, buildIPv4(0, 6, "10.0.0.1", "10.0.0.2", 0, 0, 5, tcp4(1, 2, 0)))...),
	}
	ack := netlink.Message{Header: netlink.Header{Type: netlink.Error}}
	sock := &fakeSocket{steps: []fakeStep{{msgs: []netlink.Message{packet}}, {msgs: []netlink.Message{ack}}}}

	// b.conn receives the verdict; the fake socket supplies the reads.
	b := &Backend{conn: conn, conn6: conn, queue: 0, maxlen: 1024}
	if err := b.send(sock, afInet, netlink.Message{Header: netlink.Header{Type: queueMsg(nfqnlMsgConfig)}}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if got := b.Stats.PacketsSeen.Load(); got != 1 {
		t.Errorf("PacketsSeen = %d, want 1: the packet read while waiting for the config ACK was discarded", got)
	}
	if got := b.Stats.VerdictsAttempted.Load(); got != 1 {
		t.Errorf("VerdictsAttempted = %d, want 1 (every packet gets a verdict attempt)", got)
	}
	// Attempted = delivered + failed, whatever the kernel did with the
	// verdict for an unbound queue (this socket is not bound).
	if a, s, e := b.Stats.VerdictsAttempted.Load(), b.Stats.VerdictsSent.Load(), b.Stats.SendErrors.Load(); a != s+e {
		t.Errorf("VerdictsAttempted (%d) != VerdictsSent (%d) + SendErrors (%d)", a, s, e)
	}
}

// TestRecvBackoffBounded pins the receive-error backoff: it grows then
// caps, so a wedged socket cannot spin the CPU and the retry delay stays
// bounded.
func TestRecvBackoffBounded(t *testing.T) {
	if got := recvBackoff(1); got != recvBaseBackoff {
		t.Errorf("recvBackoff(1) = %v, want %v", got, recvBaseBackoff)
	}
	if recvBackoff(2) <= recvBackoff(1) {
		t.Error("recvBackoff must grow with the failure count")
	}
	if got, want := recvBackoff(1000), recvBaseBackoff<<6; got != want {
		t.Errorf("recvBackoff cap = %v, want %v", got, want)
	}
}

// TestRunSocketGivesUpOnPermanentReceiveErrors pins the bound on the receive
// loop: a dead socket (EBADF) must let runSocket return, so the daemon
// restarts instead of spinning forever.
func TestRunSocketGivesUpOnPermanentReceiveErrors(t *testing.T) {
	sleeps := withRecvSleep(t)
	oldN, oldB := maxConsecutiveRecvErrors, recvBaseBackoff
	maxConsecutiveRecvErrors, recvBaseBackoff = 3, 10*time.Millisecond
	defer func() { maxConsecutiveRecvErrors, recvBaseBackoff = oldN, oldB }()

	steps := make([]fakeStep, 0, 8)
	for range 8 {
		steps = append(steps, fakeStep{err: os.NewSyscallError("recvmsg", unix.EBADF)})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &Backend{queue: 0, maxlen: 1024}
	done := make(chan error, 1)
	go func() { done <- b.runSocket(ctx, &fakeSocket{steps: steps}, afInet) }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("runSocket returned nil on a permanently failing socket")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runSocket did not give up on a permanently failing socket (spins forever)")
	}
	// Two exponential backoffs before the third failure hits the limit.
	got := sleeps.durations()
	want := []time.Duration{recvBackoff(1), recvBackoff(2)}
	if len(got) != len(want) {
		t.Fatalf("permanent-error sleeps = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("sleep %d = %v, want %v", i, got[i], want[i])
		}
	}
}

// TestRunSocketSurvivesSustainedTransientErrors pins the ENOBUFS decision: a
// flood of transient receive errors backs off and is still counted in Stats,
// but never reaches the permanent-failure limit. Before this split, 32
// consecutive ENOBUFS restarted the daemon — and the backoff makes the drain
// slower, which produces more ENOBUFS under queue pressure.
func TestRunSocketSurvivesSustainedTransientErrors(t *testing.T) {
	oldN, oldB := maxConsecutiveRecvErrors, recvBaseBackoff
	maxConsecutiveRecvErrors, recvBaseBackoff = 3, 10*time.Microsecond
	defer func() { maxConsecutiveRecvErrors, recvBaseBackoff = oldN, oldB }()

	const bursts = 50
	steps := make([]fakeStep, 0, bursts)
	for range bursts {
		steps = append(steps, fakeStep{err: os.NewSyscallError("recvmsg", unix.ENOBUFS)})
	}
	// After the burst the fake reports a deadline forever, which is not an
	// error, so the loop keeps running until ctx is cancelled.

	ctx, cancel := context.WithCancel(context.Background())
	b := &Backend{queue: 0, maxlen: 1024}
	done := make(chan error, 1)
	go func() { done <- b.runSocket(ctx, &fakeSocket{steps: steps}, afInet) }()

	deadline := time.Now().Add(3 * time.Second)
	for b.Stats.ReceiveErrors.Load() < bursts && time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("runSocket returned (%v) after %d transient errors; the limit is %d",
				err, b.Stats.ReceiveErrors.Load(), maxConsecutiveRecvErrors)
		default:
		}
		time.Sleep(time.Millisecond)
	}
	if got := b.Stats.ReceiveErrors.Load(); got != bursts {
		t.Fatalf("ReceiveErrors = %d, want %d (each transient error stays counted)", got, bursts)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runSocket returned %v on cancel, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runSocket did not exit after cancel")
	}
}

// TestRunSocketTransientErrorsDrainWithoutSleep pins the reaction to a netlink
// buffer overflow: keep reading. With the default backoff (10 ms doubling to
// 640 ms) this burst would take over 100 s if transient errors slept, so the
// elapsed-time bound and the 5 s progress deadline are the observable.
func TestRunSocketTransientErrorsDrainWithoutSleep(t *testing.T) {
	const bursts = 200
	steps := make([]fakeStep, 0, bursts)
	for range bursts {
		steps = append(steps, fakeStep{err: os.NewSyscallError("recvmsg", unix.ENOBUFS)})
	}
	// Deliberately no override: the production default backoff.

	ctx, cancel := context.WithCancel(context.Background())
	b := &Backend{queue: 0, maxlen: 1024}
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- b.runSocket(ctx, &fakeSocket{steps: steps}, afInet) }()

	deadline := time.Now().Add(5 * time.Second)
	for b.Stats.ReceiveErrors.Load() < bursts && time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("runSocket returned (%v) after %d transient errors", err, b.Stats.ReceiveErrors.Load())
		default:
		}
		time.Sleep(time.Millisecond)
	}
	if got := b.Stats.ReceiveErrors.Load(); got != bursts {
		t.Fatalf("ReceiveErrors = %d, want %d after 5 s: transient errors are sleeping", got, bursts)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Errorf("draining %d transient errors took %v; transient errors must not sleep", bursts, elapsed)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runSocket did not exit after cancel")
	}
}

// sleepRecorder replaces recvSleep so a test can assert what the receive loop
// would have slept, instead of waiting for it.
type sleepRecorder struct {
	mu sync.Mutex
	ds []time.Duration
}

func (r *sleepRecorder) sleep(ctx context.Context, d time.Duration) bool {
	r.mu.Lock()
	r.ds = append(r.ds, d)
	r.mu.Unlock()
	return ctx.Err() == nil
}

func (r *sleepRecorder) durations() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.ds...)
}

func withRecvSleep(t *testing.T) *sleepRecorder {
	t.Helper()
	r := &sleepRecorder{}
	old := recvSleep
	recvSleep = r.sleep
	t.Cleanup(func() { recvSleep = old })
	return r
}

// transientSteps returns n scripted transient (ENOBUFS) receive failures.
func transientSteps(n int) []fakeStep {
	steps := make([]fakeStep, 0, n)
	for range n {
		steps = append(steps, fakeStep{err: os.NewSyscallError("recvmsg", unix.ENOBUFS)})
	}
	return steps
}

// awaitReceiveErrors waits until the backend has counted n receive errors,
// failing if runSocket returns first.
func awaitReceiveErrors(t *testing.T, b *Backend, n int, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for b.Stats.ReceiveErrors.Load() < uint64(n) {
		select {
		case err := <-done:
			t.Fatalf("runSocket returned (%v) after %d of %d errors", err, b.Stats.ReceiveErrors.Load(), n)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d receive errors after 5 s", b.Stats.ReceiveErrors.Load(), n)
		}
		time.Sleep(200 * time.Microsecond)
	}
}

// TestRunSocketShortTransientBurstDoesNotSleep: a burst shorter than
// maxTransientBurst must drain flat out — the only correct reaction to a
// netlink buffer overflow is to keep reading.
func TestRunSocketShortTransientBurstDoesNotSleep(t *testing.T) {
	sleeps := withRecvSleep(t)
	const n = maxTransientBurst / 2

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &Backend{queue: 0, maxlen: 1024}
	done := make(chan error, 1)
	go func() { done <- b.runSocket(ctx, &fakeSocket{steps: transientSteps(n)}, afInet) }()

	awaitReceiveErrors(t, b, n, done)
	if got := sleeps.durations(); len(got) != 0 {
		t.Errorf("a burst of %d (< maxTransientBurst %d) slept %v; it must drain flat out", n, maxTransientBurst, got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runSocket did not exit after cancel")
	}
}

// TestRunSocketEndlessTransientStreamSleepsButDoesNotExit: a stream that never
// succeeds must not spin at full CPU and must never reach the give-up limit.
// Past maxTransientBurst the loop sleeps a small bounded interval per error.
func TestRunSocketEndlessTransientStreamSleepsButDoesNotExit(t *testing.T) {
	sleeps := withRecvSleep(t)
	const n = maxTransientBurst * 4

	ctx, cancel := context.WithCancel(context.Background())
	b := &Backend{queue: 0, maxlen: 1024}
	done := make(chan error, 1)
	go func() { done <- b.runSocket(ctx, &fakeSocket{steps: transientSteps(n)}, afInet) }()

	awaitReceiveErrors(t, b, n, done)

	got := sleeps.durations()
	if want := n - maxTransientBurst; len(got) != want {
		t.Fatalf("sleeps = %d, want %d (one per transient error past the burst)", len(got), want)
	}
	for i, d := range got {
		if d != transientSleep {
			t.Fatalf("transient sleep %d = %v, want the bounded %v", i, d, transientSleep)
		}
		if d >= recvBaseBackoff {
			t.Fatalf("transient sleep %v must not be the permanent backoff (%v)", d, recvBaseBackoff)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runSocket returned %v on cancel, want nil (transient errors must not exit)", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runSocket did not exit after cancel")
	}
}

// TestNormalizeOptions pins the bind-option bounds: the kernel reads
// NFQA_CFG_QUEUE_MAXLEN as a __u32, so a larger maxlen would wrap in the
// conversion in normalizeOptions, and the queue number must fit a u16.
// Maxlen <= 0 keeps its documented meaning, the 1024 default.
func TestNormalizeOptions(t *testing.T) {
	const maxUint32 = 1<<32 - 1 // math.MaxUint32, spelled out to avoid an import
	cases := []struct {
		opts       Options
		wantQueue  uint16
		wantMaxlen uint32
		wantErr    bool
	}{
		{Options{Queue: 0, Maxlen: 1}, 0, 1, false},
		{Options{Queue: 65534, Maxlen: 65535}, 65534, 65535, false}, // boundary: queue+1 (IPv6) stays in range
		{Options{Queue: 65535, Maxlen: 65535}, 0, 0, true},          // queue+1 would wrap to 0
		{Options{Queue: 0, Maxlen: maxUint32}, 0, maxUint32, false}, // boundary: largest __u32
		{Options{Queue: 0, Maxlen: 0}, 0, 1024, false},              // default
		{Options{Queue: 7, Maxlen: -1}, 7, 1024, false},             // default
		{Options{Queue: -1, Maxlen: 1024}, 0, 0, true},
		{Options{Queue: 65536, Maxlen: 1024}, 0, 0, true},
		{Options{Queue: 0, Maxlen: maxUint32 + 1}, 0, 0, true}, // boundary: one past __u32
		{Options{Queue: 0, Maxlen: 1 << 62}, 0, 0, true},
	}
	for _, c := range cases {
		queue, maxlen, err := normalizeOptions(c.opts)
		if (err != nil) != c.wantErr {
			t.Errorf("normalizeOptions(%+v) err = %v, wantErr %v", c.opts, err, c.wantErr)
			continue
		}
		if err != nil {
			continue
		}
		if queue != c.wantQueue || maxlen != c.wantMaxlen {
			t.Errorf("normalizeOptions(%+v) = (%d, %d), want (%d, %d)",
				c.opts, queue, maxlen, c.wantQueue, c.wantMaxlen)
		}
	}
}
