package packet

import (
	"context"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// scriptedSocket replays scripted receive batches and records each verdict
// send, returning a fixed error (nil = accepted). It stands in for the
// kernel socket so verdict accounting is testable without a queue.
type scriptedSocket struct {
	steps []fakeStep
	send  error
	sends int
}

func (s *scriptedSocket) Send(netlink.Message) (netlink.Message, error) {
	s.sends++
	return netlink.Message{}, s.send
}
func (s *scriptedSocket) SetDeadline(time.Time) error { return nil }
func (s *scriptedSocket) Close() error                { return nil }
func (s *scriptedSocket) Receive() ([]netlink.Message, error) {
	if len(s.steps) == 0 {
		time.Sleep(time.Millisecond) // model an idle socket, not a hot loop
		return nil, fakeTimeout{}
	}
	st := s.steps[0]
	s.steps = s.steps[1:]
	return st.msgs, st.err
}

func onePacketMessage(id byte, accept bool) netlink.Message {
	data := append(attr(nfqaPacketHdr, []byte{0, 0, 0, id}),
		attr(nfqaPayload, buildIPv4(0, 6, "10.0.0.1", "10.0.0.2", 0, 0, 5, tcp4(1234, 80, 0x02)))...)
	// The kernel frames packet messages as nfgenmsg(4) + attributes;
	// handlePacket strips those 4 bytes before parsing.
	data = append([]byte{afInet, 0, 0, 0}, data...)
	return netlink.Message{Header: netlink.Header{Type: queueMsg(nfqnlMsgPacket)}, Data: data}
}

// TestHandlePacketCountsUnsentVerdict pins verdict accounting: every
// received packet yields one attempt, only an acknowledged send counts as
// delivered, and a failed send is reported as SendErrors plus the error
// observer's "send" kind (the daemon's goshisen_backend_errors_total
// branch). The decision is still recorded; a failed send is not retried, so
// the kernel holds and eventually drops the packet (fail-closed).
func TestHandlePacketCountsUnsentVerdict(t *testing.T) {
	var kinds []string
	sock := &scriptedSocket{send: unix.ENOENT}
	b := &Backend{conn: sock, queue: 0, maxlen: 1024}
	b.SetErrorObserver(func(kind string) { kinds = append(kinds, kind) })
	b.SetDecider(func(policy.Packet) policy.Verdict { return policy.Verdict{Action: policy.ActionDrop} })

	b.handlePacket(afInet, onePacketMessage(9, false))

	c := b.Counters()
	if c.PacketsSeen != 1 || c.VerdictsAttempted != 1 {
		t.Fatalf("PacketsSeen=%d VerdictsAttempted=%d, want 1/1", c.PacketsSeen, c.VerdictsAttempted)
	}
	if c.VerdictsSent != 0 {
		t.Errorf("VerdictsSent = %d, want 0 (the send failed)", c.VerdictsSent)
	}
	if c.SendErrors != 1 {
		t.Errorf("SendErrors = %d, want 1", c.SendErrors)
	}
	if c.Dropped != 1 {
		t.Errorf("Dropped = %d, want 1 (the decision is recorded even when the verdict cannot be delivered)", c.Dropped)
	}
	if len(kinds) != 1 || kinds[0] != "send" {
		t.Errorf("error observer kinds = %v, want [send] (the daemon's kind=send metric branch must be reachable)", kinds)
	}
}

// TestHandlePacketCountsDeliveredVerdict is the success side of the same
// accounting: a send the kernel accepts counts as delivered, not as an
// error, and never inflates SendErrors.
func TestHandlePacketCountsDeliveredVerdict(t *testing.T) {
	sock := &scriptedSocket{}
	b := &Backend{conn: sock, queue: 0, maxlen: 1024}
	b.SetDecider(func(policy.Packet) policy.Verdict { return policy.Verdict{Action: policy.ActionAccept} })

	b.handlePacket(afInet, onePacketMessage(10, true))

	c := b.Counters()
	if c.VerdictsAttempted != 1 || c.VerdictsSent != 1 || c.SendErrors != 0 {
		t.Errorf("counters = attempted %d, sent %d, errors %d; want 1/1/0",
			c.VerdictsAttempted, c.VerdictsSent, c.SendErrors)
	}
	if c.Accepted != 1 || c.Dropped != 0 {
		t.Errorf("Accepted=%d Dropped=%d, want 1/0", c.Accepted, c.Dropped)
	}
	if sock.sends != 1 {
		t.Errorf("socket sends = %d, want 1", sock.sends)
	}
}

// TestRunSocketCountsUnsentVerdict drives the accounting through runSocket
// (receive loop → handlePacket → send failure) so the invariant holds end
// to end: Attempted == Sent + SendErrors.
func TestRunSocketCountsUnsentVerdict(t *testing.T) {
	sock := &scriptedSocket{send: unix.ENOBUFS, steps: []fakeStep{{msgs: []netlink.Message{onePacketMessage(11, true)}}}}
	b := &Backend{conn: sock, queue: 0, maxlen: 1024}
	b.SetDecider(func(policy.Packet) policy.Verdict { return policy.Verdict{Action: policy.ActionAccept} })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.runSocket(ctx, sock, afInet) }()
	deadline := time.Now().Add(2 * time.Second)
	for b.Stats.VerdictsAttempted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runSocket did not exit after cancel")
	}

	c := b.Counters()
	if c.VerdictsAttempted != 1 || c.VerdictsSent != 0 || c.SendErrors != 1 {
		t.Errorf("counters = attempted %d, sent %d, errors %d; want 1/0/1",
			c.VerdictsAttempted, c.VerdictsSent, c.SendErrors)
	}
	if sock.sends != 1 {
		t.Errorf("verdict sends = %d, want 1 attempt", sock.sends)
	}
}
