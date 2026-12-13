package packet

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// deadSocket models a socket the kernel has torn down: every receive
// fails permanently, so runSocket gives up after maxConsecutiveRecvErrors
// (unlike a transient ENOBUFS, which never counts toward the limit).
type deadSocket struct{ calls int }

func (d *deadSocket) Send(netlink.Message) (netlink.Message, error) {
	return netlink.Message{}, unix.EBADF
}
func (d *deadSocket) Receive() ([]netlink.Message, error) { d.calls++; return nil, unix.EBADF }
func (d *deadSocket) SetDeadline(time.Time) error         { return nil }
func (d *deadSocket) Close() error                        { return nil }

// idleSocket models a live, bound queue with no traffic: its 500 ms
// deadline fires (net.Error timeout), exactly like the production socket.
type idleSocket struct {
	deadline time.Duration
	closed   chan struct{}
}

func newIdleSocket() *idleSocket {
	return &idleSocket{deadline: 20 * time.Millisecond, closed: make(chan struct{})}
}

func (i *idleSocket) Send(netlink.Message) (netlink.Message, error) { return netlink.Message{}, nil }
func (i *idleSocket) Receive() ([]netlink.Message, error) {
	select {
	case <-i.closed:
		return nil, unix.EBADF
	case <-time.After(i.deadline):
		return nil, fakeTimeout{}
	}
}
func (i *idleSocket) SetDeadline(time.Time) error { return nil }
func (i *idleSocket) Close() error                { close(i.closed); return nil }

// TestRunReturnsWhenOneFamilySocketDies pins Run's failure-propagation
// contract: when one family's socket becomes permanently unusable, Run
// must return (the daemon's supervisor then restarts it) instead of
// blocking on the other family's healthy loop — otherwise the daemon keeps
// reporting ready while every packet of the dead family is left
// unverdicted (a silent, permanent fail-closed drop).
func TestRunReturnsWhenOneFamilySocketDies(t *testing.T) {
	oldN, oldB := maxConsecutiveRecvErrors, recvBaseBackoff
	maxConsecutiveRecvErrors, recvBaseBackoff = 3, time.Millisecond
	defer func() { maxConsecutiveRecvErrors, recvBaseBackoff = oldN, oldB }()

	dead, idle := &deadSocket{}, newIdleSocket()
	defer idle.Close()
	b := &Backend{conn: dead, conn6: idle, queue: 0, maxlen: 1024}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run returned nil after one family's socket died")
		}
		if !errors.Is(err, unix.EBADF) {
			t.Fatalf("Run error = %v, want the dead socket's EBADF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after one family's socket died: the healthy sibling loop blocks it forever, so the daemon never restarts and readiness stays true")
	}
}

// TestRunReturnsWhenBothFamilySocketsDie is the both-families variant: when
// every receiver is permanently dead, Run must still return — the daemon stops
// (and its supervisor restarts it) instead of lingering with two half-open
// families and no verdict path, which would look healthy while dropping every
// packet of both families.
func TestRunReturnsWhenBothFamilySocketsDie(t *testing.T) {
	oldN, oldB := maxConsecutiveRecvErrors, recvBaseBackoff
	maxConsecutiveRecvErrors, recvBaseBackoff = 3, time.Millisecond
	defer func() { maxConsecutiveRecvErrors, recvBaseBackoff = oldN, oldB }()

	b := &Backend{conn: &deadSocket{}, conn6: &deadSocket{}, queue: 0, maxlen: 1024}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run returned nil with both receivers dead")
		}
		if !errors.Is(err, unix.EBADF) {
			t.Fatalf("Run error = %v, want a dead socket's EBADF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return with both receivers dead: the daemon would keep reporting a healthy lifecycle while every packet of both families goes unverdicted")
	}
}
