package packet

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// TestRunGoroutineLeak locks the goroutine contract of the queue backend: Run
// starts one receive loop per family socket and leaves none behind when it
// returns, on both exit paths — context cancellation (daemon shutdown) and a
// permanently failing socket (the give-up path that lets the supervisor
// restart the daemon). Nothing else observes this: a regression that leaked a
// goroutine per run/reload/close would only surface as a slowly growing count
// in a long-running lab or upgrade run (F-05, issue #205).
//
// The test dials real netfilter netlink sockets but never binds a queue, so it
// needs no CAP_NET_ADMIN and no nfnetlink_queue module: runSocket only
// Receives, and an unbound socket only ever times out, so the loop exits at
// the next context check.
func TestRunGoroutineLeak(t *testing.T) {
	t.Run("context cancellation", func(t *testing.T) {
		b := dialBackend(t)
		defer b.Close() // #nosec G104 -- best-effort cleanup after the run

		base := runtime.NumGoroutine()
		ctx, cancel := context.WithCancel(context.Background())
		runErr := make(chan error, 1)
		go func() { runErr <- b.Run(ctx) }()
		waitGoroutinesAtLeast(t, base+2, 5*time.Second) // both receive loops started
		cancel()

		select {
		case err := <-runErr:
			if err != nil {
				t.Fatalf("Run returned %v after context cancellation, want nil", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return within 5s of context cancellation")
		}
		assertNoLeak(t, base)
	})

	t.Run("receive give-up", func(t *testing.T) {
		b := dialBackend(t)
		// A closed socket fails every Receive immediately, so the loop turns
		// over and reaches the give-up limit without waiting on a deadline.
		b.conn.Close()  // #nosec G104 -- deliberately dead for the test
		b.conn6.Close() // #nosec G104 -- deliberately dead for the test
		oldN, oldB := maxConsecutiveRecvErrors, recvBaseBackoff
		maxConsecutiveRecvErrors, recvBaseBackoff = 2, time.Microsecond
		t.Cleanup(func() { maxConsecutiveRecvErrors, recvBaseBackoff = oldN, oldB })

		base := runtime.NumGoroutine()
		if err := b.Run(context.Background()); err == nil {
			t.Fatal("Run returned nil on permanently failing sockets, want a receive error")
		}
		assertNoLeak(t, base)
	})
}

// dialBackend returns a Backend on two unbound netfilter netlink sockets, or
// skips where the environment cannot open them.
func dialBackend(t *testing.T) *Backend {
	t.Helper()
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		t.Skipf("cannot open a netfilter netlink socket in this environment: %v", err)
	}
	c6, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		c.Close() // #nosec G104 -- cleanup after the second dial failed
		t.Skipf("cannot open a second netfilter netlink socket in this environment: %v", err)
	}
	return &Backend{conn: c, conn6: c6, queue: 0, maxlen: 1024}
}

// waitGoroutinesAtLeast polls until the runtime reports want goroutines, so
// the test cancels only once Run's receive loops exist.
func waitGoroutinesAtLeast(t *testing.T, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for runtime.NumGoroutine() < want {
		got := runtime.NumGoroutine()
		if time.Now().After(deadline) {
			t.Fatalf("only %d goroutines after %v, want at least %d: Run did not start both receive loops", got, timeout, want)
		}
		time.Sleep(time.Millisecond)
	}
}

// assertNoLeak fails unless the goroutine count settles back to the pre-Run
// baseline within a bounded poll. Run returns after both receive loops send on
// errCh, so a healthy exit is only ever a scheduler hop away; a loop that
// never returns makes the poll expire.
func assertNoLeak(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := runtime.NumGoroutine()
		if got <= base {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)
			t.Fatalf("goroutine leak: baseline %d, now %d after the run returned\n%s", base, got, buf[:n])
		}
		time.Sleep(time.Millisecond)
	}
}
