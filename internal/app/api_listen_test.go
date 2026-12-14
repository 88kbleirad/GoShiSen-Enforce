package app

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/hook"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/packet"
)

// syncWriter is an io.Writer safe for concurrent logging plus assertions
// while the daemon is still running (the metrics listener logs from its own
// goroutine).
type syncWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncWriter) has(sub string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Contains(w.buf.String(), sub)
}

func (w *syncWriter) count(sub string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Count(w.buf.String(), sub)
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// TestRunReportsMetricsListenerFailureWithoutStoppingEnforcement pins the
// management-plane contract: the metrics listener is best-effort. A busy
// port is reported (so it is observable) and packet enforcement continues.
func TestRunReportsMetricsListenerFailureWithoutStoppingEnforcement(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = port

	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	w := &syncWriter{}
	d.log = slog.New(slog.NewTextHandler(w, nil))
	fq := newFakeQueue()
	scriptHook(d, hook.HookIntact, "hook present and application-owned")
	d.installHook = successfulInstall
	d.openQueue = func(packet.Options) (Queue, error) { return fq, nil }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	select {
	case <-fq.ran:
	case <-time.After(3 * time.Second):
		t.Fatal("queue never started: a busy metrics port must not stop enforcement")
	}
	deadline := time.Now().Add(3 * time.Second)
	for !w.has("metrics listener not available") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !w.has("metrics listener not available") {
		t.Fatal("busy metrics port not reported")
	}
	if d.MetricsAddr() != "" {
		t.Errorf("MetricsAddr = %q, want empty when the listener never bound", d.MetricsAddr())
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit after cancel")
	}
}

// TestRunDoesNotClaimAPIListeningWhenBindFails pins the API listener
// startup guarantee (audit area 4): the management API is best-effort —
// enforcement never depends on it — but the daemon must not advertise a
// listener it does not have. Today it logs "REST API listening" with the
// configured address before Serve has even tried to bind, so a port
// conflict leaves a false "listening" line plus a later warning.
func TestRunDoesNotClaimAPIListeningWhenBindFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	opts := testOptions(t)
	opts.APIHost = "127.0.0.1"
	opts.APIPort = port
	opts.MetricsPort = 0

	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	// The daemon logs from its own goroutines (the F2 queue-statistics watcher
	// warns once when the proc file is unreadable, which is the case in unit
	// tests), so the buffer this test inspects must be mutex-guarded: with a bare
	// bytes.Buffer, `-race` reports the test's read against the watcher's write.
	logBuf := &syncWriter{}
	d.log = newLoggerTo(logBuf, opts)
	fq := newFakeQueue()
	scriptHook(d, hook.HookIntact, "hook present and application-owned")
	d.installHook = successfulInstall
	d.openQueue = func(packet.Options) (Queue, error) { return fq, nil }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	select {
	case <-fq.ran:
	case <-time.After(3 * time.Second):
		t.Fatal("queue never started: a busy API port must not stop enforcement")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit after cancel")
	}

	log := logBuf.String()
	if strings.Contains(log, "REST API listening") {
		t.Errorf("daemon claims the REST API is listening although %s was already in use; log:\n%s",
			net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), log)
	}
	if !strings.Contains(log, "REST API listener not available") {
		t.Errorf("busy API port not reported as an unavailable listener; log:\n%s", log)
	}
}
