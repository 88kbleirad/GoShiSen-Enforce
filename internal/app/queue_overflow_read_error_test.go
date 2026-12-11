package app

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/packet"
)

// The queue-stats watcher is best-effort monitoring, never a packet-path
// component: it only calls the reader and the metrics registry. R2 in the Phase
// 4 investigation is about its failure mode — a single failed read currently
// stops overflow collection for the rest of the process's life, and no metric
// distinguishes "no drops" from "not measuring". These tests characterize that
// behaviour so the bounded-retry remediation has a regression test to flip.
type queueReadScript struct {
	mu   sync.Mutex
	cur  map[int]packet.QueueStats
	fail error
}

func (s *queueReadScript) snapshot(queues map[int]packet.QueueStats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cur, s.fail = queues, nil
}

func (s *queueReadScript) failure(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = err
}

func (s *queueReadScript) read() (map[int]packet.QueueStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return nil, s.fail
	}
	out := make(map[int]packet.QueueStats, len(s.cur))
	for q, st := range s.cur {
		out[q] = st
	}
	return out, nil
}

// TestQueueOverflowWatcherStopsOnReadError records the current failure mode: a
// transient read error is treated as permanent. Enforcement cannot be affected
// (the watcher has no path to the queue, the verdicts or readiness), but the
// overflow signal is lost silently and cannot be told apart from a quiet queue.
func TestQueueOverflowWatcherStopsOnReadError(t *testing.T) {
	script := &queueReadScript{cur: map[int]packet.QueueStats{0: {QueueNum: 0}}}
	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	d.log = newLoggerTo(&logBuf, opts)
	// Readiness is owned by Run, not by this watcher: pin that a monitoring
	// failure cannot change it.
	d.readyBackend.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		d.watchQueueOverflow(ctx, script.read)
	}()

	// Drop something so the series exists, then prove collection works.
	time.Sleep(300 * time.Millisecond) // first read is the baseline
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 10}})
	waitForOverflowValue(t, d, "kernel_drop", "10", 5*time.Second)

	// One transient failure: the watcher returns instead of retrying.
	script.failure(errors.New("transient ENOENT"))
	select {
	case <-watched:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not stop after a read error (behaviour changed: update this test with the remediation)")
	}

	// Later successful reads are never collected again.
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 40}})
	time.Sleep(2200 * time.Millisecond) // at least two one-second ticks
	if got := overflowCounter(d, "kernel_drop"); got != "10" {
		t.Fatalf("kernel_drop = %q after the watcher stopped, want 10 (collection must not resume without a retry)", got)
	}
	if !d.readyBackend.Load() {
		t.Fatal("a queue-stats read failure changed readiness; monitoring must not gate enforcement")
	}
	// At the default level the failure is invisible: the only record is a Debug
	// line. This is the part of R2 an operator feels.
	if strings.Contains(logBuf.String(), "monitoring") {
		t.Errorf("default log level recorded the monitoring failure (%q); the current failure mode is silent there", logBuf.String())
	}
}

// TestQueueOverflowWatcherDisabledWhenStatsUnavailable records the startup
// variant: if the proc file cannot be read at all, monitoring never starts and
// nothing is exported to say so.
func TestQueueOverflowWatcherDisabledWhenStatsUnavailable(t *testing.T) {
	script := &queueReadScript{fail: errors.New("no such file")}
	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	d.log = newLoggerTo(&logBuf, opts)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		d.watchQueueOverflow(ctx, script.read)
	}()
	select {
	case <-watched:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not give up when the stats file is unavailable")
	}
	if got := overflowCounter(d, "kernel_drop"); got != "" {
		t.Fatalf("kernel_drop = %q, want no series at all", got)
	}
	if strings.Contains(logBuf.String(), "monitoring") {
		t.Errorf("default log level recorded the monitoring failure (%q); the current failure mode is silent there", logBuf.String())
	}
}

func waitForOverflowValue(t *testing.T, d *Daemon, cause, value string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if overflowCounter(d, cause) == value {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s = %q, want %q after %s\n%s", cause, overflowCounter(d, cause), value, within, dumpMetrics(d))
}

// TestQueueOverflowReadErrorIsVisibleOnlyAtDebug pins the other half: the one
// record of a dead monitor is a Debug line, so a daemon at the default level
// loses the overflow signal with no operator-visible trace.
func TestQueueOverflowReadErrorIsVisibleOnlyAtDebug(t *testing.T) {
	script := &queueReadScript{fail: errors.New("no such file")}
	opts := testOptions(t)
	opts.LogLevel = "debug"
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	d.log = newLoggerTo(&logBuf, opts)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		d.watchQueueOverflow(ctx, script.read)
	}()
	select {
	case <-watched:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not give up when the stats file is unavailable")
	}
	if !strings.Contains(logBuf.String(), "overflow monitoring disabled") {
		t.Errorf("debug level did not record the disabled monitor, got:\n%s", logBuf.String())
	}
}
