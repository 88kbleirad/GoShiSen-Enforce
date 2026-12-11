package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/packet"
)

// The queue-statistics watcher is monitoring only: it never touches the queue,
// the verdicts or readiness. These tests pin its failure contract (Phase 4, F2):
// a read failure is retried with a bounded backoff instead of ending monitoring,
// it is counted and visible on a gauge, it is logged without flooding, the
// baselines are dropped so the unobserved window is never turned into a
// fabricated delta, and a queue that is simply absent is not a read failure.

// withQueueStatsIntervals shrinks the watcher's production intervals.
func withQueueStatsIntervals(t *testing.T, base, max, logEvery time.Duration) {
	t.Helper()
	oldBase, oldMax, oldLog := queueStatsBaseInterval, queueStatsMaxInterval, queueStatsReadLogEvery
	queueStatsBaseInterval, queueStatsMaxInterval, queueStatsReadLogEvery = base, max, logEvery
	t.Cleanup(func() {
		queueStatsBaseInterval, queueStatsMaxInterval, queueStatsReadLogEvery = oldBase, oldMax, oldLog
	})
}

// queueReadScript is the scripted reader: a snapshot of what the kernel lists,
// or an error standing in for an unreadable proc file.
type queueReadScript struct {
	mu     sync.Mutex
	cur    map[int]packet.QueueStats
	fail   error
	reads  int
	closes chan struct{}
}

func newQueueReadScript() *queueReadScript {
	return &queueReadScript{cur: map[int]packet.QueueStats{}, closes: make(chan struct{})}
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

func (s *queueReadScript) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

func (s *queueReadScript) read() (map[int]packet.QueueStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.fail != nil {
		return nil, s.fail
	}
	out := make(map[int]packet.QueueStats, len(s.cur))
	for q, st := range s.cur {
		out[q] = st
	}
	return out, nil
}

// metricValue returns the value of the first rendered line starting with prefix.
func metricValue(d *Daemon, prefix string) string {
	var buf bytes.Buffer
	d.metrics.WritePrometheus(&buf)
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(line, prefix+" ") {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix+" "))
		}
	}
	return ""
}

func statsAvailable(d *Daemon) string { return metricValue(d, "goshisen_queue_stats_available") }

func statsReadErrors(d *Daemon, phase string) string {
	return metricValue(d, `goshisen_queue_stats_read_errors_total{phase="`+phase+`"}`)
}

func waitForMetric(t *testing.T, d *Daemon, prefix, want string, within time.Duration, log *syncWriter) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if metricValue(d, prefix) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	extra := ""
	if log != nil {
		extra = "\nlog:\n" + log.String()
	}
	t.Fatalf("%s = %q, want %q after %s%s", prefix, metricValue(d, prefix), want, within, extra)
}

// startQueueWatcher wires a daemon to the scripted reader.
func startQueueWatcher(t *testing.T, script *queueReadScript) (*Daemon, *syncWriter, chan struct{}) {
	t.Helper()
	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	// The watcher logs from its own goroutine: a mutex-guarded writer keeps the
	// test's assertions race-free (see syncWriter in api_listen_test.go).
	logBuf := &syncWriter{}
	d.log = slog.New(slog.NewTextHandler(logBuf, nil))
	// Readiness is owned by Run, not by this watcher: pin that monitoring
	// failures cannot change it.
	d.readyBackend.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		d.watchQueueOverflow(ctx, script.read)
	}()
	// Stop the watcher before the test's other cleanups run (the interval vars
	// must not be restored under the watcher's feet).
	t.Cleanup(func() {
		cancel()
		<-watched
	})
	return d, logBuf, watched
}

// TestQueueOverflowWatcherRecoversFromReadErrors is the F2 regression: an
// unreadable proc file degrades monitoring (gauge 0, counted, warned once) and
// recovers, without inventing the drops that happened while it was unreadable.
func TestQueueOverflowWatcherRecoversFromReadErrors(t *testing.T) {
	withQueueStatsIntervals(t, 20*time.Millisecond, 40*time.Millisecond, 100*time.Millisecond)
	script := newQueueReadScript()
	script.failure(errors.New("transient EIO"))
	d, logBuf, _ := startQueueWatcher(t, script)

	// Startup unavailability is counted as the initial phase and visible.
	waitForMetric(t, d, `goshisen_queue_stats_read_errors_total{phase="initial"}`, "1", 3*time.Second, logBuf)
	waitForMetric(t, d, "goshisen_queue_stats_available", "0", 3*time.Second, logBuf)

	// The file comes back: monitoring resumes and says so.
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0}})
	waitForMetric(t, d, "goshisen_queue_stats_available", "1", 3*time.Second, logBuf)
	waitForMetric(t, d, "goshisen_queue_stats_read_errors_total", "", 3*time.Second, logBuf) // sanity: the counter itself exists
	if !logBuf.has("queue statistics unreadable") {
		t.Fatalf("no warning about the degraded monitor (the failure must be visible at the default level):\n%s", logBuf.String())
	}

	// Drops are counted while the file is readable.
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 10}})
	waitForMetric(t, d, `goshisen_queue_overflow_total{cause="kernel_drop"}`, "10", 3*time.Second, logBuf)

	// Unreadable again: later read failures are the poll phase.
	script.failure(errors.New("transient EIO"))
	waitForMetric(t, d, `goshisen_queue_stats_read_errors_total{phase="poll"}`, "1", 3*time.Second, logBuf)
	waitForMetric(t, d, "goshisen_queue_stats_available", "0", 3*time.Second, logBuf)

	// 30 drops happened while it could not be read: they are unknowable, so the
	// first readable sample is a fresh baseline and the metric must not jump.
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 40}})
	waitForMetric(t, d, "goshisen_queue_stats_available", "1", 3*time.Second, logBuf)
	time.Sleep(120 * time.Millisecond) // several ticks with the fresh baseline
	if got := overflowCounter(d, "kernel_drop"); got != "10" {
		t.Fatalf("kernel_drop = %q after the gap, want 10 (the unobserved window must not be fabricated)", got)
	}

	// Counting resumes from the fresh baseline.
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 45}})
	waitForMetric(t, d, `goshisen_queue_overflow_total{cause="kernel_drop"}`, "15", 3*time.Second, logBuf)

	if !d.readyBackend.Load() {
		t.Fatal("a queue-statistics read failure changed readiness; monitoring must not gate enforcement")
	}
	if !logBuf.has("queue statistics readable again") {
		t.Errorf("recovery was not logged:\n%s", logBuf.String())
	}
}

// TestQueueOverflowWatcherRetriesWithoutLogFlooding pins the bounded backoff and
// the rate-limited log: a permanently unreadable file is retried, counted and
// warned about once, not once per attempt.
func TestQueueOverflowWatcherRetriesWithoutLogFlooding(t *testing.T) {
	withQueueStatsIntervals(t, 10*time.Millisecond, 20*time.Millisecond, time.Hour)
	script := newQueueReadScript()
	script.failure(errors.New("no such file"))
	d, logBuf, _ := startQueueWatcher(t, script)

	deadline := time.Now().Add(3 * time.Second)
	for script.readCount() < 5 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := script.readCount(); got < 5 {
		t.Fatalf("only %d read attempts: the watcher must keep retrying a permanently unreadable file", got)
	}
	if got := logBuf.count("queue statistics unreadable"); got != 1 {
		t.Fatalf("degraded-monitor warnings = %d, want exactly 1 (rate limited)\n%s", got, logBuf.String())
	}
	if got := statsReadErrors(d, "initial"); got == "" || got == "0" {
		t.Fatalf("initial-phase read errors = %q, want a count", got)
	}
	if got := statsAvailable(d); got != "0" {
		t.Fatalf("queue statistics availability = %q, want 0", got)
	}

	// It recovers as soon as the file can be read again.
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0}})
	waitForMetric(t, d, "goshisen_queue_stats_available", "1", 3*time.Second, logBuf)
	if got := logBuf.count("queue statistics readable again"); got != 1 {
		t.Errorf("resume logged %d times, want 1", got)
	}
}

// TestQueueOverflowWatcherStopsPromptlyOnCancel pins that the backoff wait is
// interruptible: cancellation must not wait for the next poll.
func TestQueueOverflowWatcherStopsPromptlyOnCancel(t *testing.T) {
	withQueueStatsIntervals(t, time.Hour, time.Hour, time.Hour)
	script := newQueueReadScript()
	script.failure(errors.New("no such file"))

	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	d.log = newLoggerTo(&bytes.Buffer{}, opts)
	ctx, cancel := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		d.watchQueueOverflow(ctx, script.read)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for script.readCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-watched:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("the watcher did not stop promptly when its context was cancelled during a backoff")
	}
}

// TestQueueOverflowMissingQueuesIsNotAReadFailure separates the two conditions
// F2 asks about: statistics that cannot be read (monitoring failure) versus
// statistics that are readable but do not list the owned queues (normal: not
// bound, or unbound again). Only the first is an error; both reset baselines.
func TestQueueOverflowMissingQueuesIsNotAReadFailure(t *testing.T) {
	withQueueStatsIntervals(t, 20*time.Millisecond, 40*time.Millisecond, 50*time.Millisecond)
	script := newQueueReadScript()
	// Readable, but only an unrelated queue is listed.
	script.snapshot(map[int]packet.QueueStats{7: {QueueNum: 7, Dropped: 1 << 30, UserDropped: 1 << 30}})
	d, logBuf, _ := startQueueWatcher(t, script)

	time.Sleep(150 * time.Millisecond) // several readable ticks with nothing owned
	if got := statsReadErrors(d, "initial"); got != "" {
		t.Fatalf("initial read errors = %q, want none: a readable file without the owned queues is not a failure", got)
	}
	if got := statsAvailable(d); got != "1" {
		t.Fatalf("queue statistics availability = %q, want 1 (the file was readable)", got)
	}
	if got := overflowCounter(d, "kernel_drop"); got != "" {
		t.Fatalf("kernel_drop = %q from an unrelated queue, want no series", got)
	}

	// The IPv4 queue appears with drops accrued while it was unbound: fresh
	// baseline, no fabricated delta.
	script.snapshot(map[int]packet.QueueStats{7: {QueueNum: 7, Dropped: 1 << 30}, 0: {QueueNum: 0, Dropped: 5}})
	time.Sleep(150 * time.Millisecond)
	if got := overflowCounter(d, "kernel_drop"); got != "" {
		t.Fatalf("kernel_drop = %q when the queue first appeared, want no series yet", got)
	}

	// Both families are accounted independently after that baseline.
	script.snapshot(map[int]packet.QueueStats{
		7: {QueueNum: 7, Dropped: 1 << 30},
		0: {QueueNum: 0, Dropped: 9},
		1: {QueueNum: 1, UserDropped: 300},
	})
	waitForMetric(t, d, `goshisen_queue_overflow_total{cause="kernel_drop"}`, "4", 3*time.Second, logBuf)
	script.snapshot(map[int]packet.QueueStats{
		7: {QueueNum: 7, Dropped: 1 << 30},
		0: {QueueNum: 0, Dropped: 9},
		1: {QueueNum: 1, UserDropped: 312},
	})
	waitForMetric(t, d, `goshisen_queue_overflow_total{cause="user_drop"}`, "12", 3*time.Second, logBuf)
	if got := overflowCounter(d, "kernel_drop"); got != "4" {
		t.Fatalf("kernel_drop = %q, want 4: the IPv6 queue's drops must not move the IPv4 series", got)
	}
}
