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
// component: it only calls the reader and the metrics registry. Phase 4 R2 was
// its failure mode — one failed read stopped overflow collection for the rest
// of the process's life, at Debug level, with nothing to distinguish "no drops"
// from "not measuring". These tests pin the remediation
// (docs/design/phase4-reliability-investigation.md §2/F2): the failure costs a
// tick, the baselines are re-established conservatively, and the state is
// visible in metrics and in the log.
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

// TestQueueOverflowWatcherRecoversAfterReadError pins the whole remediation in
// one sequence: collection works, a transient failure is survived (not fatal),
// the first read after it is a fresh baseline (no fabricated delta against the
// pre-error snapshot, no double count), and the counters resume from there.
// Enforcement cannot be affected: the watcher has no path to the queue, the
// verdicts or readiness.
func TestQueueOverflowWatcherRecoversAfterReadError(t *testing.T) {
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
	if got := queueStatsGauge(d); got != "1" {
		t.Fatalf("goshisen_queue_stats_available = %q while collecting, want 1\n%s", got, dumpMetrics(d))
	}

	// A transient failure: the watcher must survive it, and every failed read in
	// the degraded period is counted.
	script.failure(errors.New("transient ENOENT"))
	waitForQueueStatsReadErrors(t, d, "1", 5*time.Second)
	if got := queueStatsGauge(d); got != "0" {
		t.Fatalf("goshisen_queue_stats_available = %q after a failed read, want 0\n%s", got, dumpMetrics(d))
	}
	select {
	case <-watched:
		t.Fatal("watcher stopped on a read error: monitoring must survive a transient failure")
	case <-time.After(1500 * time.Millisecond):
	}
	failures := queueStatsReadErrors(d)
	if failures == "" || failures == "0" {
		t.Fatalf("no failed read was counted while the reader kept failing (%q)\n%s", failures, dumpMetrics(d))
	}

	// The first read after the error is a baseline again: the absolute counters
	// are unchanged, so the kernel_drop series must not move (a delta against
	// the pre-error snapshot would fabricate +10 here, and a "resume where we
	// stopped" implementation would double count later).
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 10}})
	time.Sleep(2200 * time.Millisecond) // at least two ticks
	if got := overflowCounter(d, "kernel_drop"); got != "10" {
		t.Fatalf("kernel_drop = %q after the recovery read, want 10 (the recovery read is a new baseline)\n%s", got, dumpMetrics(d))
	}
	if got := queueStatsGauge(d); got != "1" {
		t.Fatalf("goshisen_queue_stats_available = %q after recovery, want 1\n%s", got, dumpMetrics(d))
	}
	// Successful reads are not failures: the counter must not move again.
	if got := queueStatsReadErrors(d); got != failures {
		t.Fatalf("goshisen_queue_stats_read_errors_total = %q after recovery, want %q (only failed reads are counted)\n%s", got, failures, dumpMetrics(d))
	}

	// Collection continues from the new baseline.
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 13}})
	waitForOverflowValue(t, d, "kernel_drop", "13", 5*time.Second)

	if !d.readyBackend.Load() {
		t.Fatal("a queue-stats read failure changed readiness; monitoring must not gate enforcement")
	}
}

// TestQueueOverflowWatcherRetriesWhenStatsUnavailableAtStartup pins the startup
// variant: an unreadable stats file leaves the monitor degraded (visible, not
// fatal) and collection starts as soon as the file appears.
func TestQueueOverflowWatcherRetriesWhenStatsUnavailableAtStartup(t *testing.T) {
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

	// Degraded, not dead: two ticks of failures are counted, the gauge says
	// "not measuring" and no overflow cause has been exported.
	waitForQueueStatsReadErrors(t, d, "2", 5*time.Second)
	if got := overflowCounter(d, "kernel_drop"); got != "" {
		t.Fatalf("kernel_drop = %q, want no series at all\n%s", got, dumpMetrics(d))
	}
	if got := queueStatsGauge(d); got != "0" {
		t.Fatalf("goshisen_queue_stats_available = %q, want 0 while the file is unreadable\n%s", got, dumpMetrics(d))
	}
	select {
	case <-watched:
		t.Fatal("watcher gave up: an unreadable stats file must not stop monitoring for the process's life")
	case <-time.After(1500 * time.Millisecond):
	}

	// The stats file appears (a queue was bound): collection starts from a
	// baseline and the gauge flips back.
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 7}})
	waitQueueStatsGauge(t, d, "1", 5*time.Second)
	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 9}})
	waitForOverflowValue(t, d, "kernel_drop", "2", 5*time.Second)
}

// TestQueueOverflowReadErrorLogsAreRateLimited pins the operator-visible half:
// the first failure of a degraded period is a WARN at the default level, the
// repeats are Debug, and the recovery is recorded once.
func TestQueueOverflowReadErrorLogsAreRateLimited(t *testing.T) {
	script := &queueReadScript{cur: map[int]packet.QueueStats{0: {QueueNum: 0}}}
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

	script.failure(errors.New("transient EIO"))
	waitForQueueStatsReadErrors(t, d, "2", 5*time.Second)
	if got := strings.Count(logBuf.String(), "overflow monitoring degraded"); got != 1 {
		t.Fatalf("WARN lines for the degraded state = %d, want exactly 1 (rate-limited), log:\n%s", got, logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "level=WARN") {
		t.Fatalf("the degraded state is not visible at the default log level, log:\n%s", logBuf.String())
	}

	script.snapshot(map[int]packet.QueueStats{0: {QueueNum: 0}})
	waitQueueStatsGauge(t, d, "1", 5*time.Second)
	if got := strings.Count(logBuf.String(), "collection recovered"); got != 1 {
		t.Fatalf("recovery lines = %d, want exactly 1, log:\n%s", got, logBuf.String())
	}
}

// metricSeries returns the value of the first line that starts with prefix, or
// "" when the series is not exported.
func metricSeries(d *Daemon, prefix string) string {
	var buf bytes.Buffer
	d.metrics.WritePrometheus(&buf)
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func queueStatsGauge(d *Daemon) string {
	return metricSeries(d, "goshisen_queue_stats_available ")
}

func queueStatsReadErrors(d *Daemon) string {
	// A counter with no labels is rendered with an empty label set.
	return metricSeries(d, "goshisen_queue_stats_read_errors_total{} ")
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

func waitForQueueStatsReadErrors(t *testing.T, d *Daemon, value string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if queueStatsReadErrors(d) == value {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goshisen_queue_stats_read_errors_total = %q, want %q after %s\n%s", queueStatsReadErrors(d), value, within, dumpMetrics(d))
}

func waitQueueStatsGauge(t *testing.T, d *Daemon, value string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if queueStatsGauge(d) == value {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goshisen_queue_stats_available = %q, want %q after %s\n%s", queueStatsGauge(d), value, within, dumpMetrics(d))
}
