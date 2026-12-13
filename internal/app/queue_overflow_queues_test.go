package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/packet"
)

// The daemon binds two NFQUEUE instances: queue N for IPv4 and queue N+1 for
// IPv6 (see internal/hook, which emits `queue to N` and `queue to N+1`). The
// overflow metric must account for both, or a whole address family's drops are
// invisible.
//
// Reproduced on a real host in the Layer D evidence (run 48741656478): the
// kernel reported ~1.46M queue_user_dropped on queue 1 while
// goshisen_queue_overflow_total{cause="user_drop"} stayed at 0 for the entire
// IPv6 run, while the IPv4 runs reported ~1.33-1.38M.
//
// The test drives the production wiring (newQueueStatsReader) against a fixture
// of /proc/net/netfilter/nfnetlink_queue, so it is deterministic and needs no
// privileges.
func TestQueueOverflowAccountsForEveryQueue(t *testing.T) {
	// The daemon binds queue 0 for IPv4 and queue 1 for IPv6 (the +1 rule in
	// internal/hook); the fixture below lists both.
	path := filepath.Join(t.TempDir(), "nfnetlink_queue")

	// 9 fields per line, as the kernel prints them:
	// queue_num peer_portid queue_total copy_mode copy_range queue_dropped
	// queue_user_dropped id_sequence (1)
	write := func(v4Dropped, v4User, v6Dropped, v6User uint32) {
		t.Helper()
		content := fmt.Sprintf(
			"    0 249243     0 2 65531 %d %d 10861002  1\n    1 4003001586     0 2 65531 %d %d  2182007  1\n",
			v4Dropped, v4User, v6Dropped, v6User)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	// Mutex-guarded: the watcher goroutine logs into it while this test reads it.
	logBuf := &syncWriter{}
	d.log = newLoggerTo(logBuf, opts)

	write(0, 0, 0, 0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		d.watchQueueOverflow(ctx, newQueueStatsReader(path))
	}()

	counter := func(cause string) string { return overflowCounter(d, cause) }
	waitFor := func(cause, value string, within time.Duration) {
		t.Helper()
		deadline := time.Now().Add(within)
		for time.Now().Before(deadline) {
			if counter(cause) == value {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("counter %s = %q, want %q after %s (IPv6 queue accounting)\nmetrics:\n%s",
			cause, counter(cause), value, within, dumpMetrics(d))
	}

	// Phase 1: IPv4 (queue N) drops must be counted as before.
	time.Sleep(1200 * time.Millisecond) // first sample is the baseline
	write(10, 0, 0, 0)
	waitFor("kernel_drop", "10", 5*time.Second)

	// Phase 2: IPv6 (queue N+1) user drops must be counted too.
	write(10, 0, 0, 60000)
	waitFor("user_drop", "60000", 5*time.Second)

	// Phase 3: the IPv6 counter goes backwards (the queue was re-bound): that is
	// a reset, not 2^32 - previous. It must not fabricate a delta, and the next
	// increase must be counted from the new baseline.
	write(10, 0, 0, 5)
	time.Sleep(1200 * time.Millisecond)
	if got := counter("user_drop"); got != "60000" {
		t.Fatalf("counter reset fabricated a delta: user_drop = %q, want 60000", got)
	}
	write(10, 0, 0, 8)
	waitFor("user_drop", "60003", 5*time.Second)

	cancel()
	select {
	case <-watched:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not stop after cancel")
	}
	if !strings.Contains(logBuf.String(), "kernel queue dropped packets before userspace") {
		t.Errorf("expected overflow warning, got:\n%s", logBuf.String())
	}
}

// overflowScript is the scripted reader the lifecycle tests drive: the watcher
// takes its reader as a seam, so these tests need neither a kernel nor a proc
// file.
type overflowScript struct {
	mu  sync.Mutex
	cur map[int]packet.QueueStats
}

func (s *overflowScript) set(queues map[int]packet.QueueStats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cur = queues
}

func (s *overflowScript) read() (map[int]packet.QueueStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[int]packet.QueueStats, len(s.cur))
	for q, st := range s.cur {
		out[q] = st
	}
	return out, nil
}

// overflowCounter returns the current value of one overflow cause ("" when the
// metric has never been observed).
func overflowCounter(d *Daemon, cause string) string {
	var buf bytes.Buffer
	d.metrics.WritePrometheus(&buf)
	want := fmt.Sprintf("goshisen_queue_overflow_total{cause=%q} ", cause)
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(line, want) {
			return strings.TrimSpace(strings.TrimPrefix(line, want))
		}
	}
	return ""
}

// overflowStep is one poll of the scripted /proc file. wantKernel/wantUser are
// the cumulative counters the metric must show once the watcher has seen the
// step, which is also what makes the sequence deterministic: the test never
// advances until the step has been observed. An empty want means "the series
// does not exist yet" — a cause that has never moved is not exported at all.
type overflowStep struct {
	name       string
	queues     map[int]packet.QueueStats
	wantKernel string
	wantUser   string
}

// runOverflowScript starts the watcher on baseline, applies every step in order
// and requires the cumulative counters after each one.
func runOverflowScript(t *testing.T, baseline map[int]packet.QueueStats, steps []overflowStep) {
	t.Helper()
	script := &overflowScript{cur: baseline}
	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	d.log = newLoggerTo(&bytes.Buffer{}, opts)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		d.watchQueueOverflow(ctx, script.read)
	}()
	// The watcher's first read is the baseline; give it that read before the
	// first step, so no step can be mistaken for it.
	time.Sleep(300 * time.Millisecond)

	lastKernel, lastUser := "", ""
	for i, step := range steps {
		script.set(step.queues)
		if step.wantKernel == lastKernel && step.wantUser == lastUser {
			// Nothing should change: one full tick proves the step was observed.
			time.Sleep(1300 * time.Millisecond)
			continue
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			kernel, user := overflowCounter(d, "kernel_drop"), overflowCounter(d, "user_drop")
			if kernel == step.wantKernel && user == step.wantUser {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("step %d (%s): kernel_drop=%q user_drop=%q, want %q/%q\n%s",
					i+1, step.name, kernel, user, step.wantKernel, step.wantUser, dumpMetrics(d))
			}
			time.Sleep(20 * time.Millisecond)
		}
		lastKernel, lastUser = step.wantKernel, step.wantUser
	}

	cancel()
	select {
	case <-watched:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not stop after cancel")
	}
}

// TestQueueOverflowQueueLifecycle pins the per-queue baseline rules for a queue
// that is not listed in /proc at all: absence is normal (unbound, or unbound
// again), it drops the queue's baseline, and a reappearance starts from a fresh
// baseline whatever its value — so a re-bound queue can neither fabricate an
// increment nor be counted twice. Unrelated queue numbers are ignored.
//
// Identity: a queue's proc row also carries peer_portid (field 2), which would
// change if the same queue number were re-bound by a different socket. The
// watcher does not need it: this daemon binds each queue exactly once per
// process (app.go opens the backend once) and the kernel destroys the instance
// when that socket closes, so a mid-flight identity change cannot occur while
// the watcher runs — the observed absence above is what covers re-binding, and
// the test below covers a counter that goes backwards without an absence.
func TestQueueOverflowQueueLifecycle(t *testing.T) {
	baseline := map[int]packet.QueueStats{
		0: {QueueNum: 0},
		1: {QueueNum: 1},
	}
	runOverflowScript(t, baseline, []overflowStep{
		{
			name:       "IPv6 user drops are counted while IPv4 stays quiet",
			queues:     map[int]packet.QueueStats{0: {QueueNum: 0}, 1: {QueueNum: 1, UserDropped: 100}},
			wantKernel: "", wantUser: "100", // no kernel drop yet: that series does not exist
		},
		{
			name:       "IPv6 disappears while IPv4 keeps dropping",
			queues:     map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 5}},
			wantKernel: "5", wantUser: "100",
		},
		{
			name:       "both queues disappear: the counters stand still",
			queues:     map[int]packet.QueueStats{},
			wantKernel: "5", wantUser: "100",
		},
		{
			name:       "IPv4 returns lower than its stale baseline: fresh baseline, no delta",
			queues:     map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 2}},
			wantKernel: "5", wantUser: "100",
		},
		{
			name:       "IPv4 counts from the fresh baseline",
			queues:     map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 4}},
			wantKernel: "7", wantUser: "100",
		},
		{
			name: "IPv6 returns higher than its stale baseline: fresh baseline, no delta",
			queues: map[int]packet.QueueStats{
				0: {QueueNum: 0, Dropped: 4},
				1: {QueueNum: 1, UserDropped: 300},
			},
			wantKernel: "7", wantUser: "100",
		},
		{
			name: "unrelated queue 7 with huge counters is ignored",
			queues: map[int]packet.QueueStats{
				0: {QueueNum: 0, Dropped: 4},
				1: {QueueNum: 1, UserDropped: 300},
				7: {QueueNum: 7, Dropped: 1 << 30, UserDropped: 1 << 30},
			},
			wantKernel: "7", wantUser: "100",
		},
		{
			name: "IPv6 counts from its fresh baseline",
			queues: map[int]packet.QueueStats{
				0: {QueueNum: 0, Dropped: 4},
				1: {QueueNum: 1, UserDropped: 315},
				7: {QueueNum: 7, Dropped: 1 << 30, UserDropped: 1 << 30},
			},
			wantKernel: "7", wantUser: "115",
		},
	})
}

// TestQueueOverflowIndependentResetsAndWraparound pins the two edges of the
// per-queue delta: a counter that goes backwards is a reset (no delta) for that
// queue only, while a genuine u32 wraparound near 2^32 is the real delta — not
// a reset and not a fabricated 2^32 - previous.
func TestQueueOverflowIndependentResetsAndWraparound(t *testing.T) {
	baseline := map[int]packet.QueueStats{
		0: {QueueNum: 0, Dropped: 1<<32 - 3}, // two drops short of the u32 wrap
		1: {QueueNum: 1, UserDropped: 5},
	}
	runOverflowScript(t, baseline, []overflowStep{
		{
			name:       "queue 0 wraps while queue 1 counts",
			queues:     map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 2}, 1: {QueueNum: 1, UserDropped: 9}},
			wantKernel: "5", wantUser: "4", // wrap: 2 + (2^32-1 - (2^32-3)) + 1 = 5
		},
		{
			name:       "queue 1 resets while queue 0 counts",
			queues:     map[int]packet.QueueStats{0: {QueueNum: 0, Dropped: 10}, 1: {QueueNum: 1, UserDropped: 1}},
			wantKernel: "13", wantUser: "4", // 10-2 = 8 more; queue 1 1 < 9 is a reset
		},
	})
}

func dumpMetrics(d *Daemon) string {
	var buf bytes.Buffer
	d.metrics.WritePrometheus(&buf)
	return buf.String()
}
