package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	var logBuf bytes.Buffer
	d.log = newLoggerTo(&logBuf, opts)

	write(0, 0, 0, 0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		d.watchQueueOverflow(ctx, newQueueStatsReader(path))
	}()

	counter := func(cause string) string {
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

func dumpMetrics(d *Daemon) string {
	var buf bytes.Buffer
	d.metrics.WritePrometheus(&buf)
	return buf.String()
}
