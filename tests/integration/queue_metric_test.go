// Queue-overflow observability across both NFQUEUE instances.
//
// The daemon binds queue N for IPv4 and queue N+1 for IPv6 (see internal/hook:
// it emits `queue to N` and `queue to N+1`). Before this test, the overflow
// watcher read only the IPv4 queue, so an IPv6-only overflow never reached
// goshisen_queue_overflow_total — observed on a real host in the Layer D
// evidence (run 48741656478): the kernel reported ~1.46M queue_user_dropped on
// queue 1 while the metric stayed at 0 for the whole IPv6 run.
//
// This test overflows one address family at a time (SIGSTOP the listener, flood,
// SIGCONT) and asserts the metric moves for each, then that enforcement still
// holds. Requires root (CAP_NET_ADMIN); otherwise skip.
package integration

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// metricsPort is the daemon's loopback metrics port inside the router
// namespace; the test scrapes it with the probe binary.
const queueMetricsPort = "9090"

// queueOverflowPolicy allows one TCP flow and drops everything else, so the
// flood below is queued and then dropped by policy — the queue is what the test
// is stressing, not the verdict.
const queueOverflowPolicy = `
version: 1
default_action: DROP
rules:
  - id: allow-http
    action: ACCEPT
    protocol: tcp
    src: 10.99.0.0/24
    dst: 10.99.1.0/24
    dst_port: 8080
    state: [NEW]
  - id: allow-estab
    action: ACCEPT
    protocol: tcp
    state: [ESTABLISHED]
`

func TestQueueOverflowMetricCountsBothQueueFamilies(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)
	enableLabIPv6(t)

	fp := startFirewallFull(t, queueOverflowPolicy, "--queue-maxlen", "4", "--metrics-port", queueMetricsPort)
	waitForDaemonReady(t, fp.logPath)

	// The kernel must actually report both queues in this namespace: queue 0 is
	// the IPv4 instance, queue 1 the IPv6 one. If only one is listed, the rest of
	// the test would be measuring the wrong thing.
	stats := readKernelQueues(t)
	for _, q := range []int{0, 1} {
		if _, ok := stats[q]; !ok {
			t.Fatalf("queue %d not listed in nfnetlink_queue (got %v)", q, stats)
		}
	}
	// Independent instances: two queue numbers bound by two netlink sockets, so
	// nothing but the address family may attribute a drop to one of them. A
	// non-zero peer port ID is also the kernel evidence that identifies an
	// instance: it would change if the same queue number were re-bound.
	if stats[0].peer == stats[1].peer || stats[0].peer == "0" || stats[1].peer == "0" {
		t.Fatalf("queues 0 and 1 must be bound independently, got peer_portid %q and %q",
			stats[0].peer, stats[1].peer)
	}
	t.Logf("kernel queues: 0 peer=%s 1 peer=%s", stats[0].peer, stats[1].peer)

	// Phase 4 F2: on a real kernel the watcher must be collecting, and it must
	// say so — the gauge is what separates "no drops" from "not measuring".
	requireStatsCollecting(t, "after the queue was bound")

	before := queueOverflowTotal(t)
	if before != 0 {
		t.Logf("note: overflow counters start at %d (a previous run in this namespace?)", before)
	}

	// Phase 1: IPv4 overflow (queue 0). This is the pre-existing behaviour and
	// must keep working — and it must be attributable to that queue: the metric
	// may not grow by more than the kernel counted there (a fabricated
	// increment, double counting, or a counter reset would all show up), while
	// the other family's queue must not move at all.
	kernel0 := kernelDrops(t, 0)
	kernel1 := kernelDrops(t, 1)
	stopFloodResume(t, "gsh_client", "10.99.1.2")
	v4 := waitForOverflowGrowth(t, before, 8*time.Second)
	if v4 <= before {
		t.Fatalf("IPv4 overflow did not reach the metric: before=%d after=%d", before, v4)
	}
	v4Kernel := kernelDrops(t, 0) - kernel0
	if v4Kernel <= 0 {
		t.Fatalf("the IPv4 queue counted %d drops (a backwards jump would be a reset/re-bind, not a metric error)", v4Kernel)
	}
	t.Logf("IPv4 phase: metric +%d, kernel queue 0 +%d", v4-before, v4Kernel)
	if grown := v4 - before; grown > v4Kernel {
		t.Fatalf("metric grew by %d but the kernel counted %d drops on queue 0 (fabricated increment or double counting)", grown, v4Kernel)
	}
	if moved := kernelDrops(t, 1) - kernel1; moved != 0 {
		t.Fatalf("IPv4 pressure moved the IPv6 queue by %d drops", moved)
	}

	// Phase 2: IPv6 overflow (queue 1). Before the fix this delta was zero, so
	// the whole address family was invisible.
	kernel0 = kernelDrops(t, 0)
	kernel1 = kernelDrops(t, 1)
	stopFloodResume(t, "gsh_client", "fd00:99:1::2")
	v6 := waitForOverflowGrowth(t, v4, 8*time.Second)
	if v6 <= v4 {
		t.Fatalf("IPv6 overflow did not reach the metric: after IPv4=%d after IPv6=%d (queue 1 drops are invisible)", v4, v6)
	}
	v6Kernel := kernelDrops(t, 1) - kernel1
	if v6Kernel <= 0 {
		t.Fatalf("the IPv6 queue counted %d drops (a backwards jump would be a reset/re-bind, not a metric error)", v6Kernel)
	}
	t.Logf("IPv6 phase: metric +%d, kernel queue 1 +%d", v6-v4, v6Kernel)
	if grown := v6 - v4; grown > v6Kernel {
		t.Fatalf("metric grew by %d but the kernel counted %d drops on queue 1 (fabricated increment or double counting)", grown, v6Kernel)
	}
	if moved := kernelDrops(t, 0) - kernel0; moved != 0 {
		t.Fatalf("IPv6 pressure moved the IPv4 queue by %d drops", moved)
	}

	// Enforcement must be intact after the pressure: the allowed flow still
	// completes, the denied one still never establishes.
	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if code, out := runStateProbe(t, "connect-echo", "tcp", "10.99.1.2", "8080"); code == 0 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("allowed TCP after queue pressure failed: %d %s", code, out)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if code, out := runStateProbe(t, "connect", "udp", "10.99.1.2", "9999"); code == 0 {
		t.Fatalf("denied UDP after queue pressure unexpectedly succeeded (%s)", out)
	}
	if !strings.Contains(mustReadLog(fp.logPath), "kernel queue dropped packets before userspace") {
		t.Errorf("daemon log missing the overflow warning:\n%s", mustReadLog(fp.logPath))
	}
	// The overload must not have cost the monitoring: still collecting, still no
	// failed reads (F2: a failure costs a tick, not the process's monitoring).
	requireStatsCollecting(t, "after the overflow pressure")
}

// stopFloodResume stops the listener (SIGSTOP: the socket stays open but stops
// draining), floods the denied port, then resumes it. The kernel must drop the
// excess rather than deliver it, and the daemon must account for those drops.
func stopFloodResume(t *testing.T, clientNS, dst string) {
	t.Helper()
	if out, err := runNs(t, "gsh_fw", "pkill", "-STOP", "-f", "goshisen"); err != nil {
		t.Fatalf("SIGSTOP daemon: %v (%s)", err, out)
	}
	defer func() {
		if out, err := runNs(t, "gsh_fw", "pkill", "-CONT", "-f", "goshisen"); err != nil {
			t.Fatalf("SIGCONT daemon: %v (%s)", err, out)
		}
	}()
	time.Sleep(300 * time.Millisecond)
	if code, out := runStateProbe(t, "flood", "udp", dst, "9999", "2000"); code != 0 {
		t.Fatalf("flood to %s failed: %d %s", dst, code, out)
	}
	time.Sleep(500 * time.Millisecond)
	// Let the watcher tick at least once with the listener draining again.
	time.Sleep(2500 * time.Millisecond)
}

// kernelQueueStats is one line of /proc/net/netfilter/nfnetlink_queue: the
// kernel's own per-queue counters (9 fields; see internal/packet/qstats.go for
// the field meanings). peer is the listener's netlink port ID, i.e. the identity
// of the instance bound to that queue number.
type kernelQueueStats struct {
	peer        string
	dropped     int64
	userDropped int64
}

// readKernelQueues reads the router namespace's queue stats, one entry per
// bound queue number.
func readKernelQueues(t *testing.T) map[int]kernelQueueStats {
	t.Helper()
	out, err := runNs(t, "gsh_fw", "cat", "/proc/net/netfilter/nfnetlink_queue")
	if err != nil {
		t.Fatalf("read queue stats: %v (%s)", err, out)
	}
	stats := map[int]kernelQueueStats{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 9 {
			continue
		}
		num, errNum := strconv.Atoi(f[0])
		dropped, errDropped := strconv.ParseInt(f[5], 10, 64)
		user, errUser := strconv.ParseInt(f[6], 10, 64)
		if errNum != nil || errDropped != nil || errUser != nil {
			continue
		}
		stats[num] = kernelQueueStats{peer: f[1], dropped: dropped, userDropped: user}
	}
	return stats
}

// kernelDrops returns the queue's cumulative drops (queue-full plus unicast
// failures — the two causes the metric aggregates). The queue must be listed:
// a queue that vanished mid-test is a failure, not a zero.
func kernelDrops(t *testing.T, queue int) int64 {
	t.Helper()
	stats := readKernelQueues(t)
	st, ok := stats[queue]
	if !ok {
		t.Fatalf("queue %d is not listed in nfnetlink_queue (got %v)", queue, stats)
	}
	return st.dropped + st.userDropped
}

// scrapeMetrics fetches the daemon's metrics text from inside the router
// namespace (the metrics listener is loopback-only).
func scrapeMetrics(t *testing.T) string {
	t.Helper()
	body, err := runNs(t, "gsh_fw", probeBin, "httpget", "tcp", "127.0.0.1", queueMetricsPort, "/metrics")
	if err != nil {
		t.Fatalf("scrape /metrics: %v\n%s", err, body)
	}
	return body
}

// metricLine returns the first exposition line that starts with prefix ("" when
// the series has no value line yet).
func metricLine(body, prefix string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	return ""
}

// requireStatsCollecting asserts the F2 observability contract against a real
// kernel: the watcher is collecting (the gauge is 1) and no read has failed.
// The negative half of the contract — the gauge dropping to 0 when a read fails
// and collection resuming afterwards — is only reachable by injecting a read
// failure, which is covered deterministically in
// internal/app/queue_overflow_recovery_test.go.
func requireStatsCollecting(t *testing.T, when string) {
	t.Helper()
	// One second of watch ticks is enough for the first successful read; poll
	// rather than assume the scrape happens after it.
	deadline := time.Now().Add(5 * time.Second)
	body := ""
	for {
		body = scrapeMetrics(t)
		if metricLine(body, "goshisen_queue_stats_available ") == "goshisen_queue_stats_available 1" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: queue-statistics gauge never read 1 (the watcher is not collecting)\n%s", when, body)
		}
		time.Sleep(200 * time.Millisecond)
	}
	// Only failed reads are counted; on a healthy kernel no phase has a value
	// line yet (the registry emits a counter's line only after it moves).
	if got := metricLine(body, "goshisen_queue_stats_read_errors_total{"); got != "" {
		t.Fatalf("%s: unexpected failed queue-statistics reads on a healthy kernel: %q", when, got)
	}
}

// queueOverflowTotal scrapes the daemon's metrics from inside the router
// namespace and returns the sum of both overflow causes (the watcher records
// kernel queue-full drops and userspace-backlog drops under the same metric).
func queueOverflowTotal(t *testing.T) int64 {
	t.Helper()
	body := scrapeMetrics(t)
	var total int64
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, "goshisen_queue_overflow_total{") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		n, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		total += n
	}
	return total
}

func waitForOverflowGrowth(t *testing.T, before int64, within time.Duration) int64 {
	t.Helper()
	deadline := time.Now().Add(within)
	last := before
	for time.Now().Before(deadline) {
		last = queueOverflowTotal(t)
		if last > before {
			return last
		}
		time.Sleep(250 * time.Millisecond)
	}
	return last
}
