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
	stats, err := runNs(t, "gsh_fw", "cat", "/proc/net/netfilter/nfnetlink_queue")
	if err != nil {
		t.Fatalf("read queue stats: %v (%s)", err, stats)
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(stats, "\n") {
		if f := strings.Fields(line); len(f) == 9 {
			listed[f[0]] = true
		}
	}
	for _, q := range []string{"0", "1"} {
		if !listed[q] {
			t.Fatalf("queue %s not listed in nfnetlink_queue:\n%s", q, stats)
		}
	}

	before := queueOverflowTotal(t)
	if before != 0 {
		t.Logf("note: overflow counters start at %d (a previous run in this namespace?)", before)
	}

	// Phase 1: IPv4 overflow (queue 0). This is the pre-existing behaviour and
	// must keep working.
	stopFloodResume(t, "gsh_client", "10.99.1.2")
	v4 := waitForOverflowGrowth(t, before, 8*time.Second)
	if v4 <= before {
		t.Fatalf("IPv4 overflow did not reach the metric: before=%d after=%d", before, v4)
	}

	// Phase 2: IPv6 overflow (queue 1). Before the fix this delta was zero, so
	// the whole address family was invisible.
	stopFloodResume(t, "gsh_client", "fd00:99:1::2")
	v6 := waitForOverflowGrowth(t, v4, 8*time.Second)
	if v6 <= v4 {
		t.Fatalf("IPv6 overflow did not reach the metric: after IPv4=%d after IPv6=%d (queue 1 drops are invisible)", v4, v6)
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

// queueOverflowTotal scrapes the daemon's metrics from inside the router
// namespace and returns the sum of both overflow causes (the watcher records
// kernel queue-full drops and userspace-backlog drops under the same metric).
func queueOverflowTotal(t *testing.T) int64 {
	t.Helper()
	body, err := runNs(t, "gsh_fw", probeBin, "httpget", "tcp", "127.0.0.1", queueMetricsPort, "/metrics")
	if err != nil {
		t.Fatalf("scrape /metrics: %v\n%s", err, body)
	}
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
