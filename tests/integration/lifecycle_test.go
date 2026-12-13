// Phase 4 lifecycle verification (docs/design/phase4-reliability-investigation.md
// §4 rows 1-3, 13-14 and §7's "lifecycle tests still missing").
//
// These tests own the daemon's process lifecycle: they start, signal and wait
// for it themselves instead of registering a cleanup, because the exit path,
// the exit status and the resources left behind are the subject.
//
// Requires root (CAP_NET_ADMIN); skipped with an explicit reason otherwise.
package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// lifecyclePolicy allows one TCP flow and drops everything else, so both the
// "traffic flows" and "traffic is dropped" sides stay attributable.
const lifecyclePolicy = `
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

// buildLifecycleDaemon builds the daemon once per test so a restart loop does
// not pay for twenty builds.
func buildLifecycleDaemon(t *testing.T) string {
	t.Helper()
	root := repoRoot(t)
	bin := filepath.Join(t.TempDir(), "goshisen")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/goshisen")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build daemon: %v: %s", err, out)
	}
	return bin
}

type lifecycleDaemon struct {
	cmd     *exec.Cmd
	logPath string
}

// startLifecycleDaemon starts the daemon in the router namespace with the given
// policy file, policy store and log path (all reusable across restarts) and
// waits until the queue is bound.
func startLifecycleDaemon(t *testing.T, bin, polPath, storeDir, logPath string) *lifecycleDaemon {
	t.Helper()
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", "gsh_fw", bin,
		"--interface", "gsh-fw1",
		"--policy-file", polPath,
		"--policy-dir", storeDir,
		"--log-level", "debug")
	cmd.Dir = repoRoot(t)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	// The caller owns the shutdown; if the test fails early, kill it so the
	// next test starts from a clean namespace.
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})
	waitForDaemonReady(t, logPath)
	return &lifecycleDaemon{cmd: cmd, logPath: logPath}
}

// signal sends sig and waits for the process to exit, returning the exit error
// (nil for status 0) within the deadline.
func (d *lifecycleDaemon) signal(t *testing.T, sig os.Signal, within time.Duration) error {
	t.Helper()
	if err := d.cmd.Process.Signal(sig); err != nil {
		t.Fatalf("signal %v: %v", sig, err)
	}
	done := make(chan error, 1)
	go func() { done <- d.cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(within):
		_ = d.cmd.Process.Kill()
		t.Fatalf("daemon did not exit within %s after %v:\n%s", within, sig, mustReadLog(d.logPath))
		return nil
	}
}

// daemonPIDs returns the PIDs of daemon processes inside the router namespace.
func daemonPIDs(t *testing.T) []string {
	t.Helper()
	out, err := runNs(t, "gsh_fw", "pgrep", "-f", "goshisen")
	if err != nil {
		return nil // pgrep exits 1 when it matches nothing
	}
	var pids []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line != "" {
			pids = append(pids, line)
		}
	}
	return pids
}

// waitNoDaemonProcess polls until no daemon process is left in the namespace.
func waitNoDaemonProcess(t *testing.T, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if len(daemonPIDs(t)) == 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("daemon processes still alive %s after termination: %v", within, daemonPIDs(t))
}

// waitNoQueueRows polls until the kernel reports no NFQUEUE rows for the given
// queue numbers: the daemon's netlink sockets are the only thing keeping them
// listed, so their absence is the socket-cleanup evidence.
func waitNoQueueRows(t *testing.T, within time.Duration, queues ...int) {
	t.Helper()
	deadline := time.Now().Add(within)
	var last map[int]kernelQueueStats
	for time.Now().Before(deadline) {
		last = readKernelQueues(t)
		left := false
		for _, q := range queues {
			if _, ok := last[q]; ok {
				left = true
			}
		}
		if !left {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("queue rows for %v still present %s after termination: %v", queues, within, last)
}

// TestSigtermUnderTrafficIsFailClosedAndRecoverable sends the real SIGTERM while
// traffic is in flight and pins the documented shutdown contract: exit 0, the
// ordered shutdown, the hook left installed (fail-closed), no queue rows and no
// processes left, and enforcement back on a restart.
func TestSigtermUnderTrafficIsFailClosedAndRecoverable(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	polPath := firewallPolicy(t, lifecyclePolicy)
	bin := buildLifecycleDaemon(t)
	storeDir := filepath.Join(t.TempDir(), "policy_store")
	logPath := filepath.Join(t.TempDir(), "daemon.log")

	d := startLifecycleDaemon(t, bin, polPath, storeDir, logPath)
	if code, out := runStateProbe(t, "connect-echo", "tcp", "10.99.1.2", "8080"); code != 0 {
		t.Fatalf("pre-shutdown probe failed: %d %s", code, out)
	}

	// Traffic in flight: a client loop that keeps attempting an allowed
	// connection until it is told to stop, so the signal lands on a live flow.
	stopTraffic := make(chan struct{})
	trafficDone := make(chan int)
	go func() {
		attempts := 0
		for {
			select {
			case <-stopTraffic:
				trafficDone <- attempts
				return
			default:
			}
			_, _ = runStateProbe(t, "connect-echo", "tcp", "10.99.1.2", "8080")
			attempts++
		}
	}()
	time.Sleep(500 * time.Millisecond) // let the loop produce real traffic

	if err := d.signal(t, syscall.SIGTERM, 10*time.Second); err != nil {
		t.Fatalf("SIGTERM exit status: %v (want a clean exit 0)\n%s", err, mustReadLog(logPath))
	}
	close(stopTraffic)
	attempts := <-trafficDone
	if attempts == 0 {
		t.Fatal("no traffic was in flight when the signal was sent: the shutdown was not measured under load")
	}
	t.Logf("traffic attempts in flight around SIGTERM: %d", attempts)

	log := mustReadLog(logPath)
	// The documented order: signal, queue stopped with its final counters, hook
	// left in place. The counters line is the daemon's own end-of-run record.
	for _, needle := range []string{"shutdown signal received", "queue stopped; hook left in place (fail-closed)"} {
		if !strings.Contains(log, needle) {
			t.Fatalf("shutdown log missing %q:\n%s", needle, log)
		}
	}
	signalAt := strings.Index(log, "shutdown signal received")
	stoppedAt := strings.Index(log, "queue stopped; hook left in place")
	if signalAt < 0 || stoppedAt < 0 || signalAt > stoppedAt {
		t.Fatalf("shutdown ordering wrong (signal @%d, stopped @%d):\n%s", signalAt, stoppedAt, log)
	}

	// Fail-closed after exit: the queue rule is still installed, so a flow that
	// was allowed before can no longer be answered (nothing drains the queue).
	if out, err := runNs(t, "gsh_fw", "nft", "list", "table", "inet", "goshisen"); err != nil {
		t.Fatalf("hook was removed on shutdown, breaking the fail-closed contract: %v (%s)", err, out)
	}
	if code, out := runStateProbe(t, "connect-echo", "tcp", "10.99.1.2", "8080"); code == 0 {
		t.Fatalf("allowed flow still completes after the daemon exited (fail-open): %s", out)
	}
	if code, out := runStateProbe(t, "connect", "tcp", "10.99.1.2", "9999"); code == 0 {
		t.Fatalf("denied flow completes after the daemon exited: %s", out)
	}
	// The management plane is gone with the process: no stale 200.
	if out, err := runNs(t, "gsh_fw", probeBin, "httpget", "tcp", "127.0.0.1", "8080", "/readyz"); err == nil && strings.Contains(out, "HTTP 200") {
		t.Fatalf("readyz still answers 200 after exit: %s", out)
	}

	waitNoDaemonProcess(t, 5*time.Second)
	waitNoQueueRows(t, 5*time.Second, 0, 1)

	// Restart: enforcement comes back.
	d2 := startLifecycleDaemon(t, bin, polPath, storeDir, logPath)
	if code, out := runStateProbe(t, "connect-echo", "tcp", "10.99.1.2", "8080"); code != 0 {
		t.Fatalf("post-restart probe failed: %d %s", code, out)
	}
	if err := d2.signal(t, syscall.SIGTERM, 10*time.Second); err != nil {
		t.Fatalf("cleanup SIGTERM: %v", err)
	}
}

// TestTwentyRestartCyclesKeepResourcesBounded runs the daemon, stops it, and
// repeats twenty times, checking after every cycle that nothing accumulates:
// the queue rows and the daemon processes are gone, the store stays bounded (no
// orphan or temp files), and the restart-to-ready time does not drift.
func TestTwentyRestartCyclesKeepResourcesBounded(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	polPath := firewallPolicy(t, lifecyclePolicy)
	bin := buildLifecycleDaemon(t)
	storeDir := filepath.Join(t.TempDir(), "policy_store")
	logPath := filepath.Join(t.TempDir(), "daemon.log")

	const cycles = 20
	var (
		firstFds, lastFds int
		slowest           time.Duration
	)
	for i := range cycles {
		start := time.Now()
		d := startLifecycleDaemon(t, bin, polPath, storeDir, logPath)
		if took := time.Since(start); took > slowest {
			slowest = took
		}
		if code, out := runStateProbe(t, "connect-echo", "tcp", "10.99.1.2", "8080"); code != 0 {
			t.Fatalf("cycle %d: probe failed: %d %s", i+1, code, out)
		}

		// The daemon's own open FDs must not depend on the cycle number.
		fds := openFDs(t, d.cmd.Process.Pid)
		if i == 0 {
			firstFds = fds
		}
		lastFds = fds
		if fds > firstFds+5 {
			t.Fatalf("cycle %d: daemon holds %d FDs, first cycle held %d (descriptor growth across restarts)", i+1, fds, firstFds)
		}

		if err := d.signal(t, syscall.SIGTERM, 10*time.Second); err != nil {
			t.Fatalf("cycle %d: SIGTERM exit status: %v\n%s", i+1, err, mustReadLog(logPath))
		}
		waitNoDaemonProcess(t, 5*time.Second)
		waitNoQueueRows(t, 5*time.Second, 0, 1)
	}
	t.Logf("cycles=%d first_fds=%d last_fds=%d slowest_start=%s", cycles, firstFds, lastFds, slowest.Round(time.Millisecond))

	if slowest > 20*time.Second {
		t.Errorf("slowest restart-to-ready was %s; a bounded restart is part of the lifecycle contract", slowest)
	}
	// The store holds one immutable version per publish (one per start here)
	// plus the pointer: bounded, no orphans, no temp files.
	entries, err := os.ReadDir(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	versions, temps := 0, 0
	for _, e := range entries {
		switch {
		case strings.HasSuffix(e.Name(), ".yaml"):
			versions++
		case strings.Contains(e.Name(), ".tmp-"):
			temps++
		}
	}
	t.Logf("store: %d versions after %d cycles", versions, cycles)
	if versions > cycles+1 {
		t.Errorf("store holds %d version files after %d cycles: more publishes than starts", versions, cycles)
	}
	if temps != 0 {
		t.Errorf("store holds %d temp files: a failed write left debris", temps)
	}
}

// TestTerminationCleansUpQueuesAndSockets pins resource cleanup for both
// termination paths: SIGTERM (graceful) and SIGKILL (abrupt). Either way the
// daemon's netlink sockets and processes must be gone, while the hook stays in
// the kernel — that is what keeps forwarding fail-closed.
func TestTerminationCleansUpQueuesAndSockets(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	polPath := firewallPolicy(t, lifecyclePolicy)
	bin := buildLifecycleDaemon(t)
	storeDir := filepath.Join(t.TempDir(), "policy_store")

	for _, tc := range []struct {
		name string
		sig  os.Signal
	}{
		{"SIGTERM", syscall.SIGTERM},
		{"SIGKILL", syscall.SIGKILL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "daemon.log")
			d := startLifecycleDaemon(t, bin, polPath, storeDir, logPath)
			if code, out := runStateProbe(t, "connect-echo", "tcp", "10.99.1.2", "8080"); code != 0 {
				t.Fatalf("probe before %s failed: %d %s", tc.name, code, out)
			}
			if len(daemonPIDs(t)) == 0 {
				t.Fatalf("no daemon process found before %s", tc.name)
			}
			_ = d.signal(t, tc.sig, 10*time.Second)
			waitNoDaemonProcess(t, 5*time.Second)
			waitNoQueueRows(t, 5*time.Second, 0, 1)
			if out, err := runNs(t, "gsh_fw", "nft", "list", "table", "inet", "goshisen"); err != nil {
				t.Fatalf("hook gone after %s, breaking fail-closed forwarding: %v (%s)", tc.name, err, out)
			}
		})
	}
}

// TestOffloadTransitionUnderTraffic pins the documented offload contract while
// traffic is flowing: a flowtable appearing flips the observable state to
// active (with its warning) without breaking enforcement or readiness under the
// default (warn) policy, and removing it flips the state back.
//
// Bypass semantics (established flows skipping the queue while the flowtable is
// active) are documented, not asserted here: making a flow land in the
// flowtable requires a matching flow rule, which is the OpenWrt target's
// ruleset, and the enforce/refuse policies are covered by
// internal/app/offload_readiness_test.go and offload_signal_test.go.
func TestOffloadTransitionUnderTraffic(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	polPath := firewallPolicy(t, lifecyclePolicy)
	bin := buildLifecycleDaemon(t)
	storeDir := filepath.Join(t.TempDir(), "policy_store")
	logPath := filepath.Join(t.TempDir(), "daemon.log")
	d := startLifecycleDaemon(t, bin, polPath, storeDir, logPath)

	offloadOn := `
table inet gsh_offload {
	flowtable ft {
		hook ingress priority filter
		devices = { gsh-fw0, gsh-fw1 }
	}
}
`
	run := func(t *testing.T, kind, rules string) {
		t.Helper()
		cmd := exec.Command("ip", "netns", "exec", "gsh_fw", "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s flowtable: %v (%s)", kind, err, out)
		}
	}
	run(t, "install", offloadOn)
	defer func() {
		_ = exec.Command("ip", "netns", "exec", "gsh_fw", "nft", "delete", "table", "inet", "gsh_offload").Run()
	}()

	waitFlowOffloadState(t, 1, 25*time.Second)
	if log := mustReadLog(logPath); !strings.Contains(log, "flow offloading detected") {
		t.Errorf("the daemon did not report the detected flow offloading:\n%s", log)
	}
	// Enforcement and readiness are unchanged at the default policy: the gap is
	// reported, not silently accepted as safe.
	if code, out := runStateProbe(t, "connect-echo", "tcp", "10.99.1.2", "8080"); code != 0 {
		t.Fatalf("allowed flow failed while a flowtable was present: %d %s", code, out)
	}
	if code, out := runStateProbe(t, "connect", "tcp", "10.99.1.2", "9999"); code == 0 {
		t.Fatalf("denied flow completed while a flowtable was present: %s", out)
	}
	if !readyzOK(t) {
		t.Fatal("readyz stopped answering 200 under the default (warn) offload policy")
	}

	run(t, "delete", "table inet gsh_offload\n")
	exec.Command("ip", "netns", "exec", "gsh_fw", "nft", "delete", "table", "inet", "gsh_offload").Run()
	waitFlowOffloadState(t, 0, 25*time.Second)

	if err := d.signal(t, syscall.SIGTERM, 10*time.Second); err != nil {
		t.Fatalf("cleanup SIGTERM: %v", err)
	}
}

// lifecycleMetrics scraps the daemon's metrics from inside the router
// namespace. It is local to this file: the queue-metric test owns its own
// scrape helper, and the two must be able to land independently.
func lifecycleMetrics(t *testing.T) string {
	t.Helper()
	body, err := runNs(t, "gsh_fw", probeBin, "httpget", "tcp", "127.0.0.1", queueMetricsPort, "/metrics")
	if err != nil {
		t.Fatalf("scrape /metrics: %v\n%s", err, body)
	}
	return body
}

// lifecycleMetricLine returns the first exposition line with the given prefix
// ("" when the series has no value line).
func lifecycleMetricLine(body, prefix string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	return ""
}

// waitFlowOffloadState polls the daemon's metrics until
// goshisen_flow_offload_active reports the wanted value (the watcher polls every
// 10 s, so the bound is generous).
func waitFlowOffloadState(t *testing.T, want int, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	wantLine := "goshisen_flow_offload_active " + strconv.Itoa(want)
	for time.Now().Before(deadline) {
		body := lifecycleMetrics(t)
		if lifecycleMetricLine(body, "goshisen_flow_offload_active ") == wantLine {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("goshisen_flow_offload_active never became %d within %s:\n%s", want, within, lifecycleMetrics(t))
}

// readyzOK reports whether /readyz answers 200 inside the router namespace.
func readyzOK(t *testing.T) bool {
	t.Helper()
	out, err := runNs(t, "gsh_fw", probeBin, "httpget", "tcp", "127.0.0.1", "8080", "/readyz")
	return err == nil && strings.Contains(out, "HTTP 200")
}

// openFDs counts the daemon's open file descriptors on the host (the router
// namespace shares the PID namespace, so /proc is the same view).
func openFDs(t *testing.T, pid int) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("/proc", strconv.Itoa(pid), "fd"))
	if err != nil {
		t.Fatalf("read /proc/%d/fd: %v", pid, err)
	}
	return len(entries)
}
