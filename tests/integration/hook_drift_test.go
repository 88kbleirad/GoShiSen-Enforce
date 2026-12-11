// Hook-drift fault injection (Phase 4, F1).
//
// The daemon installs its nftables table once at startup and nothing
// re-verifies it afterwards (internal/app/app.go: installHook runs once;
// hook.Verify is only reachable from the `hook status` CLI). These tests
// measure what actually happens to traffic, readiness and the daemon when the
// application-owned table — or only its queue rules — disappears while the
// NFQUEUE sockets stay healthy.
//
// They characterize the current behaviour, so the remediation has a
// regression test to flip. Requires root (CAP_NET_ADMIN + nfnetlink_queue).
package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// driftPolicy allows the control port and drops everything else, so the
// denied-port listener below is refused only by the daemon's decision.
const driftPolicy = `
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

type driftDaemon struct {
	cmd     *exec.Cmd
	logPath string
}

// startDriftDaemon builds the daemon, runs it in the lab router namespace with
// the given arguments and returns it once the NFQUEUE is bound.
func startDriftDaemon(t *testing.T, args ...string) *driftDaemon {
	t.Helper()
	root := repoRoot(t)
	bin := filepath.Join(t.TempDir(), "goshisen")
	build := exec.Command("go", "build", "-o", bin, "./cmd/goshisen")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build daemon: %v: %s", err, out)
	}
	logPath := filepath.Join(t.TempDir(), "daemon.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	full := append([]string{"netns", "exec", "gsh_fw", bin}, args...)
	cmd := exec.Command("ip", full...)
	cmd.Dir = root
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	d := &driftDaemon{cmd: cmd, logPath: logPath}
	t.Cleanup(func() { d.stop(t) })
	waitForDaemonReady(t, logPath)
	return d
}

func (d *driftDaemon) stop(t *testing.T) {
	t.Helper()
	if d.cmd.Process == nil {
		return
	}
	_ = d.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { _, _ = d.cmd.Process.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = d.cmd.Process.Kill()
		<-done
	}
	d.cmd.Process = nil
}

func (d *driftDaemon) log() string { return mustReadLog(d.logPath) }

// driftHTTP fetches a path from the daemon's management listeners inside the
// router namespace and returns the "HTTP <code>" line, or "" when unreachable.
func driftHTTP(t *testing.T, port int, path string) string {
	t.Helper()
	out, err := runNs(t, "gsh_fw", probeBin, "httpget", "tcp", "127.0.0.1", strconv.Itoa(port), path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "HTTP ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "HTTP "))
		}
	}
	return ""
}

// driftVerdicts sums goshisen_packets_total (all labels) from /metrics: the
// daemon's own record of the packets it decided. A frozen value while traffic
// flows is attributable evidence that the packets bypass the daemon.
func driftVerdicts(t *testing.T) int64 {
	t.Helper()
	out, err := runNs(t, "gsh_fw", probeBin, "httpget", "tcp", "127.0.0.1", "9090", "/metrics")
	if err != nil {
		t.Fatalf("scrape /metrics: %v\n%s", err, out)
	}
	var total int64
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "goshisen_packets_total{") {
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

// driftQueueRows counts the NFQUEUE instances the kernel still reports in the
// router namespace: two means the daemon's sockets are bound and healthy.
func driftQueueRows(t *testing.T) int {
	t.Helper()
	out, err := runNs(t, "gsh_fw", "cat", "/proc/net/netfilter/nfnetlink_queue")
	if err != nil {
		t.Fatalf("read queue stats: %v (%s)", err, out)
	}
	rows := 0
	for _, line := range strings.Split(out, "\n") {
		if len(strings.Fields(line)) == 9 {
			rows++
		}
	}
	return rows
}

func driftAllowed(t *testing.T) (int, string) {
	t.Helper()
	return runStateProbe(t, "connect-echo", "tcp", "10.99.1.2", "8080")
}

func driftDenied(t *testing.T) (int, string) {
	t.Helper()
	return runStateProbe(t, "connect-echo", "tcp", "10.99.1.2", "9999")
}

// driftIsolate removes the lab's own queueing table (table ip gsh_lab, created
// by scripts/lab.sh): a deployment has only goshisen's table, and the lab
// fixture would otherwise keep queueing to queue 0 and mask the drift.
func driftIsolate(t *testing.T) {
	t.Helper()
	if out, err := runNs(t, "gsh_fw", "nft", "delete", "table", "ip", "gsh_lab"); err != nil {
		t.Fatalf("remove the lab fixture table: %v (%s)", err, out)
	}
}

func driftQueueRuleHandles(t *testing.T) []string {
	t.Helper()
	out, err := runNs(t, "gsh_fw", "nft", "-a", "list", "chain", "inet", "goshisen", "forward")
	if err != nil {
		t.Fatalf("list the queue rules: %v (%s)", err, out)
	}
	var handles []string
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "queue to") {
			continue
		}
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "#" && i+2 < len(fields) && fields[i+1] == "handle" {
				handles = append(handles, fields[i+2])
			}
		}
	}
	return handles
}

// assertStillQueueing is the baseline every drift test starts from: the allowed
// flow completes, the denied flow is refused, both management endpoints answer
// and the kernel reports both queue instances.
func assertStillQueueing(t *testing.T) {
	t.Helper()
	if code, out := driftAllowed(t); code != 0 {
		t.Fatalf("allowed flow failed before any drift: %d %s", code, out)
	}
	if code, out := driftDenied(t); code == 0 {
		t.Fatalf("denied flow passed before any drift: %s", out)
	}
	if got := driftHTTP(t, 8080, "/readyz"); got != "200" {
		t.Fatalf("readyz = %q before any drift, want 200", got)
	}
	if got := driftHTTP(t, 8080, "/healthz"); got != "200" {
		t.Fatalf("healthz = %q before any drift, want 200", got)
	}
	if rows := driftQueueRows(t); rows != 2 {
		t.Fatalf("queue rows = %d before any drift, want 2 (the v4 and v6 instances)", rows)
	}
}

// TestHookDriftLosesEnforcementAndKeepsReadiness is F1's reproduction: deleting
// the application-owned table leaves the daemon healthy and "ready" while the
// denied flow starts to pass. It then restarts the daemon and measures how long
// enforcement takes to come back.
func TestHookDriftLosesEnforcementAndKeepsReadiness(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "9999")
	driftIsolate(t)

	pol := firewallPolicy(t, driftPolicy)
	args := []string{"--interface", "gsh-fw1", "--policy-file", pol,
		"--policy-dir", filepath.Join(t.TempDir(), "store"), "--log-level", "debug"}
	d := startDriftDaemon(t, args...)
	assertStillQueueing(t)

	verdictsBefore := driftVerdicts(t)

	// The fault: the application-owned table disappears.
	if out, err := runNs(t, "gsh_fw", "nft", "delete", "table", "inet", "goshisen"); err != nil {
		t.Fatalf("delete the application table: %v (%s)", err, out)
	}

	// The daemon is untouched: both queue instances still bound.
	if rows := driftQueueRows(t); rows != 2 {
		t.Fatalf("queue rows = %d after the table was deleted, want 2 (sockets must stay healthy)", rows)
	}

	// The denied flow now passes — with a live listener answering it, so this is
	// attributable packet evidence, not a connect timeout.
	code, out := driftDenied(t)
	if code != 0 {
		t.Fatalf("denied flow still refused after the table was deleted (%d %s): the drift did not remove enforcement, so this test no longer characterizes F1", code, out)
	}
	t.Logf("F1: denied flow PASSED after deleting table inet goshisen (%s)", strings.TrimSpace(out))

	// No verdicts for it: the daemon never saw the packet.
	time.Sleep(1500 * time.Millisecond)
	if after := driftVerdicts(t); after != verdictsBefore {
		t.Fatalf("goshisen_packets_total moved from %d to %d after the drift; the daemon must not be deciding the flow", verdictsBefore, after)
	}

	// Readiness and liveness stay green across more than one offload watcher
	// tick (10 s): there is no detection.
	time.Sleep(12 * time.Second)
	if got := driftHTTP(t, 8080, "/readyz"); got != "200" {
		t.Fatalf("readyz = %q after the drift, want 200 (the stale-readiness defect this test pins)", got)
	}
	if got := driftHTTP(t, 8080, "/healthz"); got != "200" {
		t.Fatalf("healthz = %q after the drift, want 200", got)
	}
	t.Logf("F1: denial of service undetected for >12 s (readiness still 200); daemon log tail:\n%s", tailLines(d.log(), 8))

	// Measure recovery: a restart reinstalls the table (the documented path).
	d.stop(t)
	restart := time.Now()
	d2 := startDriftDaemon(t, args...)
	deadline := restart.Add(30 * time.Second)
	for {
		code, out := driftDenied(t)
		if code != 0 {
			t.Logf("F1: enforcement restored %v after restart", time.Since(restart).Round(time.Millisecond))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("denied flow still passes %v after restart: %s", time.Since(restart), out)
		}
		time.Sleep(1100 * time.Millisecond)
	}
	if code, out := driftAllowed(t); code != 0 {
		t.Fatalf("allowed flow failed after recovery: %d %s", code, out)
	}
	if got := driftHTTP(t, 8080, "/readyz"); got != "200" {
		t.Fatalf("readyz = %q after recovery, want 200", got)
	}
	d2.stop(t)
}

// TestHookDriftQueueRuleOnlyIsScopeDependent removes only the queue rules and
// keeps the chain: the consequence then depends on the hook scope — forward-all
// keeps dropping (the chain policy), openwrt accepts (policy accept), i.e. the
// same drift is fail-closed or fail-open depending on deployment.
func TestHookDriftQueueRuleOnlyIsScopeDependent(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)

	cases := []struct {
		name     string
		scope    string
		wantPass bool
	}{
		{name: "forward-all-keeps-dropping", scope: "forward-all", wantPass: false},
		{name: "openwrt-scope-fails-open", scope: "openwrt", wantPass: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runLab(t, true)
			defer runLab(t, false)
			startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
			startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "9999")
			driftIsolate(t)

			pol := firewallPolicy(t, driftPolicy)
			cfg := filepath.Join(t.TempDir(), "goshisen.yaml")
			cfgBody := "interface: gsh-fw1\n" +
				"policy_file: " + pol + "\n" +
				"policy_dir: " + filepath.Join(t.TempDir(), "store") + "\n" +
				"log_level: debug\n" +
				"hook_scope: " + tc.scope + "\n"
			if err := os.WriteFile(cfg, []byte(cfgBody), 0o600); err != nil {
				t.Fatal(err)
			}
			startDriftDaemon(t, "--config", cfg)
			assertStillQueueing(t)
			verdictsBefore := driftVerdicts(t)

			handles := driftQueueRuleHandles(t)
			if len(handles) != 2 {
				t.Fatalf("queue rule handles = %v, want the two rules (v4 and v6)", handles)
			}
			for _, h := range handles {
				if out, err := runNs(t, "gsh_fw", "nft", "delete", "rule", "inet", "goshisen", "forward", "handle", h); err != nil {
					t.Fatalf("delete queue rule handle %s: %v (%s)", h, err, out)
				}
			}

			code, out := driftDenied(t)
			passed := code == 0
			if passed != tc.wantPass {
				t.Fatalf("denied flow passed=%v after removing the queue rules, want %v (%s)", passed, tc.wantPass, out)
			}
			t.Logf("F1/%s: denied flow passed=%v after the queue rules were removed", tc.scope, passed)

			// Either way the daemon is bypassed: no new verdicts.
			time.Sleep(1500 * time.Millisecond)
			if after := driftVerdicts(t); after != verdictsBefore {
				t.Fatalf("goshisen_packets_total moved from %d to %d after the queue rules were removed", verdictsBefore, after)
			}
			// And readiness cannot tell the difference.
			if got := driftHTTP(t, 8080, "/readyz"); got != "200" {
				t.Fatalf("readyz = %q, want 200 (stale readiness after queue-rule drift)", got)
			}
			if rows := driftQueueRows(t); rows != 2 {
				t.Fatalf("queue rows = %d, want 2 (sockets healthy, hook gone)", rows)
			}
		})
	}
}

// TestFirewallFlushRemovesEnforcement is the reload case: an aggressive
// `nft flush ruleset` in the router namespace removes the application table
// together with everything else, and enforcement stops.
func TestFirewallFlushRemovesEnforcement(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "9999")
	driftIsolate(t)

	// A foreign table that the flush must also remove: proof the flush really
	// ran, and the pattern TestHookCleanupScope already uses.
	if out, err := runNs(t, "gsh_fw", "nft", "add", "table", "inet", "drift_foreign"); err != nil {
		t.Fatalf("add foreign table: %v (%s)", err, out)
	}

	pol := firewallPolicy(t, driftPolicy)
	args := []string{"--interface", "gsh-fw1", "--policy-file", pol,
		"--policy-dir", filepath.Join(t.TempDir(), "store"), "--log-level", "debug"}
	startDriftDaemon(t, args...)
	assertStillQueueing(t)

	if out, err := runNs(t, "gsh_fw", "nft", "flush", "ruleset"); err != nil {
		t.Fatalf("flush the router ruleset: %v (%s)", err, out)
	}
	if out, err := runNs(t, "gsh_fw", "nft", "list", "tables"); err != nil {
		t.Fatalf("list tables: %v (%s)", err, out)
	} else if strings.Contains(out, "drift_foreign") || strings.Contains(out, "goshisen") {
		t.Fatalf("flush left tables behind: %s", out)
	}

	code, out := driftDenied(t)
	if code != 0 {
		t.Fatalf("denied flow still refused after the flush (%d %s)", code, out)
	}
	t.Logf("F1/flush: denied flow PASSED after `nft flush ruleset` (%s)", strings.TrimSpace(out))
	if got := driftHTTP(t, 8080, "/readyz"); got != "200" {
		t.Fatalf("readyz = %q after the flush, want 200 (stale readiness)", got)
	}
	if rows := driftQueueRows(t); rows != 2 {
		t.Fatalf("queue rows = %d after the flush, want 2 (sockets healthy, hook gone)", rows)
	}
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
