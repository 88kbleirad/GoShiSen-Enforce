package integration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Privileged packet-level proof of the recovery contract
// (docs/design/policy-recovery.md): corrupted persistent state must not
// widen permissions. The configured file allows the probe's port; with a
// usable store the flow is forwarded (control), with a corrupted store it is
// dropped by the in-memory deny-all recovery policy.
//
// The allow rule matches only the original direction, so the reply needs the
// explicit ESTABLISHED/RELATED rule the lab's other allow tests use: an
// established match requires the connection to have been accepted first
// (internal/policy/engine.go), and the reply's ephemeral source port never
// matches the destination-port rule.

func allowProbePolicy(port int) string {
	return fmt.Sprintf(`version: 1
default_action: DROP
rules:
  - id: allow-probe
    action: ACCEPT
    protocol: tcp
    dst_port: %d
  - id: allow-estab
    action: ACCEPT
    protocol: tcp
    state: [ESTABLISHED, RELATED]
`, port)
}

// recoveryLogNeedle is the ERROR line the daemon logs when it enters
// deny-first recovery (app.enterRecovery).
const recoveryLogNeedle = "enforcing an in-memory deny-all policy"

// assertNoRecovery fails when a daemon that was supposed to enforce a usable
// stored policy entered deny-first recovery instead — otherwise a control
// failure would be misread as a blocked flow.
func assertNoRecovery(t *testing.T, logPath, what string) {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("%s: read daemon log: %v", what, err)
	}
	if strings.Contains(string(data), recoveryLogNeedle) {
		t.Fatalf("%s: the daemon entered deny-first recovery although the store was usable:\n%s", what, data)
	}
}

// watchDiagnostics dumps the daemon log and its packet counters when the test
// fails. A blocked flow and a queue whose packets were never verdicted look
// identical from the probe's side; the counters separate them
// (goshisen_packets_total says what was decided, goshisen_packets_by_state_total
// whether the kernel delivered conntrack attributes). Registered after
// startFirewallFull, so it runs before the daemon is stopped.
func watchDiagnostics(t *testing.T, fp *firewallProc) {
	t.Helper()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		if data, err := os.ReadFile(fp.logPath); err == nil {
			t.Logf("daemon log:\n%s", data)
		}
		out, err := commandInNs("gsh_fw", probeBin, "httpget", "127.0.0.1", "9090", "/metrics").CombinedOutput()
		if err != nil {
			t.Logf("metrics unavailable: %v: %s", err, out)
			return
		}
		var keep []string
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "goshisen_packets") {
				keep = append(keep, line)
			}
		}
		t.Logf("daemon counters:\n%s", strings.Join(keep, "\n"))
	})
}

// allowProbePolicy6 is the v6 counterpart of allowProbePolicy, stateless on
// purpose: on kernels whose nfnetlink_queue does not deliver conntrack
// attributes for IPv6, v6 packets arrive INVALID and only rules without a
// state matcher match them (SECURITY.md "Stateful IPv6"; the canonical
// stateful v6 pattern is proven end to end by the OpenWrt v6 E2E). Both
// directions are matched explicitly, so the handshake needs no conntrack.
func allowProbePolicy6(port int) string {
	return fmt.Sprintf(`version: 1
default_action: DROP
rules:
  - id: allow-probe-out
    action: ACCEPT
    protocol: tcp
    dst_port: %d
  - id: allow-probe-back
    action: ACCEPT
    protocol: tcp
    src_port: %d
`, port, port)
}

const denyAllPolicyDoc = "version: 1\ndefault_action: DROP\nrules: []\n"

// writeStore seeds a durable store with one policy version and, when
// pointer is non-empty, the active pointer's exact bytes.
func writeStore(t *testing.T, dir, version, policyDoc, pointer string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, version+".yaml"), []byte(policyDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if pointer != "" {
		if err := os.WriteFile(filepath.Join(dir, "active.json"), []byte(pointer), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func activePointer(version string) string {
	return fmt.Sprintf("{\"version\":%q,\"filename\":%q}\n", version, version+".yaml")
}

// stopDaemon signals a running daemon and waits so the next start can bind
// the same queue.
func stopDaemon(t *testing.T, fp *firewallProc) {
	t.Helper()
	_ = fp.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { _, _ = fp.cmd.Process.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = fp.cmd.Process.Kill()
		t.Fatal("daemon did not exit after SIGINT")
	}
}

// TestRecoveryDenyFirstV4 proves the IPv4 behaviour end to end.
func TestRecoveryDenyFirstV4(t *testing.T) {
	if reason := checkPrereqs(t); reason != "" {
		t.Skip(reason)
	}
	runLab(t, true)
	t.Cleanup(func() { runLab(t, false) })
	buildProbe(t)

	const port = 8443
	startProbe(t, "gsh_server", "tcp", port)
	allow := allowProbePolicy(port)
	file := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(file, []byte(allow), 0o644); err != nil {
		t.Fatal(err)
	}

	// Control: a usable store whose active policy allows the probe. This
	// proves the probe path itself works (no false "blocked" result).
	okStore := filepath.Join(t.TempDir(), "store-ok")
	writeStore(t, okStore, "1", allow, activePointer("1"))
	fp := startFirewallFull(t, allow, "--policy-dir", okStore)
	watchDiagnostics(t, fp)
	waitForDaemonReady(t, fp.logPath)
	assertNoRecovery(t, fp.logPath, "control")
	if rc, out := probe(t, "tcp", "10.99.1.2", port); rc != 0 || !strings.Contains(out, "CONNECTED") {
		t.Fatalf("control: the allowed flow was not forwarded (rc=%d): %s", rc, out)
	}
	stopDaemon(t, fp)

	// A usable store that DENIES while the configured file allows: the
	// stored policy is authoritative.
	denyStore := filepath.Join(t.TempDir(), "store-deny")
	writeStore(t, denyStore, "1", denyAllPolicyDoc, activePointer("1"))
	fp = startFirewallFull(t, allow, "--policy-dir", denyStore)
	watchDiagnostics(t, fp)
	waitForDaemonReady(t, fp.logPath)
	assertNoRecovery(t, fp.logPath, "stored deny-all")
	if rc, _ := probe(t, "tcp", "10.99.1.2", port); rc == 0 {
		t.Fatal("the configured file overrode the stored deny-all policy")
	}
	stopDaemon(t, fp)

	// Corruption: the configured file allows the flow, the store is
	// unusable. Deny-first must drop it — no widening.
	badStore := filepath.Join(t.TempDir(), "store-bad")
	writeStore(t, badStore, "1", allow, "{not json\n")
	fp = startFirewallFull(t, allow, "--policy-dir", badStore)
	watchDiagnostics(t, fp)
	waitForDaemonReady(t, fp.logPath)
	waitForLog(t, fp.logPath, "deny-first recovery in the log", recoveryLogNeedle)
	if rc, out := probe(t, "tcp", "10.99.1.2", port); rc == 0 {
		t.Fatalf("corrupted persistent state widened permissions: the probe connected although the recovery policy grants nothing: %s", out)
	}
	stopDaemon(t, fp)
}

// enableLabIPv6 gives the IPv4-only lab an IPv6 path: addresses on the same
// veths, default routes, and forwarding in the router namespace.
func enableLabIPv6(t *testing.T) {
	t.Helper()
	cmds := [][]string{
		{"gsh_fw", "ip", "-6", "addr", "add", "fd00:99:0::1/64", "dev", "gsh-fw0"},
		{"gsh_fw", "ip", "-6", "addr", "add", "fd00:99:1::1/64", "dev", "gsh-fw1"},
		{"gsh_client", "ip", "-6", "addr", "add", "fd00:99:0::2/64", "dev", "gsh-c0"},
		{"gsh_client", "ip", "-6", "route", "add", "default", "via", "fd00:99:0::1"},
		{"gsh_server", "ip", "-6", "addr", "add", "fd00:99:1::2/64", "dev", "gsh-s0"},
		{"gsh_server", "ip", "-6", "route", "add", "default", "via", "fd00:99:1::1"},
		{"gsh_fw", "sysctl", "-w", "net.ipv6.conf.all.forwarding=1"},
	}
	for _, c := range cmds {
		if out, err := runNs(t, c[0], c[1:]...); err != nil {
			t.Fatalf("enable IPv6 (%v): %v: %s", c, err, out)
		}
	}
}

// commandInNs builds an `ip netns exec <ns> <cmd...>` command.
func commandInNs(ns, name string, args ...string) *exec.Cmd {
	return exec.Command("ip", append([]string{"netns", "exec", ns, name}, args...)...)
}

// startProbe6 starts an IPv6 listener in a namespace.
func startProbe6(t *testing.T, ns string, port int) {
	t.Helper()
	cmd := commandInNs(ns, probeBin, "listen6", "tcp", fmt.Sprint(port))
	if err := cmd.Start(); err != nil {
		t.Fatalf("start IPv6 probe listener: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	waitForPort(t, ns, "tcp", port)
}

// TestRecoveryDenyFirstV6 proves the IPv6 behaviour end to end (the lab's
// own nftables table is IPv4-only, so the v6 verdict comes from the daemon's
// inet table and its queue_num+1 binding). The policy is stateless for the
// portability reason in allowProbePolicy6.
func TestRecoveryDenyFirstV6(t *testing.T) {
	if reason := checkPrereqs(t); reason != "" {
		t.Skip(reason)
	}
	runLab(t, true)
	t.Cleanup(func() { runLab(t, false) })
	buildProbe(t)
	enableLabIPv6(t)

	const port = 8444
	startProbe6(t, "gsh_server", port)
	allow := allowProbePolicy6(port)
	file := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(file, []byte(allow), 0o644); err != nil {
		t.Fatal(err)
	}

	// Control (v6): a usable store that allows the flow.
	okStore := filepath.Join(t.TempDir(), "store-ok6")
	writeStore(t, okStore, "1", allow, activePointer("1"))
	fp := startFirewallFull(t, allow, "--policy-dir", okStore)
	watchDiagnostics(t, fp)
	waitForDaemonReady(t, fp.logPath)
	assertNoRecovery(t, fp.logPath, "v6 control")
	if rc, out := probe(t, "tcp", "fd00:99:1::2", port); rc != 0 || !strings.Contains(out, "CONNECTED") {
		t.Fatalf("v6 control: the allowed flow was not forwarded (rc=%d): %s", rc, out)
	}
	stopDaemon(t, fp)

	// Corruption (v6): deny-first must drop the flow too.
	badStore := filepath.Join(t.TempDir(), "store-bad6")
	writeStore(t, badStore, "1", allow, "{not json\n")
	fp = startFirewallFull(t, allow, "--policy-dir", badStore)
	watchDiagnostics(t, fp)
	waitForDaemonReady(t, fp.logPath)
	waitForLog(t, fp.logPath, "deny-first recovery in the log", recoveryLogNeedle)
	if rc, out := probe(t, "tcp", "fd00:99:1::2", port); rc == 0 {
		t.Fatalf("corrupted persistent state widened IPv6 permissions: %s", out)
	}
	stopDaemon(t, fp)
}
