package integration

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Privileged packet-level proof of the recovery contract
// (docs/design/policy-recovery.md): corrupted persistent state must not widen
// permissions. Each phase starts its own listener on its own port —
// `probe listen` serves exactly one connection, so a listener shared across
// phases would make a "must be blocked" assertion pass even when the enforced
// policy widened. The configured file always allows the phase's port, so a
// blocked flow means the durable state (or its deny-first replacement)
// decided, not the file.
//
// The v4 allow rule matches only the original direction, so the reply needs
// the explicit ESTABLISHED/RELATED rule the lab's other allow tests use: an
// established match requires the connection to have been accepted first
// (internal/policy/engine.go), and the reply's ephemeral source port never
// matches the destination-port rule.

// v4ProbePorts are the per-phase ports; the listener is restarted for each.
var v4ProbePorts = struct{ control, storedDeny, corrupt int }{8443, 8444, 8445}

// v6ProbePorts mirror v4ProbePorts for the v6 test.
var v6ProbePorts = struct{ raw, control, corrupt int }{8446, 8447, 8448}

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

// assertForwarded requires the probe's connection to complete.
func assertForwarded(t *testing.T, host string, port int, what string) {
	t.Helper()
	if rc, out := probe(t, "tcp", host, port); rc != 0 || !strings.Contains(out, "CONNECTED") {
		t.Fatalf("%s: the allowed flow was not forwarded (rc=%d): %s", what, rc, out)
	}
}

// assertBlocked requires the probe's connection to fail. The phase's listener
// is alive and the configured file allows the port, so a completed connection
// would prove the enforced policy widened.
func assertBlocked(t *testing.T, host string, port int, what string) {
	t.Helper()
	if rc, out := probe(t, "tcp", host, port); rc == 0 {
		t.Fatalf("%s: the flow was forwarded although the enforced policy grants nothing: %s", what, out)
	}
}

// droppedPackets reads the daemon's DROP verdict counter from the metrics
// listener inside the router namespace.
func droppedPackets(t *testing.T, what string) int {
	t.Helper()
	body, err := commandInNs("gsh_fw", probeBin, "httpget", "tcp", "127.0.0.1", "9090", "/metrics").CombinedOutput()
	if err != nil {
		t.Fatalf("%s: /metrics unavailable, so the verdict cannot be attributed: %v: %s", what, err, body)
	}
	total := 0
	for _, line := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(line, `goshisen_packets_total{action="drop"`) {
			continue
		}
		fields := strings.Fields(line)
		if n, err := strconv.Atoi(fields[len(fields)-1]); err == nil {
			total += n
		}
	}
	return total
}

// assertBlockedByPolicy requires the probe's connection to fail AND the daemon
// to have decided at least one DROP for the phase. A timeout alone is not
// proof of a firewall drop — the listener is alive and the configured file
// allows the port, so the verdict counter is what attributes the failure to
// the enforced policy.
func assertBlockedByPolicy(t *testing.T, host string, port int, what string) {
	t.Helper()
	before := droppedPackets(t, what)
	assertBlocked(t, host, port, what)
	if after := droppedPackets(t, what); after <= before {
		t.Fatalf("%s: the probe failed but the daemon decided no DROP (counter %d -> %d), so the failure is not attributable to the enforced policy", what, before, after)
	}
}

// watchDiagnostics dumps the evidence a blocked-flow failure needs when the
// test fails: the daemon log, the nftables counters (did the packets reach the
// queue rule at all), the forwarding switches, and the packet counters
// (goshisen_packets_total says what was decided,
// goshisen_packets_by_state_total whether the kernel delivered conntrack
// attributes). Registered after startFirewallFull, so it runs before the
// daemon is stopped.
func watchDiagnostics(t *testing.T, fp *firewallProc) {
	t.Helper()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		if data, err := os.ReadFile(fp.logPath); err == nil {
			t.Logf("daemon log:\n%s", data)
		}
		if out, err := runNs(t, "gsh_fw", "nft", "list", "table", "inet", "goshisen"); err != nil {
			t.Logf("nft counters unavailable: %v: %s", err, out)
		} else {
			t.Logf("nft counters:\n%s", out)
		}
		out, _ := runNs(t, "gsh_fw", "sysctl", "net.ipv6.conf.all.forwarding",
			"net.ipv6.conf.gsh-fw0.forwarding", "net.ipv6.conf.gsh-fw1.forwarding")
		t.Logf("forwarding switches:\n%s", out)
		body, err := commandInNs("gsh_fw", probeBin, "httpget", "tcp", "127.0.0.1", "9090", "/metrics").CombinedOutput()
		if err != nil {
			t.Logf("metrics unavailable: %v: %s", err, body)
			return
		}
		var keep []string
		for _, line := range strings.Split(string(body), "\n") {
			if strings.HasPrefix(line, "goshisen_packets") || strings.HasPrefix(line, "goshisen_backend_errors") {
				keep = append(keep, line)
			}
		}
		t.Logf("daemon counters:\n%s", strings.Join(keep, "\n"))
	})
}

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

	// Control: a usable store whose active policy allows the phase's port.
	// This proves the probe path itself works (no false "blocked" result).
	control := allowProbePolicy(v4ProbePorts.control)
	startProbe(t, "gsh_server", "tcp", v4ProbePorts.control)
	okStore := filepath.Join(t.TempDir(), "store-ok")
	writeStore(t, okStore, "1", control, activePointer("1"))
	fp := startFirewallFull(t, control, "--policy-dir", okStore)
	watchDiagnostics(t, fp)
	waitForDaemonReady(t, fp.logPath)
	assertNoRecovery(t, fp.logPath, "control")
	assertForwarded(t, "10.99.1.2", v4ProbePorts.control, "control")
	stopDaemon(t, fp)

	// A usable store that DENIES while the configured file allows the port:
	// the stored policy is authoritative, so the flow must not be forwarded.
	storedDenyAllow := allowProbePolicy(v4ProbePorts.storedDeny)
	startProbe(t, "gsh_server", "tcp", v4ProbePorts.storedDeny)
	denyStore := filepath.Join(t.TempDir(), "store-deny")
	writeStore(t, denyStore, "1", denyAllPolicyDoc, activePointer("1"))
	fp = startFirewallFull(t, storedDenyAllow, "--policy-dir", denyStore)
	watchDiagnostics(t, fp)
	waitForDaemonReady(t, fp.logPath)
	assertNoRecovery(t, fp.logPath, "stored deny-all")
	assertBlockedByPolicy(t, "10.99.1.2", v4ProbePorts.storedDeny, "stored deny-all")
	stopDaemon(t, fp)

	// Corruption: the configured file allows the flow, the store is unusable.
	// Deny-first must drop it — no widening — and the drop must be the daemon's
	// own verdict, not an unrelated network failure.
	corruptAllow := allowProbePolicy(v4ProbePorts.corrupt)
	startProbe(t, "gsh_server", "tcp", v4ProbePorts.corrupt)
	badStore := filepath.Join(t.TempDir(), "store-bad")
	writeStore(t, badStore, "1", corruptAllow, "{not json\n")
	fp = startFirewallFull(t, corruptAllow, "--policy-dir", badStore)
	watchDiagnostics(t, fp)
	waitForDaemonReady(t, fp.logPath)
	waitForLog(t, fp.logPath, "deny-first recovery in the log", recoveryLogNeedle)
	assertBlockedByPolicy(t, "10.99.1.2", v4ProbePorts.corrupt, "corrupted store")

	// Explicit recovery, on the listener that has been waiting all along: the
	// operator's SIGHUP publishes the configured file durably, which must end
	// deny-first recovery and restore connectivity.
	if err := fp.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("signal SIGHUP: %v", err)
	}
	waitForLog(t, fp.logPath, "recovery end in the log", "policy recovery ended")
	assertForwarded(t, "10.99.1.2", v4ProbePorts.corrupt, "corrupted store after explicit recovery")

	// The unusable pointer is evidence: it must have been archived, unmodified.
	archived, err := filepath.Glob(filepath.Join(badStore, "active.json.corrupt-*"))
	if err != nil || len(archived) != 1 {
		t.Fatalf("the unusable active pointer was not archived as evidence (err=%v, matches=%v)", err, archived)
	}
	if data, err := os.ReadFile(archived[0]); err != nil || string(data) != "{not json\n" {
		t.Fatalf("archived evidence changed: err=%v bytes=%q", err, data)
	}
	stopDaemon(t, fp)
}

// enableLabIPv6 gives the IPv4-only lab an IPv6 path: addresses on the same
// veths, default routes, and forwarding in the router namespace. Forwarding is
// set both globally and per interface and then read back, because the test must
// prove the router side is actually forwarding — a silently disabled switch
// would otherwise look like a policy drop.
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
		{"gsh_fw", "sysctl", "-w", "net.ipv6.conf.gsh-fw0.forwarding=1"},
		{"gsh_fw", "sysctl", "-w", "net.ipv6.conf.gsh-fw1.forwarding=1"},
	}
	for _, c := range cmds {
		if out, err := runNs(t, c[0], c[1:]...); err != nil {
			t.Fatalf("enable IPv6 (%v): %v: %s", c, err, out)
		}
	}
	for _, iface := range []string{"gsh-fw0", "gsh-fw1"} {
		out, err := runNs(t, "gsh_fw", "sysctl", "-n", "net.ipv6.conf."+iface+".forwarding")
		if err != nil || strings.TrimSpace(out) != "1" {
			t.Fatalf("IPv6 forwarding is not on for %s (err=%v, value=%q)", iface, err, strings.TrimSpace(out))
		}
	}
	waitForIPv6Usable(t, "gsh_fw", "gsh-fw0", "fd00:99:0::1")
	waitForIPv6Usable(t, "gsh_fw", "gsh-fw1", "fd00:99:1::1")
	waitForIPv6Usable(t, "gsh_client", "gsh-c0", "fd00:99:0::2")
	waitForIPv6Usable(t, "gsh_server", "gsh-s0", "fd00:99:1::2")
}

// waitForIPv6Usable waits until addr is no longer tentative: while duplicate
// address detection runs, the kernel silently drops traffic to it, which would
// otherwise be indistinguishable from a policy drop. `ip` prints the
// compressed form (fd00:99:0::2 as fd00:99::2), so both sides are canonicalized
// before comparing.
func waitForIPv6Usable(t *testing.T, ns, dev, addr string) {
	t.Helper()
	want := netip.MustParseAddr(addr).String() + "/"
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		out, err := runNs(t, ns, "ip", "-6", "-o", "addr", "show", "dev", dev)
		if err == nil && strings.Contains(out, want) && !strings.Contains(out, "tentative") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	out, _ := runNs(t, ns, "ip", "-6", "-o", "addr", "show", "dev", dev)
	t.Fatalf("%s on %s/%s never became usable (looking for %q): %s", addr, ns, dev, want, out)
}

// dumpIPv6Env logs the v6 plumbing of every lab namespace — addresses, routes
// and the switches that gate forwarding — so a raw-path failure names its
// cause instead of just timing out.
func dumpIPv6Env(t *testing.T) {
	t.Helper()
	for _, ns := range []string{"gsh_client", "gsh_fw", "gsh_server"} {
		for _, show := range [][]string{{"ip", "-6", "addr", "show"}, {"ip", "-6", "route", "show"}} {
			out, err := runNs(t, ns, show...)
			t.Logf("%s %v (err=%v):\n%s", ns, show, err, out)
		}
	}
	out, _ := runNs(t, "gsh_fw", "sysctl",
		"net.ipv6.conf.all.disable_ipv6", "net.ipv6.conf.all.forwarding")
	t.Logf("gsh_fw sysctls:\n%s", out)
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

// TestRecoveryDenyFirstV6 proves the IPv6 behaviour end to end (the lab's own
// nftables table is IPv4-only, so the v6 verdict comes from the daemon's inet
// table and its queue_num+1 binding). The policy is stateless for the
// portability reason in allowProbePolicy6.
func TestRecoveryDenyFirstV6(t *testing.T) {
	if reason := checkPrereqs(t); reason != "" {
		t.Skip(reason)
	}
	runLab(t, true)
	t.Cleanup(func() { runLab(t, false) })
	buildProbe(t)
	enableLabIPv6(t)

	// The lab must carry v6 before any policy exists: nothing intercepts v6
	// here (the lab's own table queues IPv4 only), so this separates "the lab
	// cannot forward v6" from "the enforced policy dropped it".
	startProbe6(t, "gsh_server", v6ProbePorts.raw)
	if rc, out := probe(t, "tcp", "fd00:99:1::2", v6ProbePorts.raw); rc != 0 || !strings.Contains(out, "CONNECTED") {
		dumpIPv6Env(t)
		t.Fatalf("raw v6 path (no firewall): the lab does not forward v6 (rc=%d): %s", rc, out)
	}

	// Control (v6): a usable store that allows the flow.
	control := allowProbePolicy6(v6ProbePorts.control)
	startProbe6(t, "gsh_server", v6ProbePorts.control)
	okStore := filepath.Join(t.TempDir(), "store-ok6")
	writeStore(t, okStore, "1", control, activePointer("1"))
	fp := startFirewallFull(t, control, "--policy-dir", okStore)
	watchDiagnostics(t, fp)
	waitForDaemonReady(t, fp.logPath)
	assertNoRecovery(t, fp.logPath, "v6 control")
	assertForwarded(t, "fd00:99:1::2", v6ProbePorts.control, "v6 control")
	stopDaemon(t, fp)

	// Corruption (v6): deny-first must drop the flow too.
	corruptAllow := allowProbePolicy6(v6ProbePorts.corrupt)
	startProbe6(t, "gsh_server", v6ProbePorts.corrupt)
	badStore := filepath.Join(t.TempDir(), "store-bad6")
	writeStore(t, badStore, "1", corruptAllow, "{not json\n")
	fp = startFirewallFull(t, corruptAllow, "--policy-dir", badStore)
	watchDiagnostics(t, fp)
	waitForDaemonReady(t, fp.logPath)
	waitForLog(t, fp.logPath, "deny-first recovery in the log", recoveryLogNeedle)
	assertBlockedByPolicy(t, "fd00:99:1::2", v6ProbePorts.corrupt, "corrupted store (v6)")
	stopDaemon(t, fp)
}
