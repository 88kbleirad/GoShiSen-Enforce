package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Like allowProbePolicy6, don't require the kernel to attach IPv6 CT info.
const driftDualPolicy = driftPolicy + `  - id: allow-v6-out
    action: ACCEPT
    protocol: tcp
    dst: fd00:99:1::/64
    dst_port: 8080
  - id: allow-v6-back
    action: ACCEPT
    protocol: tcp
    src: fd00:99:1::/64
    src_port: 8080
`

var ownershipHosts = []string{"10.99.1.2", "fd00:99:1::2"}

func ownershipLab(t *testing.T) []string {
	t.Helper()
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	t.Cleanup(func() { runLab(t, false) })
	driftIsolate(t)
	for _, port := range []string{"8080", "9999"} {
		startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", port)
	}
	ownershipControls(t)
	return driftDaemonArgs(t, firewallPolicy(t, driftDualPolicy))
}

func ownershipControls(t *testing.T) {
	t.Helper()
	enableLabIPv6(t)
	driftApply(t, `table inet fw4 {
 chain forward {
  type filter hook forward priority filter; policy accept;
  counter comment "fw4"
 }
}
table ip goshisen {
 chain other4 { counter; }
}
table ip6 goshisen {
 chain other6 { counter; }
}
`)
	for _, host := range ownershipHosts {
		for _, port := range []string{"8080", "9999"} {
			ownershipProbe(t, host, port, true)
		}
	}
}

func ownershipProbe(t *testing.T, host, port string, pass bool) {
	t.Helper()
	// Allow the lab's normal TCP handshake deadline on positive controls.
	// Only negative probes intentionally wait out their entire deadline.
	args := []string{"connect", "tcp", host, port}
	if !pass {
		args = append(args, "1s")
	}
	code, out := runStateProbe(t, args...)
	if pass && (code != 0 || !strings.Contains(out, "CONNECTED")) || !pass && (code != 1 || !strings.Contains(out, "i/o timeout")) {
		t.Fatalf("%s port %s want pass=%v got %d: %s", host, port, pass, code, out)
	}
}

func ownershipTraffic(t *testing.T) {
	t.Helper()
	for _, host := range ownershipHosts {
		before := driftVerdicts(t)
		ownershipProbe(t, host, "8080", true)
		if driftVerdicts(t) <= before {
			t.Fatalf("%s passed without a verdict", host)
		}
		ownershipDrop(t, host, "9999")
	}
}

func ownershipDrop(t *testing.T, host, port string) {
	t.Helper()
	before := droppedPackets(t, host)
	ownershipProbe(t, host, port, false)
	if droppedPackets(t, host) <= before {
		t.Fatalf("%s:%s failed without a DROP", host, port)
	}
}

type nftSnapshot string

func ownershipSnapshot(t *testing.T) nftSnapshot {
	t.Helper()
	out, err := runNs(t, "gsh_fw", "nft", "-a", "list", "ruleset")
	if err != nil {
		t.Fatal(err, out)
	}
	return nftSnapshot(driftNormalize(out))
}

func (s nftSnapshot) assertUnchanged(t *testing.T) {
	t.Helper()
	if after := ownershipSnapshot(t); after != s {
		t.Fatalf("ruleset changed:\n%s\nnow:\n%s", s, after)
	}
}

var targetBlock = regexp.MustCompile(`(?ms)^table inet goshisen \{.*?^\}\n?`)
var tableHandle = regexp.MustCompile(`(?m)^table inet goshisen \{\s*# handle ([1-9][0-9]*)`)

func ownershipNeighbors(t *testing.T) nftSnapshot {
	t.Helper()
	return nftSnapshot(targetBlock.ReplaceAllString(string(ownershipSnapshot(t)), ""))
}

func (s nftSnapshot) assertNeighbors(t *testing.T) {
	t.Helper()
	if after := ownershipNeighbors(t); after != s {
		t.Fatalf("unrelated tables changed:\n%s\nnow:\n%s", s, after)
	}
}

func ownershipHandle(t *testing.T) string {
	t.Helper()
	rules := string(ownershipSnapshot(t))
	m := tableHandle.FindStringSubmatch(rules)
	if m == nil {
		t.Fatalf("missing target handle:\n%s", rules)
	}
	return m[1]
}

func assertReplaced(t *testing.T, old string) {
	t.Helper()
	if ownershipHandle(t) == old || driftQueueRuleCount(t) != 2 {
		t.Fatalf("replacement of handle %s missing:\n%s", old, ownershipSnapshot(t))
	}
}

func ownershipReady(t *testing.T, ready bool) {
	t.Helper()
	code, want := "503", 0
	if ready {
		code, want = "200", 1
	}
	driftWaitFor(t, "hook state and /readyz "+code, 25*time.Second, func() bool {
		return driftHTTP(t, 8080, "/readyz") == code && driftHookPresent(t) == want
	})
	if driftQueueRows(t) != 2 || driftHTTP(t, 8080, "/healthz") != "200" {
		t.Fatal("queue backend or liveness lost")
	}
}

const ownershipRefusal = "refusing to write table inet goshisen"
const removeTarget = "delete table inet goshisen\n"

func refuseOwnership(t *testing.T, g *nftGate, args []string) {
	t.Helper()
	before := ownershipSnapshot(t)
	log := ownershipCLI(t, g.path, false, args...)
	if !strings.Contains(log, ownershipRefusal) || !strings.Contains(log, "enforcement unconfirmed") || strings.Contains(log, "NFQUEUE bound") || driftQueueRows(t) != 0 {
		t.Fatalf("expected refusal before binding:\n%s", log)
	}
	before.assertUnchanged(t)
	for _, op := range []string{"cleanup", "guard"} {
		ownershipCLI(t, g.path, false, "hook", op)
		before.assertUnchanged(t)
	}
	g.assertWrites(t, 0)
}

// C5. Preflight has no authority, failed verification keeps the installed
// path serving, and a later outage cannot authorize even a missing hook.
func TestHookUnverifiableObservationIsReportedAndNeverWritten(t *testing.T) {
	args := ownershipLab(t)
	neighbors := ownershipNeighbors(t)
	ownershipCLI(t, "", true, "hook", "guard")
	for _, fault := range []string{"error", "malformed", "truncated", "nohandle", "timeout"} {
		t.Run("preflight-"+fault, func(t *testing.T) {
			g := newNftGate(t)
			g.fault(t, fault)
			refuseOwnership(t, g, args)
		})
	}
	ownershipCLI(t, "", true, "hook", "cleanup")
	t.Run("verification", func(t *testing.T) {
		g := newNftGate(t)
		g.fault(t, "verification")
		d := startDriftDaemonEnv(t, g.path, args...)
		ownershipReady(t, false)
		ownershipTraffic(t)
		if !strings.Contains(d.log(), "hook installed but not verified") {
			t.Fatal(d.log())
		}
		before := ownershipSnapshot(t)
		g.fault(t, "")
		ownershipReady(t, true)
		before.assertUnchanged(t)
		g.assertWrites(t, 1)
	})
	t.Run("later-outage", func(t *testing.T) {
		g := newNftGate(t)
		d := startDriftDaemonEnv(t, g.path, args...)
		ownershipReady(t, true)
		g.fault(t, "error")
		ownershipReady(t, false)
		ownershipTraffic(t)
		driftApply(t, removeTarget)
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			if driftTablePresent(t) || driftHTTP(t, 8080, "/readyz") != "503" {
				t.Fatalf("repair or readiness during read outage:\n%s", d.log())
			}
			time.Sleep(500 * time.Millisecond)
		}
		if !strings.Contains(d.log(), ownershipRefusal) {
			t.Fatal(d.log())
		}
		assertNoRepair(t)
		g.assertWrites(t, 1)
		g.fault(t, "")
		ownershipReady(t, true)
		ownershipTraffic(t)
		if driftReconcileTotal(t, "success") != 1 {
			t.Fatal("missing verified repair after read recovery")
		}
		g.assertWrites(t, 2)
	})
	neighbors.assertNeighbors(t)
}

func assertNoRepair(t *testing.T) {
	t.Helper()
	if driftHookPresent(t) != 0 || driftReconcileTotal(t, "success") != 0 || driftReconcileTotal(t, "failed") != 0 {
		t.Fatal("refusal should leave hook down and counters untouched")
	}
}

func ownershipConfig(t *testing.T, extra string) []string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.yaml")
	body := "interface: gsh-fw1\npolicy_file: " + firewallPolicy(t, driftDualPolicy) + "\npolicy_dir: " + filepath.Join(dir, "store") + "\nlog_level: debug\n" + extra + "\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return []string{"--config", path}
}

// The v0.3.1 forward-all program, with the default queue pair.
const legacyDaemon = `table inet goshisen {
 chain forward {
 type filter hook forward priority filter; policy drop;
 ct state { new, established, related, invalid, untracked } counter
 meta nfproto ipv4 meta l4proto { tcp, udp } counter queue to 0
 meta nfproto ipv6 meta l4proto { tcp, udp } counter queue to 1
 }
}
`
const legacyGuard = `table inet goshisen {
 chain forward {
 type filter hook forward priority filter; policy drop;
 }
}
`
const emptyTarget = "create table inet goshisen\n"
const foreignTarget = emptyTarget + "add chain inet goshisen outsider\nadd rule inet goshisen outsider counter\n"
const flowObject = `flowtable ft {
 hook ingress priority filter
 devices = { gsh-fw0, gsh-fw1 }
}
`

func TestHookOwnershipConflicts(t *testing.T) {
	ownershipLab(t)
	neighbors := ownershipNeighbors(t)
	marked := `table inet goshisen {
 chain forward {
 comment "goshisen:marker-v1"
 type filter hook forward priority filter; policy accept;
 ct state { new, established, related, invalid, untracked } counter comment "goshisen:ct-v1"
 %s
 }
}
`
	for _, tc := range []struct{ name, fixture string }{
		{"empty", emptyTarget}, {"foreign", foreignTarget},
		{"set", emptyTarget + "add set inet goshisen outsiders { type ipv4_addr; }\n"},
		{"flowtable", "table inet goshisen {\n" + flowObject + "}\n"},
		{"legacy-daemon", legacyDaemon}, {"legacy-guard", legacyGuard},
		{"unmarked", fmt.Sprintf(marked, "counter accept")},
		{"unknown-role", fmt.Sprintf(marked, `counter comment "goshisen:other-v1"`)},
		{"future", fmt.Sprintf(marked, `counter comment "goshisen:ct-v2"`)},
		{"misplaced", fmt.Sprintf(marked, `counter comment "goshisen:dnat-v1"`)},
		{"mixed-guard", strings.Replace(fmt.Sprintf(marked, ""), "marker-v1", "boot-v1", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exerciseConflict(t, tc.name, tc.fixture)
			neighbors.assertNeighbors(t)
		})
	}
}

func exerciseConflict(t *testing.T, name, fixture string) {
	t.Helper()
	args := ownershipConfig(t, "offload_policy: enforce")
	g := newNftGate(t)
	driftApply(t, fixture)
	// A separate enforce target would normally be removed. This must be
	// withheld at startup even when the conflicting table itself is empty.
	if name == "empty" {
		driftApply(t, "table inet fw4 {\n"+flowObject+"}\n")
	}
	refuseOwnership(t, g, args)
	refuseOwnership(t, g, ownershipConfig(t, "offload_policy: enforce\nallow_bypass: true"))
	if name == "empty" {
		driftApply(t, "delete flowtable inet fw4 ft\n")
	}
	driftApply(t, removeTarget)
	d := startDriftDaemonEnv(t, g.path, args...)
	ownershipReady(t, true)
	valid, err := driftTableText(t)
	if err != nil {
		t.Fatal(err, valid)
	}
	driftApply(t, removeTarget+fixture)
	before := ownershipSnapshot(t)
	ownershipReady(t, false)
	waitForLog(t, d.logPath, "runtime ownership refusal", ownershipRefusal)
	switch name {
	case "legacy-daemon":
		ownershipTraffic(t)
	default:
		for _, host := range ownershipHosts {
			ownershipProbe(t, host, "9999", name != "legacy-guard")
		}
	}
	assertNoRepair(t)
	before.assertUnchanged(t)
	g.assertWrites(t, 1)
	// Restore an intact table externally. This also verifies no stale retry.
	driftApply(t, removeTarget+valid)
	restored := ownershipSnapshot(t)
	ownershipReady(t, true)
	ownershipTraffic(t)
	restored.assertUnchanged(t)
	g.assertWrites(t, 1)
	d.stop(t)
	ownershipCLI(t, "", true, "hook", "cleanup")
}

// Repair must not clear either the recovery or the offload component.
func TestHookRepairWithRecovery(t *testing.T) {
	ownershipLab(t)
	store := filepath.Join(t.TempDir(), "store")
	writeStore(t, store, "1", driftDualPolicy, "{not json\n")
	cfg := firewallPolicy(t, "interface: gsh-fw1\npolicy_file: "+firewallPolicy(t, driftDualPolicy)+"\npolicy_dir: "+store+"\noffload_policy: readiness\n")
	d := startDriftDaemon(t, "--config", cfg)
	waitForLog(t, d.logPath, "deny-first recovery", recoveryLogNeedle)
	driftApply(t, removeTarget)
	driftWaitFor(t, "repair in recovery", 25*time.Second, func() bool { return driftReconcileTotal(t, "success") == 1 })
	if driftHookPresent(t) != 1 || driftHTTP(t, 8080, "/readyz") != "503" {
		t.Fatal("repair cleared recovery readiness")
	}
	for _, host := range ownershipHosts {
		ownershipDrop(t, host, "8080")
	}
	driftApply(t, "table inet fw4 {\n"+flowObject+"}\n")
	waitFlowOffloadState(t, 1, 25*time.Second)
	if err := d.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitForLog(t, d.logPath, "explicit publish", "policy recovery ended")
	ownershipTraffic(t)
	if driftHTTP(t, 8080, "/readyz") != "503" {
		t.Fatal("publish cleared offload readiness")
	}
	driftApply(t, "delete flowtable inet fw4 ft\n")
	ownershipReady(t, true)
}

func TestHookNATRefresh(t *testing.T) {
	ownershipLab(t)
	neighbors := ownershipNeighbors(t)
	old := ""
	for _, port := range []int{8080, 9999} {
		args := ownershipConfig(t, fmt.Sprintf(`nat:
  enabled: true
  dnat:
    - name: web
      protocol: tcp
      pub_ip: 10.99.0.100
      pub_port: 80
      target_ip: 10.99.1.2
      target_port: %d
  masquerade:
    enabled: true
    out_iface: gsh-fw1`, port))
		g := newNftGate(t)
		d := startDriftDaemonEnv(t, g.path, args...)
		ownershipReady(t, true)
		assertReplaced(t, old)
		old = ownershipHandle(t)
		if port == 8080 {
			ownershipProbe(t, "10.99.0.100", "80", true)
		} else {
			ownershipDrop(t, "10.99.0.100", "80")
		}
		ownershipTraffic(t)
		before := ownershipSnapshot(t)
		// Observe a complete healthy tick, including preservation of counters.
		initial := queuePackets(t)
		waitForReads(t, g, 2)
		if queuePackets(t) < initial || initial == 0 {
			t.Fatal("queue counters reset on stable tick")
		}
		before.assertUnchanged(t)
		ownershipReady(t, true)
		g.assertWrites(t, 1)
		d.stop(t)
		neighbors.assertNeighbors(t)
	}
}

func queuePackets(t *testing.T) int {
	t.Helper()
	text, err := driftTableText(t)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, "queue to") {
			continue
		}
		_, count, _ := strings.Cut(line, "counter packets ")
		var n int
		if _, err := fmt.Sscan(count, &n); err != nil {
			t.Fatal(err, line)
		}
		total += n
	}
	return total
}
func TestHookBootGuardHandoff(t *testing.T) {
	args := ownershipLab(t)
	neighbors := ownershipNeighbors(t)
	g := newNftGate(t)
	ownershipCLI(t, g.path, true, "hook", "cleanup")
	g.assertWrites(t, 0)
	ownershipCLI(t, g.path, true, "hook", "guard")
	before := ownershipSnapshot(t)
	guard, err := driftTableText(t)
	if err != nil || !strings.Contains(guard, `"goshisen:boot-v1"`) || !strings.Contains(guard, "policy drop") {
		t.Fatalf("bad guard: %v %s", err, guard)
	}
	for _, host := range ownershipHosts {
		ownershipProbe(t, host, "8080", false)
	}
	ownershipCLI(t, g.path, true, "hook", "guard")
	before.assertUnchanged(t)
	g.assertWrites(t, 1)
	old := ownershipHandle(t)
	d := startDriftDaemonEnv(t, g.path, args...)
	assertReplaced(t, old)
	ownershipReady(t, true)
	ownershipTraffic(t)
	g.assertWrites(t, 2)
	driftApply(t, removeTarget+guard)
	old = ownershipHandle(t)
	driftWaitFor(t, "runtime guard repair", 25*time.Second, func() bool { return driftReconcileTotal(t, "success") == 1 })
	assertReplaced(t, old)
	ownershipReady(t, true)
	ownershipTraffic(t)
	d.stop(t)
	before = ownershipSnapshot(t)
	ownershipCLI(t, g.path, true, "hook", "guard")
	before.assertUnchanged(t)
	g.assertWrites(t, 3)
	ownershipCLI(t, g.path, true, "hook", "cleanup")
	g.assertWrites(t, 4)
	neighbors.assertUnchanged(t)
}
func TestHookLegacyOfflineMigration(t *testing.T) {
	args := ownershipLab(t)
	neighbors := ownershipNeighbors(t)
	for _, legacy := range []string{legacyDaemon, legacyGuard} {
		// Independent protection remains throughout review and retirement.
		driftApply(t, `table inet maintenance {
 chain protect {
 type filter hook forward priority -10; policy drop;
 }
}
`+legacy)
		g := newNftGate(t)
		for range 2 {
			refuseOwnership(t, g, args)
		}
		reviewed := ownershipSnapshot(t)
		old := ownershipHandle(t)
		// A byte-identical replacement still voids the first approval.
		driftApply(t, removeTarget+legacy)
		if reviewed == ownershipSnapshot(t) || old == ownershipHandle(t) {
			t.Fatal("legacy identity did not change")
		}
		refuseOwnership(t, g, args)
		backup := ownershipSnapshot(t)
		handle := ownershipHandle(t)
		backup.assertUnchanged(t)
		driftApply(t, "delete table inet handle "+handle+"\n")
		for _, host := range ownershipHosts {
			ownershipProbe(t, host, "8080", false)
		}
		for restart := range 3 {
			d := startDriftDaemon(t, args...)
			ownershipReady(t, true)
			if restart == 0 {
				// The lab remains isolated. Admit the synthetic probes only.
				driftApply(t, "add rule inet maintenance protect meta l4proto tcp accept\n")
			}
			assertReplaced(t, handle)
			handle = ownershipHandle(t)
			ownershipTraffic(t)
			d.stop(t)
		}
		ownershipCLI(t, "", true, "hook", "cleanup")
		driftApply(t, "delete table inet maintenance\n")
		neighbors.assertNeighbors(t)
	}
}
