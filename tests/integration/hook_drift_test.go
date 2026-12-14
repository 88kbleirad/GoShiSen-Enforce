// Hook-drift detect-and-reconcile regression suite (Phase 4, F1; contract
// docs/design/phase4-f1-contract.md §11 Phase C, C1-C7).
//
// The daemon re-reads `nft -a list ruleset` every observation interval (10 s,
// its existing offload watcher), classifies table inet goshisen with
// hook.InspectHook, holds its readiness component (/readyz) at 503 on drift,
// and repairs an *absent* or *modified* table with one bounded `nft -f`
// install that a second read must verify. A table it cannot prove is its own
// (a chain or rule without the application's marker comments) is reported and
// never written.
//
// This file used to characterize the F1 defect: it asserted that after
// deleting table inet goshisen — or only its queue rules, or a whole
// `nft flush ruleset` — a denied flow PASSED while /readyz stayed 200 for more
// than 12 s. Those assertions are inverted here: every test starts from a
// proven-good baseline (assertStillQueueing), injects one drift, and pins the
// remediated outcome. C1-C7 below are the F1 regression suite:
//
//	C1 delete table inet goshisen    -> 503, verified repair, enforcement back
//	C2 remove only the queue rules   -> scope-dependent window, then repaired
//	C3 nft flush ruleset             -> only the application's table comes back
//	C4 foreign object in the table   -> reported, never written
//	C5 the ruleset read fails        -> unverifiable, 503, never written
//	C6 foreign firewall reload       -> no interference, no repair, no 503
//	C7 SIGTERM during a forced drift -> clean exit, no writer left behind
//
// What none of this claims (contract §10, deliberately repeated here so no
// assertion can be read as a mitigation): detection and repair cannot prevent
// unauthorized forwarding while the table is gone — packets are simply not
// queued, and the rules that remain decide them (fail-open in `openwrt` scope
// and after a full flush, fail-closed only for packets a surviving `drop`
// policy still catches in `forward-all` scope). /readyz 503 is a report, never
// a mitigation, and the 10 s cadence is a design parameter, not a recovery
// bound.
//
// Requires root (CAP_NET_ADMIN + nfnetlink_queue).
package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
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
	// bin is the built daemon binary, so a test can run its CLI subcommands
	// (`hook cleanup`) in the same namespace after the process is gone.
	bin string
}

// driftDaemonBin is built once per test binary run. Every scenario needs the
// same freshly built daemon, and rebuilding it per test would dominate the
// privileged job's budget.
var driftDaemonBin string

func driftDaemonBinary(t *testing.T) string {
	t.Helper()
	if driftDaemonBin != "" {
		return driftDaemonBin
	}
	tmp, err := os.MkdirTemp("", "gsh-daemon-")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(tmp, "goshisen")
	build := exec.Command("go", "build", "-o", bin, "./cmd/goshisen")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build daemon: %v: %s", err, out)
	}
	driftDaemonBin = bin
	return bin
}

// driftDaemonArgs are the arguments every drift scenario uses: the lab
// interface, the generated policy and a throwaway store.
func driftDaemonArgs(t *testing.T, pol string) []string {
	t.Helper()
	return []string{"--interface", "gsh-fw1", "--policy-file", pol,
		"--policy-dir", filepath.Join(t.TempDir(), "store"), "--log-level", "debug"}
}

// startDriftDaemon builds the daemon, runs it in the lab router namespace with
// the given arguments and returns it once the NFQUEUE is bound.
func startDriftDaemon(t *testing.T, args ...string) *driftDaemon {
	t.Helper()
	return startDriftDaemonEnv(t, "", args...)
}

// startDriftDaemonEnv is startDriftDaemon with an explicit PATH for the daemon
// process (empty means inherit). C5 uses it to put a shim `nft` first, which
// fails only the annotated ruleset read.
func startDriftDaemonEnv(t *testing.T, pathEnv string, args ...string) *driftDaemon {
	t.Helper()
	bin := driftDaemonBinary(t)
	logPath := filepath.Join(t.TempDir(), "daemon.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	full := append([]string{"netns", "exec", "gsh_fw", bin}, args...)
	cmd := exec.Command("ip", full...)
	cmd.Dir = repoRoot(t)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if pathEnv != "" {
		// PATH must be *replaced*, not appended: a second PATH entry is ignored
		// (the first match wins), so the shim would never be found.
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "PATH=") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, "PATH="+pathEnv)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	d := &driftDaemon{cmd: cmd, logPath: logPath, bin: bin}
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

// driftMetrics scrapes /metrics from inside the router namespace.
func driftMetrics(t *testing.T) string {
	t.Helper()
	out, err := runNs(t, "gsh_fw", probeBin, "httpget", "tcp", "127.0.0.1", "9090", "/metrics")
	if err != nil {
		t.Fatalf("scrape /metrics: %v\n%s", err, out)
	}
	return out
}

// driftHookPresent reads goshisen_hook_present: the daemon's last evaluation
// of the hook (1 present, application-owned and matching; 0 otherwise).
func driftHookPresent(t *testing.T) int {
	t.Helper()
	const name = "goshisen_hook_present "
	for _, line := range strings.Split(driftMetrics(t), "\n") {
		rest, ok := strings.CutPrefix(line, name)
		if !ok {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(rest))
		if err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		return n
	}
	t.Fatalf("goshisen_hook_present is missing from /metrics")
	return -1
}

// driftReconcileTotal reads one outcome of goshisen_hook_reconcile_total. The
// series does not exist until the first attempt of that outcome, so 0 also
// means "never attempted".
func driftReconcileTotal(t *testing.T, outcome string) int {
	t.Helper()
	want := `goshisen_hook_reconcile_total{outcome="` + outcome + `"} `
	for _, line := range strings.Split(driftMetrics(t), "\n") {
		rest, ok := strings.CutPrefix(line, want)
		if !ok {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(rest))
		if err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		return n
	}
	return 0
}

// driftVerdicts sums goshisen_packets_total (all labels) from /metrics: the
// daemon's own record of the packets it decided. A counter that keeps moving
// while traffic flows is attributable evidence that the packets reach the
// daemon.
func driftVerdicts(t *testing.T) int64 {
	t.Helper()
	var total int64
	for _, line := range strings.Split(driftMetrics(t), "\n") {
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

// driftQueueRuleHandles lists the handles of the two NFQUEUE rules in the
// application's forward chain (v4 and v6).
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

// driftQueueRuleCount counts the NFQUEUE rules the kernel reports in the
// application's forward chain: 2 when the hook is intact, 0 after they were
// removed and before the repair put them back.
func driftQueueRuleCount(t *testing.T) int {
	t.Helper()
	out, err := runNs(t, "gsh_fw", "nft", "-a", "list", "chain", "inet", "goshisen", "forward")
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "queue to") {
			n++
		}
	}
	return n
}

// driftRemoveQueueRules deletes only the two NFQUEUE rules from the
// application's forward chain: the table and its chain stay, so the state is
// "modified" (all remaining content is provably the daemon's) and repairable.
func driftRemoveQueueRules(t *testing.T) {
	t.Helper()
	handles := driftQueueRuleHandles(t)
	if len(handles) != 2 {
		t.Fatalf("queue rule handles = %v, want the two rules (v4 and v6)", handles)
	}
	for _, h := range handles {
		if out, err := runNs(t, "gsh_fw", "nft", "delete", "rule", "inet", "goshisen", "forward", "handle", h); err != nil {
			t.Fatalf("delete queue rule handle %s: %v (%s)", h, err, out)
		}
	}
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

// driftTablePresent reports whether table inet goshisen exists.
func driftTablePresent(t *testing.T) bool {
	t.Helper()
	_, err := runNs(t, "gsh_fw", "nft", "list", "table", "inet", "goshisen")
	return err == nil
}

// driftTableText returns the application table's listing.
func driftTableText(t *testing.T) (string, error) {
	t.Helper()
	return runNs(t, "gsh_fw", "nft", "list", "table", "inet", "goshisen")
}

// driftListTables lists the tables in the router namespace.
func driftListTables(t *testing.T) string {
	t.Helper()
	out, err := runNs(t, "gsh_fw", "nft", "list", "tables")
	if err != nil {
		t.Fatalf("list tables: %v (%s)", err, out)
	}
	return out
}

// driftForeignProgram is a foreign table in the shape a firewall manager or an
// operator owns. The daemon must never write, flush or restore it.
const driftForeignProgram = `table inet drift_foreign {
    chain forward {
        type filter hook forward priority filter; policy accept;
        counter comment "drift_foreign"
    }
}
`

// driftApply runs an nft program in the router namespace.
func driftApply(t *testing.T, program string) {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", "gsh_fw", "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(program)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft -f in the router namespace: %v (%s)", err, out)
	}
}

// driftCounterRe matches the parts of an `nft list` line that move on their
// own; driftNormalize removes them so two listings can be compared without a
// byte-diff over traffic.
var driftCounterRe = regexp.MustCompile(`counter packets \d+ bytes \d+`)

func driftNormalize(s string) string {
	return driftCounterRe.ReplaceAllString(s, "counter")
}

// driftForeignText returns the normalized listing of the foreign table.
func driftForeignText(t *testing.T) string {
	t.Helper()
	out, err := runNs(t, "gsh_fw", "nft", "list", "table", "inet", "drift_foreign")
	if err != nil {
		t.Fatalf("list table inet drift_foreign: %v (%s)", err, out)
	}
	return driftNormalize(out)
}

// driftForeignRulePresent reports whether an unmarked rule (one the daemon
// cannot prove is its own) is still in the application's forward chain.
func driftForeignRulePresent(t *testing.T) bool {
	t.Helper()
	out, err := runNs(t, "gsh_fw", "nft", "-a", "list", "chain", "inet", "goshisen", "forward")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "type filter") || strings.Contains(line, "policy ") {
			continue
		}
		if strings.Contains(line, "accept") && !strings.Contains(line, "goshisen:") {
			return true
		}
	}
	return false
}

// driftWaitFor polls every 500 ms until cond holds, and fails after timeout.
// It returns how long the wait took, so a caller can measure and log a
// recovery latency instead of sleeping for a fixed time.
func driftWaitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		if cond() {
			return time.Since(start)
		}
		if time.Since(start) > timeout {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// driftDegradedVerdict removes the two queue rules and probes the denied flow
// while they are gone. The deletion is verified immediately before the probe,
// so the packet that starts the flow is sent into a forward path with no
// queue rule. The repair runs on the next observation tick (up to 10 s away);
// when it lands while the probe ran and the probe was refused, the sample
// cannot be attributed to the degraded window and the injection is repeated
// (bounded). It returns the injection time, the probe's exit code and output.
func driftDegradedVerdict(t *testing.T, wantPass bool) (time.Time, int, string) {
	t.Helper()
	for attempt := range 3 {
		if attempt > 0 {
			driftWaitFor(t, "the queue rules to be restored before the next injection", 40*time.Second,
				func() bool { return driftQueueRuleCount(t) == 2 })
		}
		injected := time.Now()
		driftRemoveQueueRules(t)
		if n := driftQueueRuleCount(t); n != 0 {
			t.Fatalf("queue rules = %d right after the injection, want 0", n)
		}
		code, out := driftDenied(t)
		if (code == 0) == wantPass {
			// The verdict is the one this scope predicts while the hook is
			// degraded; a pass is only possible without a queue rule.
			return injected, code, out
		}
		if driftQueueRuleCount(t) == 0 {
			// Refused with the queue rules still gone: that is the verdict of
			// the degraded window itself (it contradicts the expectation, so
			// the caller fails with the scope's message).
			return injected, code, out
		}
		t.Logf("F1/C2: the repair closed the degraded window while the probe ran (%v); re-injecting",
			time.Since(injected).Round(time.Millisecond))
	}
	t.Fatalf("the degraded window closed before the denied flow's verdict could be attributed to it, three times")
	return time.Time{}, 0, ""
}

// driftAssertAbsentFor polls for the whole window and fails as soon as the
// application table appears: "nothing writes it any more" is a claim over
// time, not one sample.
func driftAssertAbsentFor(t *testing.T, what string, window time.Duration) {
	t.Helper()
	deadline := time.Now().Add(window)
	for {
		if driftTablePresent(t) {
			t.Fatalf("%s: table inet goshisen was (re-)created", what)
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// driftRealNft resolves the real nft binary for the shims below.
func driftRealNft(t *testing.T) string {
	t.Helper()
	real, err := exec.LookPath("nft")
	if err != nil {
		t.Fatalf("locate nft: %v", err)
	}
	return real
}

// driftWriteShim installs script as `nft` in a fresh directory and returns the
// PATH value a daemon must run with for the shim to win. The daemon itself is
// unmodified: only its environment changes.
func driftWriteShim(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir + string(os.PathListSeparator) + os.Getenv("PATH")
}

// driftFailReadShim makes only the annotated ruleset read (`nft -a list
// ruleset`) fail; every other verb (install, list, delete) goes to the real
// nft. It is how C5 breaks the observation without breaking the daemon.
func driftFailReadShim(t *testing.T) string {
	t.Helper()
	return driftWriteShim(t, "#!/bin/sh\n"+
		"# Integration fault injection: fail only the daemon's annotated ruleset\n"+
		"# read; pass every other verb to the real nft.\n"+
		"if [ \"$1\" = \"-a\" ]; then\n"+
		"  echo \"nft: forced failure of '$*' by the integration test\" >&2\n"+
		"  exit 1\n"+
		"fi\n"+
		"exec '"+driftRealNft(t)+"' \"$@\"\n")
}

// driftSlowReadShim makes the annotated ruleset read take delay longer than the
// real one (every other verb, including the install, stays as fast as the real
// nft).
//
// It exists for one measurement: the hook readiness of a *repairable* drift is
// cleared and restored inside a single observation tick, so the 503 lives for
// exactly the daemon's own work in that tick — the pre-write re-check read, the
// install and the verification read, i.e. milliseconds on a fast machine, less
// than the pacing of any honest poll. C1 must observe that transition (it is
// the report this whole suite exists to pin), so C1 runs the daemon against a
// slow read and logs every latency it measures as such. The daemon, the drift
// injection and every assertion are unchanged: only the environment is slower.
func driftSlowReadShim(t *testing.T, delay string) string {
	t.Helper()
	return driftWriteShim(t, "#!/bin/sh\n"+
		"# Integration fault injection: a slow annotated ruleset read.\n"+
		"'"+driftRealNft(t)+"' \"$@\"\n"+
		"status=$?\n"+
		"if [ \"$1\" = \"-a\" ]; then sleep "+delay+"; fi\n"+
		"exit $status\n")
}

// driftReloadProgram is a firewall4-style reload: a fresh foreign table whose
// forward chain carries no flowtable, so only the hook path is exercised.
func driftReloadProgram(round int) string {
	return "table inet drift_fw4 {\n" +
		"    chain forward_" + strconv.Itoa(round) + " {\n" +
		"        type filter hook forward priority filter; policy accept;\n" +
		"        counter comment \"drift_fw4_" + strconv.Itoa(round) + "\"\n" +
		"    }\n" +
		"}\n"
}

// C1 — `nft delete table inet goshisen`.
//
// Pins: readiness reports the drift within two observation intervals (<=25 s);
// the daemon reinstalls the table (listed again, markers and both queue rules
// present) and only then does /readyz return to 200; goshisen_hook_present goes
// 0 while the table is gone and back to 1 on the next evaluation; the denied
// flow is refused again (its listener is live, so a refusal is the daemon's
// DROP); goshisen_hook_reconcile_total{outcome="success"} counts the verified
// repair. The bypass window itself is not a readiness property: while the table
// is gone the packets are not queued, which /readyz reports and cannot undo.
//
// This is the one scenario that observes /readyz *while* it is down, so it is
// the one scenario that runs the daemon with a slow ruleset read
// (driftSlowReadShim): the repair makes the 503 shorter than any honest poll
// interval, and an unobserved assertion is not an assertion. The drift, the
// daemon and every check are unchanged.
func TestHookReconcileRepairsDeletedTable(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "9999")
	driftIsolate(t)

	// A slow annotated read: the readiness window this test observes is the
	// daemon's own work in one tick (see driftSlowReadShim), so the environment
	// is slowed rather than the daemon or the injection changed.
	startDriftDaemonEnv(t, driftSlowReadShim(t, "1"), driftDaemonArgs(t, firewallPolicy(t, driftPolicy))...)
	assertStillQueueing(t)

	// The fault: the application-owned table disappears.
	injected := time.Now()
	if out, err := runNs(t, "gsh_fw", "nft", "delete", "table", "inet", "goshisen"); err != nil {
		t.Fatalf("delete the application table: %v (%s)", err, out)
	}
	// The daemon's sockets are untouched by the table's disappearance.
	if rows := driftQueueRows(t); rows != 2 {
		t.Fatalf("queue rows = %d after the table was deleted, want 2 (the sockets stay bound)", rows)
	}

	// C1: detection is a report within two observation intervals.
	driftWaitFor(t, "/readyz to answer 503 after the table was deleted", 25*time.Second,
		func() bool { return driftHTTP(t, 8080, "/readyz") == "503" })
	t.Logf("F1/C1: /readyz 503 %v after deleting table inet goshisen (bound: <=25 s; measured with the slow-read shim, so this is the shim's clock, not a recovery bound)",
		time.Since(injected).Round(time.Millisecond))
	if got := driftHTTP(t, 8080, "/healthz"); got != "200" {
		t.Fatalf("healthz = %q while the hook is drifted, want 200 (liveness is not readiness)", got)
	}
	if got := driftHookPresent(t); got != 0 {
		t.Fatalf("goshisen_hook_present = %d while the table is deleted, want 0 (the failing state is reported)", got)
	}

	// The repair is verified before readiness returns: a 200 sample without the
	// table is the F1 defect this suite exists to pin.
	driftWaitFor(t, "/readyz to answer 200 again after a verified repair", 40*time.Second, func() bool {
		if driftHTTP(t, 8080, "/readyz") != "200" {
			return false
		}
		if !driftTablePresent(t) {
			t.Fatalf("readyz answered 200 while table inet goshisen is absent: readiness may only return after a verified install")
		}
		return true
	})
	t.Logf("F1/C1: repair verified %v after the drift (readiness 200 with the table back)",
		time.Since(injected).Round(time.Millisecond))

	// The table is the application's own again: its marker comments are what
	// lets the next inspection prove ownership.
	text, err := driftTableText(t)
	if err != nil {
		t.Fatalf("list the reinstalled table: %v", err)
	}
	if !strings.Contains(text, `"goshisen:marker-v1"`) {
		t.Fatalf("the reinstalled table carries no ownership markers:\n%s", text)
	}
	if n := strings.Count(text, "queue to"); n != 2 {
		t.Fatalf("the reinstalled table has %d NFQUEUE rules, want 2:\n%s", n, text)
	}

	// Enforcement is back: the denied flow is refused, and its listener is
	// live, so this is the daemon's DROP and not a connect timeout.
	if code, out := driftDenied(t); code == 0 {
		t.Fatalf("denied flow passed after the repair: %s", out)
	}
	if code, out := driftAllowed(t); code != 0 {
		t.Fatalf("allowed flow failed after the repair: %d %s", code, out)
	}
	driftWaitFor(t, "goshisen_hook_present to return to 1", 25*time.Second,
		func() bool { return driftHookPresent(t) == 1 })
	if got := driftReconcileTotal(t, "success"); got < 1 {
		t.Fatalf(`goshisen_hook_reconcile_total{outcome="success"} = %d, want >= 1 (a verified repair is counted)`, got)
	}
}

// C2 — remove only the two queue rules.
//
// Pins the scope-dependent consequence of the same drift, and that the repair
// restores the queue rules either way: with `forward-all` the forward chain's
// `policy drop` still catches the denied flow while the daemon is bypassed;
// with `openwrt` the chain's `policy accept` is fail-open, and the window is
// measured and reported here (it is bounded by the repair, not by readiness).
// Both variants assert the repair leaves a foreign table untouched.
func TestHookReconcileQueueRulesOnlyIsScopeDependent(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)

	cases := []struct {
		name  string
		scope string
		// failOpen: does the denied flow pass while the drift is unrepaired?
		failOpen bool
	}{
		{name: "forward-all-keeps-refusing", scope: "forward-all"},
		{name: "openwrt-fails-open-until-repaired", scope: "openwrt", failOpen: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runLab(t, true)
			defer runLab(t, false)
			startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
			startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "9999")
			driftIsolate(t)
			// A foreign table the repair must leave exactly as it is.
			driftApply(t, driftForeignProgram)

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

			foreignBefore := driftForeignText(t)

			injected, code, out := driftDegradedVerdict(t, tc.failOpen)
			passed := code == 0
			if passed != tc.failOpen {
				t.Fatalf("denied flow passed=%v with the queue rules removed (%s scope), want %v: %s",
					passed, tc.scope, tc.failOpen, out)
			}
			t.Logf("F1/C2/%s: denied flow passed=%v with the queue rules removed (no daemon verdict: the packets are not queued)",
				tc.scope, passed)

			// The repair: both queue rules come back and readiness returns to
			// 200 only after that install is verified. The measured window is
			// injection -> verified repair.
			driftWaitFor(t, "the repair to restore both queue rules and /readyz 200", 40*time.Second, func() bool {
				return driftQueueRuleCount(t) == 2 && driftHTTP(t, 8080, "/readyz") == "200"
			})
			window := time.Since(injected).Round(time.Millisecond)
			if tc.failOpen {
				t.Logf("F1/C2/%s: fail-open window measured %v (drift injection to verified repair)", tc.scope, window)
			} else {
				t.Logf("F1/C2/%s: degraded window (denied flow refused by the chain policy) %v", tc.scope, window)
			}

			if code, out := driftDenied(t); code == 0 {
				t.Fatalf("denied flow passed after the repair: %s", out)
			}
			if code, out := driftAllowed(t); code != 0 {
				t.Fatalf("allowed flow failed after the repair: %d %s", code, out)
			}
			driftWaitFor(t, "goshisen_hook_present to return to 1", 25*time.Second,
				func() bool { return driftHookPresent(t) == 1 })
			if after := driftForeignText(t); after != foreignBefore {
				t.Fatalf("the repair touched table inet drift_foreign:\nbefore:\n%s\nafter:\n%s", foreignBefore, after)
			}
		})
	}
}

// C3 — `nft flush ruleset`.
//
// Pins that the repair recreates ONLY table inet goshisen: a foreign table the
// flush removed (like a firewall manager's tables) stays gone, the daemon does
// not restore it, the denied flow is refused again, and /readyz returns to 200
// after the verified install.
func TestHookReconcileFlushRulesetRestoresOnlyOwnTable(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "9999")
	driftIsolate(t)
	// A foreign table that the flush must take away, and that the repair must
	// not bring back: the daemon restores only what it owns.
	driftApply(t, driftForeignProgram)

	startDriftDaemon(t, driftDaemonArgs(t, firewallPolicy(t, driftPolicy))...)
	assertStillQueueing(t)

	injected := time.Now()
	if out, err := runNs(t, "gsh_fw", "nft", "flush", "ruleset"); err != nil {
		t.Fatalf("flush the router ruleset: %v (%s)", err, out)
	}
	// Only the foreign table is checked here: it cannot be restored by anything
	// in this test, so the check has no race with the repair tick.
	if tables := driftListTables(t); strings.Contains(tables, "drift_foreign") {
		t.Fatalf("flush left the foreign table behind:\n%s", tables)
	}
	if driftTablePresent(t) {
		t.Logf("F1/C3: the repair tick already reinstalled the application table; the flush itself was verified by the missing foreign table")
	}

	// Readiness reports the *last* evaluation, and detection costs up to one
	// observation interval (contract §8): between the flush and the next tick,
	// /readyz can still answer 200 from the previous, intact ruleset. So this
	// waits for the repaired table itself, and asserts readiness on top of it —
	// C1 (where the slow-read shim makes the transition observable) is the test
	// that pins "503 while drifted, 200 only with the table back".
	driftWaitFor(t, "the repair to restore table inet goshisen and /readyz 200", 40*time.Second, func() bool {
		return driftTablePresent(t) && driftHTTP(t, 8080, "/readyz") == "200"
	})
	t.Logf("F1/C3: repair verified %v after `nft flush ruleset`", time.Since(injected).Round(time.Millisecond))

	tables := driftListTables(t)
	if !strings.Contains(tables, "goshisen") {
		t.Fatalf("the application table was not restored:\n%s", tables)
	}
	if strings.Contains(tables, "drift_foreign") {
		t.Fatalf("the repair restored a table it does not own:\n%s", tables)
	}
	text, err := driftTableText(t)
	if err != nil {
		t.Fatalf("list the reinstalled table: %v", err)
	}
	if !strings.Contains(text, `"goshisen:marker-v1"`) {
		t.Fatalf("the reinstalled table carries no ownership markers:\n%s", text)
	}
	if n := strings.Count(text, "queue to"); n != 2 {
		t.Fatalf("the reinstalled table has %d NFQUEUE rules, want 2:\n%s", n, text)
	}
	if code, out := driftDenied(t); code == 0 {
		t.Fatalf("denied flow passed after the repair: %s", out)
	}
	if code, out := driftAllowed(t); code != 0 {
		t.Fatalf("allowed flow failed after the repair: %d %s", code, out)
	}
	driftWaitFor(t, "goshisen_hook_present to return to 1", 25*time.Second,
		func() bool { return driftHookPresent(t) == 1 })
	if got := driftReconcileTotal(t, "success"); got < 1 {
		t.Fatalf(`goshisen_hook_reconcile_total{outcome="success"} = %d, want >= 1`, got)
	}
}

// C4 — a foreign object inside the application's own table.
//
// Pins the ownership boundary: the table is no longer provably the daemon's
// (this rule carries no marker), so /readyz stays 503, the refusal is one
// ERROR, and NOTHING is written: after two observation intervals the foreign
// rule is still there and no repair outcome has ever been counted. An operator
// (or another tool) putting objects into the table is a decision the daemon
// must not silently undo.
func TestHookConflictIsReportedAndNeverWritten(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "9999")
	driftIsolate(t)

	d := startDriftDaemon(t, driftDaemonArgs(t, firewallPolicy(t, driftPolicy))...)
	assertStillQueueing(t)

	// The fault: content the daemon cannot prove is its own, in its own table.
	if out, err := runNs(t, "gsh_fw", "nft", "add", "rule", "inet", "goshisen", "forward", "counter", "accept"); err != nil {
		t.Fatalf("add the foreign rule into the application table: %v (%s)", err, out)
	}

	driftWaitFor(t, "/readyz to answer 503 on the ownership conflict", 25*time.Second,
		func() bool { return driftHTTP(t, 8080, "/readyz") == "503" })
	if log := d.log(); !strings.Contains(log, "refusing to write table inet goshisen") {
		t.Fatalf("the ownership conflict was not reported as an ERROR; daemon log tail:\n%s", tailLines(log, 20))
	}
	if got := driftHookPresent(t); got != 0 {
		t.Fatalf("goshisen_hook_present = %d during the conflict, want 0", got)
	}

	// Two observation intervals: the foreign rule must survive, readiness must
	// stay 503, and no repair may be attempted.
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if !driftForeignRulePresent(t) {
			t.Fatalf("the foreign rule disappeared from table inet goshisen: the daemon wrote a table it cannot prove is its own\n%s",
				tailLines(d.log(), 20))
		}
		if got := driftHTTP(t, 8080, "/readyz"); got != "503" {
			t.Fatalf("readyz = %q during the conflict, want 503 (readiness must not be raised while the table is not provably ours)", got)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if got := driftHookPresent(t); got != 0 {
		t.Fatalf("goshisen_hook_present = %d after two intervals with the conflict, want 0", got)
	}
	if got := driftReconcileTotal(t, "success"); got != 0 {
		t.Fatalf(`goshisen_hook_reconcile_total{outcome="success"} = %d, want 0: an ownership conflict is never written`, got)
	}
	if got := driftReconcileTotal(t, "failed"); got != 0 {
		t.Fatalf(`goshisen_hook_reconcile_total{outcome="failed"} = %d, want 0: an ownership conflict is not a repair attempt`, got)
	}
	log := d.log()
	if strings.Contains(log, "hook repair failed") || strings.Contains(log, "hook repair skipped") {
		t.Fatalf("a repair ran against a table the daemon cannot prove is its own:\n%s", tailLines(log, 20))
	}
	// The log is rate-limited: one ERROR per state change. The ceiling (300 s)
	// is far beyond this window, so a second "refusing to write" here would be
	// a new state change, not a repeat.
	if n := strings.Count(log, "refusing to write table inet goshisen"); n != 1 {
		t.Fatalf("the refusal was reported %d times in one window, want 1 (one ERROR per state change):\n%s", n, tailLines(log, 20))
	}
}

// C5 — the observation itself fails (`nft -a list ruleset`).
//
// Pins the unverifiable state end to end: the daemon must report 503 and never
// write, because acting on a state it could not read is exactly what the
// ownership boundary forbids. The fault is injected outside the daemon: a shim
// `nft` first on its PATH fails only the annotated read and passes every other
// verb to the real nft, so the daemon is unmodified and its install still
// works. The unit suite covers the same state at the seam
// (internal/app/hook_drift_test.go, internal/hook/inspect_test.go).
func TestHookUnverifiableObservationIsReportedAndNeverWritten(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "9999")
	driftIsolate(t)

	d := startDriftDaemonEnv(t, driftFailReadShim(t), driftDaemonArgs(t, firewallPolicy(t, driftPolicy))...)

	// The shim breaks only the read: the hook was installed and the queue
	// decides traffic, but the install could never be verified, so readiness
	// stays 503 from startup. This is readiness reporting, not a mitigation.
	if got := driftHTTP(t, 8080, "/readyz"); got != "503" {
		t.Fatalf("readyz = %q with an unverifiable ruleset read, want 503", got)
	}
	if rows := driftQueueRows(t); rows != 2 {
		t.Fatalf("queue rows = %d, want 2 (the shim only breaks the daemon's ruleset read)", rows)
	}
	if code, out := driftAllowed(t); code != 0 {
		t.Fatalf("allowed flow failed although the queue is bound: %d %s", code, out)
	}
	if code, out := driftDenied(t); code == 0 {
		t.Fatalf("denied flow passed although the hook was installed: %s", out)
	}

	// The drift cannot even be seen: the observation is the broken part, so the
	// table stays gone and nothing is attempted.
	if out, err := runNs(t, "gsh_fw", "nft", "delete", "table", "inet", "goshisen"); err != nil {
		t.Fatalf("delete the application table: %v (%s)", err, out)
	}
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if driftTablePresent(t) {
			t.Fatalf("table inet goshisen was re-created while the ruleset read failed: an unverifiable state is never written\n%s",
				tailLines(d.log(), 20))
		}
		if got := driftHTTP(t, 8080, "/readyz"); got != "503" {
			t.Fatalf("readyz = %q while the hook is unverifiable, want 503", got)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if got := driftHookPresent(t); got != 0 {
		t.Fatalf("goshisen_hook_present = %d while the ruleset read fails, want 0", got)
	}
	if got := driftReconcileTotal(t, "success"); got != 0 {
		t.Fatalf(`goshisen_hook_reconcile_total{outcome="success"} = %d, want 0: an unverifiable read is never repaired`, got)
	}
	log := d.log()
	if !strings.Contains(log, "hook installed but not verified") {
		t.Fatalf("startup did not report the unverified install; daemon log tail:\n%s", tailLines(log, 20))
	}
	if !strings.Contains(log, "refusing to write table inet goshisen") {
		t.Fatalf("the unverifiable state was not reported; daemon log tail:\n%s", tailLines(log, 20))
	}
}

// C6 — a foreign firewall reload runs concurrently.
//
// Pins the absence of interference: a firewall manager churning its own tables
// (delete, re-create, add and remove a flowtable-free chain) is not hook drift
// — goshisen_hook_present stays 1, /readyz stays 200, no repair is ever
// attempted — while enforcement keeps deciding the lab's traffic (the verdict
// counter keeps moving).
func TestHookSurvivesForeignFirewallReload(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "9999")
	driftIsolate(t)

	startDriftDaemon(t, driftDaemonArgs(t, firewallPolicy(t, driftPolicy))...)
	assertStillQueueing(t)

	start := time.Now()
	deadline := start.Add(12 * time.Second)
	rounds := 0
	for time.Now().Before(deadline) {
		rounds++
		// A reload: the old table goes away, a new one takes its place.
		_, _ = runNs(t, "gsh_fw", "nft", "delete", "table", "inet", "drift_fw4")
		driftApply(t, driftReloadProgram(rounds))

		if got := driftHTTP(t, 8080, "/readyz"); got != "200" {
			t.Fatalf("readyz = %q during a foreign firewall reload (round %d), want 200: a foreign table is not hook drift", got, rounds)
		}
		if got := driftHookPresent(t); got != 1 {
			t.Fatalf("goshisen_hook_present = %d during a foreign firewall reload (round %d), want 1", got, rounds)
		}
		// The daemon is still in the packet path: its verdict counter moves
		// across the probe this round sends.
		before := driftVerdicts(t)
		if code, out := driftAllowed(t); code != 0 {
			t.Fatalf("allowed flow failed during a foreign firewall reload (round %d): %d %s", rounds, code, out)
		}
		driftWaitFor(t, "goshisen_packets_total to move (the daemon must keep deciding)", 3*time.Second,
			func() bool { return driftVerdicts(t) > before })
		if n := driftReconcileTotal(t, "success") + driftReconcileTotal(t, "failed"); n != 0 {
			t.Fatalf("a hook repair was attempted during a foreign firewall reload (round %d): %d attempt(s)", rounds, n)
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("F1/C6: %d reload rounds over %v with the hook intact, /readyz 200 and no repair attempt",
		rounds, time.Since(start).Round(time.Millisecond))

	// The reload ends the way it started: the foreign table is removed and the
	// hook is untouched. Enforcement is checked in full here, once the churn is
	// over (a denied probe waits out its dial timeout, so it is not per round).
	_, _ = runNs(t, "gsh_fw", "nft", "delete", "table", "inet", "drift_fw4")
	if got := driftHTTP(t, 8080, "/readyz"); got != "200" {
		t.Fatalf("readyz = %q after the foreign table was removed, want 200", got)
	}
	if code, out := driftDenied(t); code == 0 {
		t.Fatalf("denied flow passed after the foreign firewall reload: %s", out)
	}
	if code, out := driftAllowed(t); code != 0 {
		t.Fatalf("allowed flow failed after the foreign firewall reload: %d %s", code, out)
	}
	if n := driftReconcileTotal(t, "success") + driftReconcileTotal(t, "failed"); n != 0 {
		t.Fatalf("a hook repair was attempted across the foreign firewall reload: %d attempt(s)", n)
	}
	if got := driftHookPresent(t); got != 1 {
		t.Fatalf("goshisen_hook_present = %d after the foreign table was removed, want 1", got)
	}
}

// C7 — SIGTERM during a forced drift.
//
// Pins that the daemon stays joinable while it is mid-drift: it exits cleanly
// on the signal (one shutdown line, no killed process), no `nft` child is left
// running in the namespace, and nothing re-creates the table after the process
// is gone (checked immediately and again 15 s later). Finally, the documented
// operator path still works with the daemon stopped: `hook cleanup` deletes
// table inet goshisen.
func TestHookShutdownDuringDriftLeavesNoWriter(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}
	buildProbe(t)
	runLab(t, true)
	defer runLab(t, false)

	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "8080")
	startStateProbe(t, "gsh_server", probeBin, "listen-echo", "tcp", "9999")
	driftIsolate(t)

	d := startDriftDaemon(t, driftDaemonArgs(t, firewallPolicy(t, driftPolicy))...)
	assertStillQueueing(t)

	// The forced drift: the table is gone when the signal arrives.
	if out, err := runNs(t, "gsh_fw", "nft", "delete", "table", "inet", "goshisen"); err != nil {
		t.Fatalf("delete the application table: %v (%s)", err, out)
	}
	signalled := time.Now()
	if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal the daemon: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		_, _ = d.cmd.Process.Wait()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		_ = d.cmd.Process.Kill()
		<-exited
		d.cmd.Process = nil
		t.Fatalf("the daemon did not exit within 10 s of SIGTERM during a forced drift:\n%s", tailLines(d.log(), 20))
	}
	d.cmd.Process = nil // the registered cleanup must not signal a reaped process
	t.Logf("F1/C7: daemon exited %v after SIGTERM with the table deleted", time.Since(signalled).Round(time.Millisecond))

	log := d.log()
	if n := strings.Count(log, "shutdown signal received, stopping queue"); n != 1 {
		t.Fatalf("the shutdown line appears %d times, want 1:\n%s", n, tailLines(log, 20))
	}
	if !strings.Contains(log, "queue stopped; hook left in place (fail-closed)") {
		t.Fatalf("the daemon did not report a completed shutdown:\n%s", tailLines(log, 20))
	}
	// No nft child outlives the daemon: the watcher is joined and its installs
	// are context-bound.
	if out, err := runNs(t, "gsh_fw", "pgrep", "-x", "nft"); err == nil {
		t.Fatalf("an nft process is still running in the router namespace after the daemon exited: %s", out)
	}

	// Nothing may re-create the table after the process is gone. If a tick
	// repaired it in the few milliseconds between the deletion and the signal,
	// remove it first — the claim under test is about writes after the exit.
	if driftTablePresent(t) {
		t.Logf("F1/C7: the daemon repaired the table between the deletion and the signal; removing it to measure the post-exit window")
		if out, err := runNs(t, "gsh_fw", "nft", "delete", "table", "inet", "goshisen"); err != nil {
			t.Fatalf("delete the application table after the exit: %v (%s)", err, out)
		}
	}
	driftAssertAbsentFor(t, "after the daemon exited", 15*time.Second)

	// The CLI path the repo documents: install the table again by hand, then
	// remove it with `hook cleanup` while the daemon is stopped.
	if out, err := runNs(t, "gsh_fw", "nft", "add", "table", "inet", "goshisen"); err != nil {
		t.Fatalf("create the application table for the cleanup check: %v (%s)", err, out)
	}
	if out, err := runNs(t, "gsh_fw", d.bin, "hook", "cleanup"); err != nil {
		t.Fatalf("hook cleanup with the daemon stopped: %v (%s)", err, out)
	}
	if driftTablePresent(t) {
		t.Fatalf("table inet goshisen is still present after `hook cleanup` with the daemon stopped")
	}
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
