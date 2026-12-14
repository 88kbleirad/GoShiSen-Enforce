package app

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/config"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/hook"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/packet"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
)

// The recovery contract (maintainer-approved, docs/design/policy-recovery.md):
// the durable active policy is authoritative; the configured file decides
// only when the store is genuinely empty; every other unusable state is
// corruption and is enforced with an in-memory deny-all policy, never the
// configured file, with the store left untouched and readiness at 503 until
// an explicit publish.

const (
	// permissivePolicyYAML is a configured policy file that allows HTTP —
	// the policy a recovery failure must never silently install.
	permissivePolicyYAML = "version: 1\ndefault_action: DROP\nrules:\n  - id: allow-http\n    action: ACCEPT\n    protocol: tcp\n    dst_port: 80\n    state: [NEW]\n"
	// denyAllPolicyYAML is a stored active policy that denies everything.
	denyAllPolicyYAML = "version: 1\ndefault_action: DROP\nrules: []\n"
)

// startDaemonRunning starts Run against fake seams, waits until the queue is
// running, and returns a stop function that cancels and waits for Run.
func startDaemonRunning(t *testing.T, d *Daemon) (*syncWriter, func()) {
	t.Helper()
	w := &syncWriter{}
	d.log = newLoggerTo(w, d.opts)
	fq := newFakeQueue()
	d.installHook = func(context.Context, hook.Ruleset) error { return nil }
	d.openQueue = func(packet.Options) (Queue, error) { return fq, nil }
	// The daemon's single ruleset read is scripted: tests have no kernel, and
	// an unscripted read reports the application table absent, which would hold
	// hook readiness down and make every "not ready" assertion below pass for
	// the wrong reason.
	scriptHook(d, hook.HookIntact, "hook present and application-owned")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	select {
	case <-fq.ran:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("queue never started")
	}
	stop := func() {
		t.Helper()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run = %v, want nil (recovery must keep the daemon enforcing)", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Run did not exit after cancel")
		}
	}
	return w, stop
}

// runDaemonForRecovery starts the daemon against fake seams, waits until the
// queue is running, cancels it, and returns the daemon (its live policy
// snapshot included) and its log.
func runDaemonForRecovery(t *testing.T, d *Daemon) (*Daemon, string) {
	t.Helper()
	w, stop := startDaemonRunning(t, d)
	stop()
	return d, w.text()
}

// httpPacket is the probe every recovery test uses: an HTTP flow the
// permissive configured file would allow.
func httpPacket() policy.Packet {
	return policy.Packet{
		Protocol:  policy.ProtoTCP,
		Src:       netip.MustParseAddr("10.0.0.5"),
		Dst:       netip.MustParseAddr("10.0.0.9"),
		DstPort:   80,
		State:     policy.StateNew,
		Direction: policy.DirOriginal,
	}
}

// snapshotStore returns every file in the store directory with its bytes, so
// a test can prove recovery never rewrites (or deletes) persistent state.
func snapshotStore(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(data)
	}
	return out
}

// TestRunReportsUnusableDurablePolicyOnRecovery pins the deny-first
// contract: an unusable durable policy is reported (log + counter), the
// daemon keeps enforcing with a policy that grants nothing — never the
// configured file, which here allows HTTP — and the store is untouched.
func TestRunReportsUnusableDurablePolicyOnRecovery(t *testing.T) {
	cases := []struct {
		name     string
		write    func(t *testing.T, dir string)
		wantKind string
	}{
		{
			name: "active version is corrupt",
			write: func(t *testing.T, dir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, "1.yaml"), []byte("version: 1\nrules: [ {\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "active.json"), []byte("{\"version\":\"1\",\"filename\":\"1.yaml\"}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantKind: "invalid",
		},
		{
			name: "active pointer is corrupt",
			write: func(t *testing.T, dir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, "active.json"), []byte("{not json\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantKind: "pointer",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := testOptions(t)
			opts.APIPort = 0
			opts.MetricsPort = 0
			// The configured file allows HTTP; the durable policy denies it.
			if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
				t.Fatal(err)
			}
			tc.write(t, opts.PolicyDir)
			before := snapshotStore(t, opts.PolicyDir)

			d, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			d, log := runDaemonForRecovery(t, d)
			if !strings.Contains(log, "deny-all") {
				t.Fatalf("recovery not reported as deny-first; log:\n%s", log)
			}
			if !strings.Contains(log, "durable active policy unusable") {
				t.Fatalf("recovery failure not reported; log:\n%s", log)
			}
			metrics := metricsText(d)
			want := `goshisen_policy_recovery_failures_total{kind="` + tc.wantKind + `"} 1`
			if !strings.Contains(metrics, want) {
				t.Errorf("missing %s in metrics:\n%s", want, metrics)
			}
			// The live policy denies the HTTP flow the configured file allows:
			// corruption cannot substitute it.
			if v := d.king.Snapshot().Decide(httpPacket()); v.Action != policy.ActionDrop {
				t.Fatalf("recovery verdict = %v, want DROP (deny-first; the configured file must not decide)", v.Action)
			}
			if got := snapshotStore(t, opts.PolicyDir); !equalStore(before, got) {
				t.Errorf("recovery modified the store: before=%v after=%v", before, got)
			}
		})
	}
}

// TestRecoveryCannotWidenBeyondActivePolicy is the packet-decision proof for
// the original finding: with a deny-all active policy and a permissive
// configured file, a recovery failure must not turn HTTP into ACCEPT.
func TestRecoveryCannotWidenBeyondActivePolicy(t *testing.T) {
	t.Run("recovery works: active policy decides", func(t *testing.T) {
		opts := testOptions(t)
		opts.APIPort = 0
		opts.MetricsPort = 0
		if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(opts.PolicyDir, "1.yaml"), []byte(denyAllPolicyYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(opts.PolicyDir, "active.json"), []byte("{\"version\":\"1\",\"filename\":\"1.yaml\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		d, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		d, log := runDaemonForRecovery(t, d)
		if !strings.Contains(log, "recovered active policy from store") {
			t.Fatalf("active policy not recovered; log:\n%s", log)
		}
		if strings.Contains(metricsText(d), "goshisen_policy_recovery_failures_total{") {
			t.Errorf("recovery failure counter set although recovery succeeded:\n%s", metricsText(d))
		}
		if v := d.king.Snapshot().Decide(httpPacket()); v.Action != policy.ActionDrop {
			t.Fatalf("verdict = %v, want DROP (the active deny-all policy decides)", v.Action)
		}
	})

	t.Run("recovery fails: deny-first, never the configured file", func(t *testing.T) {
		opts := testOptions(t)
		opts.APIPort = 0
		opts.MetricsPort = 0
		if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
			t.Fatal(err)
		}
		// The active policy version is missing: recovery cannot restore it.
		if err := os.WriteFile(filepath.Join(opts.PolicyDir, "active.json"), []byte("{\"version\":\"1\",\"filename\":\"1.yaml\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		d, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		d, _ = runDaemonForRecovery(t, d)
		if v := d.king.Snapshot().Decide(httpPacket()); v.Action != policy.ActionDrop {
			t.Fatalf("verdict = %v; want DROP — the configured file must never be substituted during recovery", v.Action)
		}
		if !strings.Contains(metricsText(d), `goshisen_policy_recovery_failures_total{kind="read"} 1`) {
			t.Errorf("recovery failure not counted:\n%s", metricsText(d))
		}
	})
}

// TestRecoveryKeepsEnforcingAndHoldsReadiness pins the composition: a
// recovery failure answers /readyz 503 while packets keep being decided, and
// the offload watcher cannot clear or restore that unrelated component.
func TestRecoveryKeepsEnforcingAndHoldsReadiness(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.PolicyDir, "active.json"), []byte("{not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	d.offloadInterval = 5 * time.Millisecond
	// The watcher's scripted read is a clean ruleset, so the offload watcher
	// would happily restore its own component; recovery must still hold
	// /readyz down.
	_, stop := startDaemonRunning(t, d)
	defer stop()

	if d.Ready() {
		t.Fatal("Ready() = true during deny-first recovery; want 503")
	}
	time.Sleep(50 * time.Millisecond) // let several offload ticks run
	if d.Ready() {
		t.Fatal("the offload watcher restored readiness during recovery")
	}
	if !d.readyBackend.Load() {
		t.Error("backend component cleared although the queue is up")
	}
	// Enforcement continues: the queue decides with the deny-all policy.
	if got := d.king.Snapshot().DefaultAction(); got != policy.ActionDrop {
		t.Errorf("default action during recovery = %v, want DROP", got)
	}
}

// TestRecoveryEndsOnExplicitPublish pins exit from recovery: a durable
// publish (SIGHUP path) installs a real policy, archives the unusable
// pointer, and restores readiness.
func TestRecoveryEndsOnExplicitPublish(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.PolicyDir, "2.yaml"), []byte(denyAllPolicyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	// No pointer while a version exists: corruption, not first boot.
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	_, stop := startDaemonRunning(t, d)
	defer stop()
	if d.Ready() {
		t.Fatal("Ready() = true with a missing pointer and stored versions")
	}

	d.reloadFromFile() // SIGHUP path: publish the configured file explicitly
	if !d.Ready() {
		t.Fatalf("ready after an explicit publish; log:\n%s", metricsText(d))
	}
	if d.recov.Load() != nil {
		t.Error("recovery state not cleared after a successful publish")
	}
	// The unusable pointer did not exist, so nothing needed archiving, and
	// the published file policy is live.
	if v := d.king.Snapshot().Decide(httpPacket()); v.Action != policy.ActionAccept {
		t.Fatalf("verdict after the explicit publish = %v, want the published file's ACCEPT", v.Action)
	}
}

// TestRecoveryArchivesUnusablePointerBeforeReplacingIt pins evidence
// preservation: the corrupted pointer survives the publish that ends
// recovery.
func TestRecoveryArchivesUnusablePointerBeforeReplacingIt(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	corrupt := "{not json\n"
	if err := os.WriteFile(filepath.Join(opts.PolicyDir, "active.json"), []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	_, stop := startDaemonRunning(t, d)
	defer stop()

	d.reloadFromFile()
	entries, derr := os.ReadDir(opts.PolicyDir)
	if derr != nil {
		t.Fatal(derr)
	}
	found := ""
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "active.json.corrupt-") {
			found = e.Name()
		}
	}
	if found == "" {
		t.Fatal("the unusable active pointer was not archived before being replaced")
	}
	archived, err := os.ReadFile(filepath.Join(opts.PolicyDir, found))
	if err != nil {
		t.Fatal(err)
	}
	if string(archived) != corrupt {
		t.Errorf("archived pointer = %q, want the original corrupt bytes %q", archived, corrupt)
	}
}

// TestValidStoreSurvivesInvalidConfiguredFile pins the ordering change: a
// bad configured file must not block recovering a valid stored policy.
func TestValidStoreSurvivesInvalidConfiguredFile(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	if err := os.WriteFile(opts.PolicyFile, []byte("version: 1\nrules: [ {\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.PolicyDir, "7.yaml"), []byte(denyAllPolicyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.PolicyDir, "active.json"), []byte("{\"version\":\"7\",\"filename\":\"7.yaml\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	d, log := runDaemonForRecovery(t, d)
	if !strings.Contains(log, "recovered active policy from store") {
		t.Fatalf("valid stored policy not recovered despite an invalid configured file; log:\n%s", log)
	}
	if v := d.king.Snapshot().Decide(httpPacket()); v.Action != policy.ActionDrop {
		t.Fatalf("verdict = %v, want DROP (the stored deny-all policy decides)", v.Action)
	}
	if strings.Contains(metricsText(d), "goshisen_policy_recovery_failures_total{") {
		t.Errorf("recovery failure counted although the store was usable:\n%s", metricsText(d))
	}
}

// TestFirstBootStillUsesTheConfiguredFile pins that initialization is
// unchanged: a genuinely empty store uses the file policy and is ready.
func TestFirstBootStillUsesTheConfiguredFile(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	_, stop := startDaemonRunning(t, d)
	defer stop()
	if !d.Ready() {
		t.Fatal("first boot with an empty store is not ready")
	}
	if v := d.king.Snapshot().Decide(httpPacket()); v.Action != policy.ActionAccept {
		t.Fatalf("first-boot verdict = %v, want the configured file's ACCEPT", v.Action)
	}
	if strings.Contains(metricsText(d), "goshisen_policy_recovery_failures_total{") {
		t.Errorf("first boot counted as a recovery failure:\n%s", metricsText(d))
	}
}

// TestFirstBootInvalidFileRefusesStartup pins fail-closed by absence on a
// fresh store: nothing to enforce and nothing to recover.
func TestFirstBootInvalidFileRefusesStartup(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	if err := os.WriteFile(opts.PolicyFile, []byte("version: 1\nrules: [ {\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	hookCalls := 0
	d.installHook = func(context.Context, hook.Ruleset) error { hookCalls++; return nil }
	if err := d.Run(context.Background()); err == nil {
		t.Fatal("Run succeeded with an empty store and an invalid configured file")
	}
	if hookCalls != 0 {
		t.Errorf("installHook called %d time(s) on a refused startup; want 0 (no inet goshisen table)", hookCalls)
	}
}

// TestRepeatedRestartDuringCorruptionIsDeterministic pins S11: every restart
// re-enters deny-first recovery, never the configured file, and the store is
// untouched each time.
func TestRepeatedRestartDuringCorruptionIsDeterministic(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.PolicyDir, "active.json"), []byte("{not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshotStore(t, opts.PolicyDir)
	for i := range 3 {
		d, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		d2, _ := runDaemonForRecovery(t, d)
		if v := d2.king.Snapshot().Decide(httpPacket()); v.Action != policy.ActionDrop {
			t.Fatalf("restart %d: verdict = %v, want DROP (deny-first every time)", i, v.Action)
		}
		if got := snapshotStore(t, opts.PolicyDir); !equalStore(before, got) {
			t.Fatalf("restart %d modified the store: %v vs %v", i, before, got)
		}
	}
}

// TestRecoveryContractIsScopeIndependent pins that the contract is the same
// for the default and OpenWrt hook scopes (Linux and OpenWrt).
func TestRecoveryContractIsScopeIndependent(t *testing.T) {
	for _, scope := range []string{config.HookScopeForwardAll, config.HookScopeOpenWrt} {
		t.Run(scope, func(t *testing.T) {
			opts := testOptions(t)
			opts.APIPort = 0
			opts.MetricsPort = 0
			opts.HookScope = scope
			if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(opts.PolicyDir, "active.json"), []byte("{not json\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			d, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			_, stop := startDaemonRunning(t, d)
			defer stop()
			if d.Ready() {
				t.Fatal("not-ready expected during recovery")
			}
			if v := d.king.Snapshot().Decide(httpPacket()); v.Action != policy.ActionDrop {
				t.Fatalf("verdict = %v, want DROP under scope %s", v.Action, scope)
			}
		})
	}
}

// TestConcurrentReloadDuringRecoveryIsRaceSafe pins the mutex contract: a
// SIGHUP publish racing the recovery state cannot lose an update or tear the
// store (run with -race).
func TestConcurrentReloadDuringRecoveryIsRaceSafe(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.PolicyDir, "active.json"), []byte("{not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	_, stop := startDaemonRunning(t, d)
	defer stop()

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.reloadFromFile()
		}()
	}
	wg.Wait()

	// Whatever order the writers took, the store and the live policy agree
	// and recovery has ended.
	if d.recov.Load() != nil {
		t.Error("recovery state survives a successful publish race")
	}
	active, err := d.store.Active()
	if err != nil {
		t.Fatalf("store unusable after concurrent publishes: %v", err)
	}
	if active == "" {
		t.Fatal("no active version after concurrent publishes")
	}
	if !d.Ready() {
		t.Error("not ready after recovery ended")
	}
}

// equalStore compares two store snapshots.
func equalStore(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// text returns the writer's current contents.
func (w *syncWriter) text() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}
