package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
)

// Phase 4 F5 (docs/design/phase4-reliability-investigation.md §2/F5): a failed
// publication during deny-first recovery. The recovery contract
// (docs/design/policy-recovery.md §5) says a publish is what ends recovery;
// here the publish cannot land at all, so recovery must continue rather than
// quietly substituting the configured file.
func TestFailedRecoveryPublicationKeepsDenyFirst(t *testing.T) {
	if os.Geteuid() == 0 {
		// The test injects the failure with directory permissions, which root
		// bypasses.
		t.Skip("running as root: directory permissions do not deny writes")
	}
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	// A stored version with no pointer: corruption, not first boot, so the
	// daemon starts in deny-first recovery.
	if err := os.WriteFile(filepath.Join(opts.PolicyDir, "2.yaml"), []byte(denyAllPolicyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	_, stop := startDaemonRunning(t, d)
	defer stop()
	if d.Ready() {
		t.Fatal("Ready() = true during deny-first recovery")
	}

	// The operator's explicit publish (SIGHUP path) cannot land: the store is
	// unwritable.
	if err := os.Chmod(opts.PolicyDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(opts.PolicyDir, 0o700) }()

	d.reloadFromFile()

	if d.recov.Load() == nil {
		t.Error("recovery state was cleared by a publication that never landed")
	}
	if d.Ready() {
		t.Error("Ready() = true after a failed publication; the durable state is still unusable")
	}
	if v := d.king.Snapshot().Decide(httpPacket()); v.Action != policy.ActionDrop {
		t.Fatalf("verdict after the failed publication = %v, want DROP (deny-first; the configured file must not substitute)", v.Action)
	}
	if got := metricsText(d); !strings.Contains(got, `goshisen_policy_updates_total{outcome="failure"} 1`) {
		t.Errorf("failed publication not counted:\n%s", got)
	}
	// No divergence: the store never gained a usable pointer, so nothing
	// claims a policy the daemon is not enforcing.
	if _, err := os.Stat(filepath.Join(opts.PolicyDir, "active.json")); err == nil {
		t.Error("active.json appeared although the publication failed")
	}

	// Restoring the store lets the publish land and ends recovery — the failure
	// was an availability problem, not corruption.
	if err := os.Chmod(opts.PolicyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	d.reloadFromFile()
	if d.recov.Load() != nil {
		t.Error("recovery did not end after the publication landed")
	}
	if !d.Ready() {
		t.Errorf("Ready() = false after a successful publication:\n%s", metricsText(d))
	}
	if v := d.king.Snapshot().Decide(httpPacket()); v.Action != policy.ActionAccept {
		t.Fatalf("verdict after the successful publication = %v, want the published file's ACCEPT", v.Action)
	}
}
