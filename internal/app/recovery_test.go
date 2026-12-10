package app

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/hook"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/packet"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
)

// runDaemonForRecovery starts the daemon against fake seams, waits until the
// queue is running, cancels it, and returns the daemon (its live policy
// snapshot included) and its log.
func runDaemonForRecovery(t *testing.T, d *Daemon) (*Daemon, string) {
	t.Helper()
	var logBuf bytes.Buffer
	d.log = newLoggerTo(&logBuf, d.opts)

	fq := newFakeQueue()
	d.installHook = func(hook.Ruleset) error { return nil }
	d.openQueue = func(packet.Options) (Queue, error) { return fq, nil }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	select {
	case <-fq.ran:
	case <-time.After(3 * time.Second):
		t.Fatal("queue never started")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run = %v, want nil (the configured policy file must keep the daemon enforcing)", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit after cancel")
	}
	return d, logBuf.String()
}

// TestRunReportsUnusableDurablePolicyOnRecovery pins recovery
// observability: when the durable active pointer or its policy version
// cannot be used, the daemon falls back to the configured policy file —
// correctly, fail-closed wrt the daemon — but it must say so in the log and
// in goshisen_policy_recovery_failures_total{kind}, so an operator who
// applied a stricter policy over the API can tell it was not restored.
func TestRunReportsUnusableDurablePolicyOnRecovery(t *testing.T) {
	http := policy.Packet{
		Protocol:  policy.ProtoTCP,
		Src:       netip.MustParseAddr("10.0.0.5"),
		Dst:       netip.MustParseAddr("10.0.0.9"),
		DstPort:   80,
		State:     policy.StateNew,
		Direction: policy.DirOriginal,
	}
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

			d, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			d, log := runDaemonForRecovery(t, d)
			if !strings.Contains(log, "durable active policy") {
				t.Fatalf("recovery failure not reported; log:\n%s", log)
			}
			metrics := metricsText(d)
			want := `goshisen_policy_recovery_failures_total{kind="` + tc.wantKind + `"} 1`
			if !strings.Contains(metrics, want) {
				t.Errorf("missing %s in metrics:\n%s", want, metrics)
			}
			// The decision the fallback produced for the HTTP probe is the
			// configured file's (ACCEPT) — see
			// TestRecoveryFallbackWidensBeyondActivePolicy.
			if v := d.king.Snapshot().Decide(http); v.Action != policy.ActionAccept {
				t.Fatalf("fallback verdict = %v, want the configured file's ACCEPT", v.Action)
			}
		})
	}
}

const (
	// permissivePolicyYAML is the configured policy file: it allows HTTP.
	permissivePolicyYAML = "version: 1\ndefault_action: DROP\nrules:\n  - id: allow-http\n    action: ACCEPT\n    protocol: tcp\n    dst_port: 80\n    state: [NEW]\n"
	// denyAllPolicyYAML is the durable active policy: it denies everything.
	denyAllPolicyYAML = "version: 1\ndefault_action: DROP\nrules: []\n"
)

// TestRecoveryFallbackWidensBeyondActivePolicy characterizes the recovery
// fallback (audit area 3): the durable active policy is authoritative, but
// when it cannot be restored the daemon enforces the *configured policy
// file* instead. That file is a different policy — here it allows HTTP
// while the active policy denied it — so a recovery failure silently widens
// what the firewall permits.
//
// This test pins the CURRENT behavior. docs/design/policy-recovery.md
// proposes a deny-first recovery contract; when that lands, the second case
// must be updated to expect DROP (with the daemon still ready, since an
// all-DROP policy is a valid enforcement state).
func TestRecoveryFallbackWidensBeyondActivePolicy(t *testing.T) {
	http := policy.Packet{
		Protocol:  policy.ProtoTCP,
		Src:       netip.MustParseAddr("10.0.0.5"),
		Dst:       netip.MustParseAddr("10.0.0.9"),
		DstPort:   80,
		State:     policy.StateNew,
		Direction: policy.DirOriginal,
	}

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
		if v := d.king.Snapshot().Decide(http); v.Action != policy.ActionDrop {
			t.Fatalf("verdict = %v, want DROP (the active deny-all policy decides)", v.Action)
		}
	})

	t.Run("recovery fails: configured file widens the decision", func(t *testing.T) {
		opts := testOptions(t)
		opts.APIPort = 0
		opts.MetricsPort = 0
		opts.PolicyFile = filepath.Join(t.TempDir(), "policy.yaml")
		if err := os.WriteFile(opts.PolicyFile, []byte(permissivePolicyYAML), 0o644); err != nil {
			t.Fatal(err)
		}
		// The active policy file is unreadable (missing): recovery cannot
		// restore it, and the daemon falls back to the permissive file.
		if err := os.WriteFile(filepath.Join(opts.PolicyDir, "active.json"), []byte("{\"version\":\"1\",\"filename\":\"1.yaml\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		d, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		d, _ = runDaemonForRecovery(t, d)
		v := d.king.Snapshot().Decide(http)
		if v.Action != policy.ActionAccept {
			t.Fatalf("verdict = %v; want ACCEPT, demonstrating that the fallback grants what the (unreachable) active policy denied", v.Action)
		}
		if !strings.Contains(metricsText(d), `goshisen_policy_recovery_failures_total{kind="read"} 1`) {
			t.Errorf("recovery failure not counted:\n%s", metricsText(d))
		}
	})
}
