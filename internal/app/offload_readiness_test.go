package app

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/config"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/hook"
)

// The readiness contract under offload_policy=enforce (maintainer decision):
// disabled → ready, enabled → not ready until the disable is verified,
// failed → not ready, unknown → not ready; allow_bypass keeps the documented
// warn semantics and never changes readiness. offload_signal_test.go pins the
// watcher's behaviour; these tests pin the contract itself, the runtime
// transitions (including recovery and cancellation), and that readiness
// degradations never double as a packet-path action.

// TestOffloadReadinessEffectFor pins the single contract startup and the
// runtime watcher share, for every (policy, allow_bypass, state) triple.
func TestOffloadReadinessEffectFor(t *testing.T) {
	const (
		untouched = offloadReadinessUntouched
		degraded  = offloadReadinessDegraded
		restored  = offloadReadinessRestored
	)
	states := []struct {
		name string
		rep  hook.FlowOffloadReport
	}{
		{"disabled", hook.FlowOffloadReport{State: hook.FlowOffloadDisabled}},
		{"enabled", hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true}},
		{"failed", hook.FlowOffloadReport{State: hook.FlowOffloadFailed, Active: true}},
		{"unknown", hook.FlowOffloadReport{State: hook.FlowOffloadUnknown}},
	}
	cases := []struct {
		policy      string
		allowBypass bool
		want        map[string]offloadReadinessEffect
	}{
		{config.OffloadPolicyWarn, false, map[string]offloadReadinessEffect{
			"disabled": untouched, "enabled": untouched, "failed": untouched, "unknown": untouched,
		}},
		{config.OffloadPolicyRefuse, false, map[string]offloadReadinessEffect{
			"disabled": untouched, "enabled": untouched, "failed": untouched, "unknown": untouched,
		}},
		{config.OffloadPolicyReadiness, false, map[string]offloadReadinessEffect{
			// readiness reports a *proven* gap only.
			"disabled": restored, "enabled": degraded, "failed": degraded, "unknown": restored,
		}},
		{config.OffloadPolicyEnforce, false, map[string]offloadReadinessEffect{
			"disabled": restored, "enabled": degraded, "failed": degraded, "unknown": degraded,
		}},
		{config.OffloadPolicyEnforce, true, map[string]offloadReadinessEffect{
			// allow_bypass is documented warn semantics.
			"disabled": untouched, "enabled": untouched, "failed": untouched, "unknown": untouched,
		}},
	}
	for _, c := range cases {
		for _, st := range states {
			got := offloadReadinessEffectFor(c.policy, c.allowBypass, st.rep)
			if got != c.want[st.name] {
				t.Errorf("offloadReadinessEffectFor(%q, allow_bypass=%v, %s) = %v, want %v",
					c.policy, c.allowBypass, st.name, got, c.want[st.name])
			}
		}
	}
}

// TestWatchFlowOffloadEnforceReadinessTracksTransitions drives the watcher
// through disabled → enabled → disabled → unknown → disabled under
// offload_policy=enforce and asserts readiness follows the contract at every
// step: a gap (enabled, its disable unverified) and an unprovable state
// (unknown) hold /readyz at 503, and a provably clean ruleset restores it.
func TestWatchFlowOffloadEnforceReadinessTracksTransitions(t *testing.T) {
	opts := testOptions(t)
	opts.OffloadPolicy = config.OffloadPolicyEnforce
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	var state atomic.Int32
	state.Store(int32(hook.FlowOffloadDisabled))
	scriptOffload(d, func() hook.FlowOffloadReport {
		s := hook.FlowOffloadState(state.Load())
		return hook.FlowOffloadReport{State: s, Active: s == hook.FlowOffloadEnabled || s == hook.FlowOffloadFailed}
	})
	// The disable never takes effect: an enabled state stays a gap.
	d.disableFlowOffload = func(context.Context) hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadFailed, Active: true, Detail: "nft -f failed"}
	}
	// Start with the offload component down: the first (disabled) tick must
	// restore it on its own, so the assertion cannot pass on the initial
	// value.
	readyUp(d)
	d.readyOffload.Store(false)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	steps := []struct {
		state hook.FlowOffloadState
		want  bool
		what  string
	}{
		{hook.FlowOffloadDisabled, true, "disabled ruleset is ready"},
		{hook.FlowOffloadEnabled, false, "enabled ruleset whose disable was not verified is not ready"},
		{hook.FlowOffloadDisabled, true, "readiness recovers once the gap is gone"},
		{hook.FlowOffloadUnknown, false, "unknown cannot claim safety under enforce"},
		{hook.FlowOffloadDisabled, true, "readiness recovers after detection runs again"},
	}
	for _, step := range steps {
		state.Store(int32(step.state))
		waitFor(t, step.what, func() bool { return d.Ready() == step.want })
	}
}

// TestWatchFlowOffloadReadinessOnFailedState pins the `failed` state
// directly from detection (not only as the result of a disable): a
// disable that did not take effect is a proven gap, so both policies that
// carry offloading into readiness must report 503.
func TestWatchFlowOffloadReadinessOnFailedState(t *testing.T) {
	for _, policy := range []string{config.OffloadPolicyReadiness, config.OffloadPolicyEnforce} {
		t.Run(policy, func(t *testing.T) {
			opts := testOptions(t)
			opts.OffloadPolicy = policy
			d, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			scriptOffload(d, func() hook.FlowOffloadReport {
				return hook.FlowOffloadReport{State: hook.FlowOffloadFailed, Active: true, Detail: "disable did not take effect"}
			})
			readyUp(d)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

			waitFor(t, "readiness to drop for a failed (unclosed) disable", func() bool { return !d.Ready() })
		})
	}
}

// TestWatchFlowOffloadNeverTouchesReadinessForWarnPolicies pins that the
// reporting-only policies leave readiness exactly as startup set it, in
// both directions (a gap must not degrade it and a clean ruleset must not
// raise it after something else cleared it).
func TestWatchFlowOffloadNeverTouchesReadinessForWarnPolicies(t *testing.T) {
	for _, policy := range []string{config.OffloadPolicyWarn, config.OffloadPolicyRefuse} {
		t.Run(policy, func(t *testing.T) {
			opts := testOptions(t)
			opts.OffloadPolicy = policy
			d, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			var gap atomic.Bool
			gap.Store(true)
			scriptOffload(d, func() hook.FlowOffloadReport {
				if gap.Load() {
					return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flowtable f"}
				}
				return hook.FlowOffloadReport{State: hook.FlowOffloadDisabled}
			})
			readyUp(d)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

			time.Sleep(50 * time.Millisecond)
			if !d.Ready() {
				t.Fatalf("%s degraded readiness for an offload gap; it only reports", policy)
			}
			// A cleared state must not resurrect readiness either: with the
			// backend component down (an unrelated failure), the watcher must
			// not touch it.
			d.readyBackend.Store(false)
			gap.Store(false)
			time.Sleep(50 * time.Millisecond)
			if d.Ready() {
				t.Fatalf("%s raised readiness; it never owns it", policy)
			}
		})
	}
}

// TestWatchFlowOffloadStopsOnCancelAndLeavesReadinessAlone pins cancellation:
// the watcher returns when its context is cancelled and does not raise
// readiness on the way out (Run clears readiness on every exit path, and a
// late tick must not undo that).
func TestWatchFlowOffloadStopsOnCancelAndLeavesReadinessAlone(t *testing.T) {
	opts := testOptions(t)
	opts.OffloadPolicy = config.OffloadPolicyEnforce
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	scriptOffload(d, func() hook.FlowOffloadReport {
		calls.Add(1)
		return hook.FlowOffloadReport{State: hook.FlowOffloadDisabled}
	})
	readyUp(d)
	d.readyOffload.Store(false)

	ctx, cancel := context.WithCancel(context.Background())
	// An interval far larger than the test: no tick fires before the cancel,
	// so a change to readiness could only come from the shutdown path.
	exited := make(chan struct{})
	go func() { d.watchRuleset(ctx, time.Hour, hook.Ruleset{}); close(exited) }()

	cancel()
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not return after cancellation")
	}
	if d.Ready() || d.readyOffload.Load() {
		t.Fatal("watcher raised the offload readiness component after cancellation")
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("detection ran %d time(s) before cancellation; want 0 (no work without a tick)", got)
	}
}
