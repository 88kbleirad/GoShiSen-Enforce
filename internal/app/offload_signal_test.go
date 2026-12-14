package app

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/config"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/hook"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/packet"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
)

func metricsText(d *Daemon) string {
	var buf bytes.Buffer
	d.Metrics().WritePrometheus(&buf)
	return buf.String()
}

// gaugeValue returns exactly `name`'s sample line ("name value"), never its
// HELP text, which also starts with the metric name.
func gaugeValue(d *Daemon, name string) string {
	for _, ln := range strings.Split(metricsText(d), "\n") {
		if strings.HasPrefix(ln, name+" ") {
			return ln
		}
	}
	return ""
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestWatchFlowOffloadPublishesActiveGauge pins the documented
// flow-offload signal (README: "exposes goshisen_flow_offload_active";
// SECURITY.md: "plus goshisen_flow_offload_active 1"): the daemon must
// export 1 while offloading is detected and 0 once the ruleset is clean.
func TestWatchFlowOffloadPublishesActiveGauge(t *testing.T) {
	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	var offload atomic.Bool
	offload.Store(true)
	scriptOffload(d, func() hook.FlowOffloadReport {
		if offload.Load() {
			return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flowtable f"}
		}
		return hook.FlowOffloadReport{State: hook.FlowOffloadDisabled}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	waitFor(t, "goshisen_flow_offload_active 1 while offloading is detected", func() bool {
		return gaugeValue(d, "goshisen_flow_offload_active") == "goshisen_flow_offload_active 1"
	})
	offload.Store(false)
	waitFor(t, "goshisen_flow_offload_active 0 once offloading is gone", func() bool {
		return gaugeValue(d, "goshisen_flow_offload_active") == "goshisen_flow_offload_active 0"
	})
}

// TestWatchFlowOffloadEnforceHoldsReadinessOnUnknownState pins the enforce
// contract when detection itself cannot run: the daemon cannot prove the
// queue still sees established flows, and enforce is the policy that
// refuses to start in that state, so readiness must not claim the
// enforcement path is intact.
func TestWatchFlowOffloadEnforceHoldsReadinessOnUnknownState(t *testing.T) {
	opts := testOptions(t)
	opts.OffloadPolicy = config.OffloadPolicyEnforce
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	var state atomic.Int32
	state.Store(int32(hook.FlowOffloadUnknown))
	scriptOffload(d, func() hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadState(state.Load()), Detail: "nft -a list ruleset failed"}
	})
	d.disableFlowOffload = func(context.Context) hook.FlowOffloadReport {
		t.Error("disable attempted for an unknown state; it must not be")
		return hook.FlowOffloadReport{}
	}
	readyUp(d)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	waitFor(t, "readiness to drop while enforce cannot verify the state", func() bool { return !d.Ready() })
	state.Store(int32(hook.FlowOffloadDisabled))
	waitFor(t, "readiness to recover once detection runs again", func() bool { return d.Ready() })
}

// TestWatchFlowOffloadAllowBypassKeepsReadiness pins the documented
// diagnostic hatch (docs/design/offload-disable.md §4): allow_bypass
// downgrades enforce to warn semantics, and warn never touches readiness.
func TestWatchFlowOffloadAllowBypassKeepsReadiness(t *testing.T) {
	opts := testOptions(t)
	opts.OffloadPolicy = config.OffloadPolicyEnforce
	opts.AllowBypass = true
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	scriptOffload(d, func() hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flowtable f"}
	})
	d.disableFlowOffload = func(context.Context) hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadFailed, Active: true, Detail: "nft -f failed"}
	}
	readyUp(d)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	// Several ticks, still ready: allow_bypass means "do not degrade".
	time.Sleep(60 * time.Millisecond)
	if !d.Ready() {
		t.Fatal("readiness dropped under enforce + allow_bypass (warn semantics must keep readiness untouched)")
	}
}

// TestWatchFlowOffloadReadinessPolicyIgnoresUnknownState pins the
// asymmetry documented in docs/design/offload-disable.md §4: `readiness`
// reports a *proven* gap, so an unprovable state (unknown) does not hold it
// back, while `enforce` treats unknown as unsafe (previous test).
func TestWatchFlowOffloadReadinessPolicyIgnoresUnknownState(t *testing.T) {
	opts := testOptions(t)
	opts.OffloadPolicy = config.OffloadPolicyReadiness
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	scriptOffload(d, func() hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadUnknown, Detail: "nft -a list ruleset failed"}
	})
	readyUp(d)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	time.Sleep(60 * time.Millisecond)
	if !d.Ready() {
		t.Fatal("readiness mode dropped readiness for an unknown state; it reports only proven gaps")
	}
}

// TestEnforceGapDegradesReadinessNotEnforcement pins the separation the
// audit asked for: readiness is a report. With an enforce-mode gap that
// cannot be closed, /readyz must be 503 while the queue keeps deciding
// packets with the active policy.
func TestEnforceGapDegradesReadinessNotEnforcement(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	opts.OffloadPolicy = config.OffloadPolicyEnforce
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	// The gap appears only after startup: an enforce-mode gap at startup
	// makes Run fail before the hook (fail-closed by absence), which the
	// startup tests already pin.
	var gap atomic.Bool
	scriptOffload(d, func() hook.FlowOffloadReport {
		if gap.Load() {
			return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flowtable f"}
		}
		return hook.FlowOffloadReport{State: hook.FlowOffloadDisabled}
	})
	d.disableFlowOffload = func(context.Context) hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadFailed, Active: true, Detail: "nft -f failed"}
	}
	d.offloadInterval = 5 * time.Millisecond

	fq := newFakeQueue()
	d.installHook = func(context.Context, hook.Ruleset) error { return nil }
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
	if !d.Ready() {
		t.Fatal("not ready at startup although no gap existed yet")
	}
	gap.Store(true)
	waitFor(t, "readiness to drop while the enforce-mode gap is open", func() bool { return !d.Ready() })

	// Enforcement continues: the queue's decider still returns the active
	// policy's verdict (default DROP for the fixture policy).
	if fq.decider == nil {
		t.Fatal("decider not installed")
	}
	pkt := policy.Packet{Protocol: policy.ProtoTCP, Src: netip.MustParseAddr("10.0.0.5"),
		Dst: netip.MustParseAddr("10.0.0.9"), DstPort: 80, State: policy.StateNew, Direction: policy.DirOriginal}
	if v := fq.decider(pkt); v.Action != policy.ActionDrop {
		t.Fatalf("verdict while not ready = %v, want the active policy's DROP (readiness must not gate enforcement)", v.Action)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit after cancel")
	}
}

// TestWatchFlowOffloadEnforceHoldsReadinessWhenGapUnclosed pins the
// offload_policy=enforce runtime contract: an offload that appears after
// startup and cannot be disabled leaves the enforcement gap open, so the
// daemon must stop reporting ready (the same signal readiness mode gives)
// and recover once the gap is gone. A 200 on /readyz here tells the
// supervisor everything is enforcing while established flows bypass the
// queue.
func TestWatchFlowOffloadEnforceHoldsReadinessWhenGapUnclosed(t *testing.T) {
	opts := testOptions(t)
	opts.OffloadPolicy = config.OffloadPolicyEnforce
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	var offload atomic.Bool
	offload.Store(true)
	scriptOffload(d, func() hook.FlowOffloadReport {
		if offload.Load() {
			return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flowtable f"}
		}
		return hook.FlowOffloadReport{State: hook.FlowOffloadDisabled}
	})
	d.disableFlowOffload = func(context.Context) hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadFailed, Active: true, Detail: "nft -f failed"}
	}
	readyUp(d)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	waitFor(t, "readiness to drop while the enforce-mode gap is open", func() bool { return !d.Ready() })
	offload.Store(false)
	waitFor(t, "readiness to recover once the gap is gone", func() bool { return d.Ready() })
}
