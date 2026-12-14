package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/hook"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/packet"
)

// Hook-drift contract (Phase 4, F1): what the ruleset watcher does with a
// table inet goshisen that disappeared, changed or is no longer provably the
// application's. The watcher owns exactly one readiness component (readyHook)
// and repairs only what it can prove is its own.

// hookDriftDaemon returns a daemon whose ruleset read is scripted by fn and
// whose repairs are counted.
func hookDriftDaemon(t *testing.T, fn func() hook.HookState) (*Daemon, *syncWriter, *atomic.Int64) {
	t.Helper()
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	w := &syncWriter{}
	d.log = newLoggerTo(w, d.opts)
	d.observeRuleset = func(context.Context, hook.Ruleset) rulesetObservation {
		return scriptedHook(fn(), "scripted")
	}
	installs := &atomic.Int64{}
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error {
		installs.Add(1)
		return nil
	}
	return d, w, installs
}

// TestWatchRulesetHookStatesOwnOnlyHookReadiness drives every drift state
// through the watcher: each one clears the hook component and leaves the
// backend, offload and recovery components exactly as they were, and an intact
// table restores only the hook component.
func TestWatchRulesetHookStatesOwnOnlyHookReadiness(t *testing.T) {
	var state atomic.Int32
	state.Store(int32(hook.HookIntact))
	d, _, _ := hookDriftDaemon(t, func() hook.HookState { return hook.HookState(state.Load()) })
	// A state that keeps drifting must not hammer the test: the cap suspends
	// repair after one attempt, which is irrelevant to readiness ownership.
	d.hookReconcileCap = 1
	d.hookReconcileCeiling = time.Hour

	readyUp(d)
	// The backend and recovery components are down: nothing the hook path does
	// may raise them.
	d.readyBackend.Store(false)
	d.readyRecovery.Store(false)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	for _, st := range []hook.HookState{hook.HookAbsent, hook.HookModified, hook.HookConflict, hook.HookUnverifiable} {
		state.Store(int32(st))
		waitFor(t, "hook readiness to clear for "+st.String(), func() bool { return !d.readyHook.Load() })
		if d.readyBackend.Load() || d.readyRecovery.Load() {
			t.Fatalf("%s: the hook path raised a component it does not own (backend=%v recovery=%v)",
				st, d.readyBackend.Load(), d.readyRecovery.Load())
		}
		if !d.readyOffload.Load() {
			t.Fatalf("%s: the hook path cleared the offload component", st)
		}
		if d.Ready() {
			t.Fatalf("%s: /readyz is 200 with the hook down", st)
		}
	}

	state.Store(int32(hook.HookIntact))
	waitFor(t, "hook readiness to return once the table is intact", func() bool { return d.readyHook.Load() })
	if d.readyBackend.Load() || d.readyRecovery.Load() {
		t.Fatal("the hook path restored a component it does not own")
	}
}

// TestHookRepairIsVerifiedBeforeReadiness proves the repair order: the attempt
// alone raises nothing, and readiness returns only after the verification read
// shows an intact, application-owned table.
func TestHookRepairIsVerifiedBeforeReadiness(t *testing.T) {
	var installed atomic.Bool
	d, _, installs := hookDriftDaemon(t, func() hook.HookState {
		if installed.Load() {
			return hook.HookIntact // the install "took effect"
		}
		return hook.HookAbsent
	})
	installing := make(chan struct{})
	release := make(chan struct{})
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error {
		installs.Add(1)
		installed.Store(true)
		close(installing)
		<-release
		return nil
	}
	readyUp(d)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	select {
	case <-installing:
	case <-time.After(2 * time.Second):
		t.Fatal("the watcher never attempted a repair for an absent table")
	}
	if d.readyHook.Load() {
		t.Fatal("readiness was raised while the repair was still in flight")
	}
	close(release)
	waitFor(t, "readiness to return after the verified repair", func() bool { return d.readyHook.Load() })
	if got := installs.Load(); got != 1 {
		t.Fatalf("repairs = %d, want 1 (a verified repair must not be repeated)", got)
	}
	text := metricsText(d)
	if !strings.Contains(text, "goshisen_hook_present 1") {
		t.Errorf("hook_present is not 1 after a verified repair:\n%s", text)
	}
	if !strings.Contains(text, `goshisen_hook_reconcile_total{outcome="success"} 1`) {
		t.Errorf("the repair is not counted as a success:\n%s", text)
	}
}

// TestHookBackoffGrowsToTheCeiling pins the repair schedule without timing:
// the first retry waits one observation interval, each failure doubles the
// wait, and the ceiling bounds it — a ceiling below the interval wins, because
// the ceiling is the contract's bound.
func TestHookBackoffGrowsToTheCeiling(t *testing.T) {
	const interval = 10 * time.Second
	dr := &hookDrift{}
	want := []time.Duration{
		interval, 20 * time.Second, 40 * time.Second, 80 * time.Second,
		160 * time.Second, 300 * time.Second, 300 * time.Second,
	}
	for i, w := range want {
		if got := dr.growBackoff(interval, 300*time.Second); got != w {
			t.Fatalf("backoff #%d = %v, want %v", i+1, got, w)
		}
	}
	small := &hookDrift{}
	if got := small.growBackoff(time.Minute, 5*time.Second); got != 5*time.Second {
		t.Errorf("backoff with a ceiling below the interval = %v, want the ceiling", got)
	}
}

// TestHookRepairAttemptsAreGatedByTheBackoff proves a persistent drift is not
// retried on every tick: with the ceiling at one interval's worth of wait, the
// attempts in a fixed window are bounded by that wait, not by the tick.
func TestHookRepairAttemptsAreGatedByTheBackoff(t *testing.T) {
	// Every read says modified, so every attempt fails verification and the
	// backoff never resets.
	d, _, installs := hookDriftDaemon(t, func() hook.HookState { return hook.HookModified })
	d.hookReconcileCap = 1000
	d.hookReconcileCeiling = 50 * time.Millisecond
	readyUp(d)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	time.Sleep(250 * time.Millisecond)
	got := installs.Load()
	if got == 0 {
		t.Fatal("no repair was attempted at all")
	}
	// ~50 ticks fit in the window, and the schedule is 5, 10, 20, 40, then
	// 50 ms each: at most ten attempts, against ~50 if every tick retried.
	if got > 10 {
		t.Fatalf("repairs = %d in 250 ms with a 50 ms backoff ceiling and a 5 ms tick: the backoff is not gating the attempts", got)
	}
}

// TestHookRepairCountsAnIneffectiveInstallAsFailure pins the difference between
// "installed" and "effective": an install that returns nil but leaves a table
// the verification read does not accept is a failure, readiness stays down, and
// the attempt is counted as failed.
func TestHookRepairCountsAnIneffectiveInstallAsFailure(t *testing.T) {
	d, _, installs := hookDriftDaemon(t, func() hook.HookState { return hook.HookModified })
	d.hookReconcileCap = 2
	d.hookReconcileCeiling = 20 * time.Millisecond
	readyUp(d)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	waitFor(t, "the cap to suspend repair after ineffective installs", func() bool { return installs.Load() >= 2 })
	time.Sleep(60 * time.Millisecond)
	if got := installs.Load(); got != 2 {
		t.Fatalf("repairs = %d after the cap, want 2 (repair must stay suspended)", got)
	}
	if d.readyHook.Load() || d.Ready() {
		t.Fatal("readiness returned on an install that was never verified effective")
	}
	text := metricsText(d)
	if !strings.Contains(text, `goshisen_hook_reconcile_total{outcome="failed"} 2`) {
		t.Errorf("ineffective installs are not counted as failures:\n%s", text)
	}
	if !strings.Contains(text, "goshisen_hook_present 0") {
		t.Errorf("hook_present is not 0 while the table is modified:\n%s", text)
	}
}

// TestHookConflictIsReportedAndNeverWritten pins the ownership boundary: a
// table holding content the daemon cannot prove is its own is reported and
// readiness drops, but the daemon never writes to it — no install, ever.
func TestHookConflictIsNeverWritten(t *testing.T) {
	d, w, installs := hookDriftDaemon(t, func() hook.HookState { return hook.HookConflict })
	d.hookReconcileCeiling = 10 * time.Millisecond
	readyUp(d)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	waitFor(t, "hook readiness to clear on an ownership conflict", func() bool { return !d.readyHook.Load() })
	time.Sleep(60 * time.Millisecond) // several ticks
	if got := installs.Load(); got != 0 {
		t.Fatalf("the daemon wrote the ruleset %d time(s) while the table was not provably its own", got)
	}
	if log := w.String(); !strings.Contains(log, "refusing to write table inet goshisen") {
		t.Errorf("the conflict was not reported:\n%s", log)
	}
}

// TestHookRepairRechecksOwnershipBeforeWriting covers the TOCTOU mitigation: the
// table is re-read immediately before the write, and a table that changed into
// something the daemon cannot claim is left alone.
func TestHookRepairRechecksOwnershipBeforeWriting(t *testing.T) {
	var reads atomic.Int64
	// Odd reads (the periodic observation) say absent; even reads (the pre-write
	// re-check) say the table now belongs to someone else.
	d, w, installs := hookDriftDaemon(t, func() hook.HookState {
		if reads.Add(1)%2 == 1 {
			return hook.HookAbsent
		}
		return hook.HookConflict
	})
	d.hookReconcileCeiling = 10 * time.Millisecond
	readyUp(d)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	waitFor(t, "a repair to be skipped on the pre-write re-check", func() bool {
		return strings.Contains(w.String(), "hook repair skipped")
	})
	time.Sleep(20 * time.Millisecond)
	if got := installs.Load(); got != 0 {
		t.Fatalf("the daemon wrote the ruleset %d time(s) after the pre-write re-check said conflict", got)
	}
}

// TestHookRepairStopsOnCancel pins cancellation: the watcher returns promptly, a
// cancelled context starts no further repair, and readiness is not raised on the
// way out.
func TestHookRepairStopsOnCancel(t *testing.T) {
	var blocked atomic.Bool
	blocked.Store(true)
	d, _, installs := hookDriftDaemon(t, func() hook.HookState {
		// Once the test cancels, the table "would be" intact — and must not
		// raise readiness, because the watcher has already returned.
		if !blocked.Load() {
			return hook.HookIntact
		}
		return hook.HookAbsent
	})
	d.hookReconcileCeiling = 5 * time.Millisecond
	d.readyHook.Store(false)

	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	go func() { d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{}); close(exited) }()
	waitFor(t, "the first repair attempt", func() bool { return installs.Load() > 0 })
	blocked.Store(false)
	cancel()
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("the ruleset watcher did not return after cancellation")
	}
	before := installs.Load()
	time.Sleep(30 * time.Millisecond)
	if got := installs.Load(); got != before {
		t.Fatalf("repairs after cancellation = %d, want %d (a cancelled watcher must not write)", got, before)
	}
	if d.readyHook.Load() {
		t.Fatal("readiness was raised after cancellation")
	}
}

// TestHookRepairLogsAreRateLimited pins the log budget: repeated failures inside
// one ceiling window log once, the drift warning is emitted once per state
// change, and suspension is reported separately.
func TestHookRepairLogsAreRateLimited(t *testing.T) {
	d, w, installs := hookDriftDaemon(t, func() hook.HookState { return hook.HookModified })
	d.hookReconcileCap = 4
	d.hookReconcileCeiling = time.Hour // one window: at most one rate-limited line
	readyUp(d)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})

	waitFor(t, "the cap to suspend repair", func() bool { return installs.Load() >= 4 })
	waitFor(t, "the suspension to be reported", func() bool {
		return strings.Contains(w.String(), "hook repair suspended")
	})
	log := w.String()
	if got := strings.Count(log, "enforcement hook drift:"); got != 1 {
		t.Errorf("drift warnings = %d, want exactly 1 for one state change:\n%s", got, log)
	}
	if got := strings.Count(log, "hook repair failed"); got != 1 {
		t.Errorf("rate-limited failure lines = %d, want exactly 1 inside one ceiling window:\n%s", got, log)
	}
}

// TestRulesetReadIsBoundByTheCommandTimeout proves the property the shutdown
// join depends on: a wedged `nft` cannot park the ruleset watcher, and with it
// Run. The fault is a PATH shim that hangs (the production read path is used,
// not a scripted seam), and the shim `exec`s its sleeper so the killed process
// is the writer on the pipe — the same shape a hung nft has.
func TestRulesetReadIsBoundByTheCommandTimeout(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	d, _, _ := hookDriftDaemon(t, func() hook.HookState { return hook.HookIntact })
	d.observeRuleset = observeRulesetOnce // the production read, against the shim
	d.hookCommandTimeout = 150 * time.Millisecond

	start := time.Now()
	obs := d.readRuleset(context.Background(), hook.Ruleset{})
	elapsed := time.Since(start)
	if obs.Hook != hook.HookUnverifiable {
		t.Fatalf("a wedged nft reported hook state %s, want unverifiable", obs.Hook)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("the read took %v with a %v command bound: it is not bound", elapsed, d.hookCommandTimeout)
	}

	// Cancellation ends it too, without waiting for the bound (this is what
	// shutdown relies on).
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	start = time.Now()
	d.readRuleset(ctx, hook.Ruleset{})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("a cancelled read took %v, want prompt return", elapsed)
	}
}

// TestWatchRulesetDoesNothingOnceShutdownBegan pins the guard: a tick that fires
// after shutdown began must not read, repair or write. The join only waits for a
// tick that is already inside a command, which cancellation ends.
func TestWatchRulesetDoesNothingOnceShutdownBegan(t *testing.T) {
	var reads atomic.Int64
	d, _, installs := hookDriftDaemon(t, func() hook.HookState { return hook.HookAbsent })
	d.observeRuleset = func(context.Context, hook.Ruleset) rulesetObservation {
		reads.Add(1)
		return rulesetObservation{
			Offload:    hook.FlowOffloadReport{State: hook.FlowOffloadDisabled},
			Hook:       hook.HookAbsent,
			HookDetail: "scripted",
		}
	}
	readyUp(d)
	d.shuttingDown.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 5*time.Millisecond, hook.Ruleset{})
	time.Sleep(60 * time.Millisecond)

	if got := reads.Load(); got != 0 {
		t.Fatalf("ruleset reads = %d after shutdown began, want 0", got)
	}
	if got := installs.Load(); got != 0 {
		t.Fatalf("repairs = %d after shutdown began, want 0", got)
	}
}

// TestStartupInstallIsBoundToTheRunContext pins the property the signal path
// relies on: the startup install is cancelled with the daemon (no deadline —
// the process is not ready until it returns), so a wedged `nft` cannot outlive
// it and a SIGTERM during startup reaches the command.
func TestStartupInstallIsBoundToTheRunContext(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	called := make(chan bool, 1)
	scriptHook(d, hook.HookAbsent, "no table")
	d.installHook = func(ictx context.Context, _ hook.Ruleset, _ hook.HookState, _ uint64) error {
		_, hasDeadline := ictx.Deadline()
		called <- hasDeadline
		<-ictx.Done() // a wedged nft: only cancellation ends it
		return ictx.Err()
	}
	fq := newFakeQueue()
	d.openQueue = func(packet.Options) (Queue, error) { return fq, nil }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	select {
	case hasDeadline := <-called:
		if hasDeadline {
			t.Fatal("the startup install was given a deadline; startup keeps no timeout")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the startup install was never called")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run returned nil although its startup install was cancelled")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return when the startup install was cancelled")
	}
}

// TestStartupVerificationGatesHookReadiness pins startup: a daemon whose install
// succeeds but whose verification read does not accept the table must not
// report ready, even though the backend and queue are up.
func TestStartupVerificationGatesHookReadiness(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.MetricsPort = 0
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error { return nil }
	fq := newFakeQueue()
	d.openQueue = func(packet.Options) (Queue, error) { return fq, nil }
	// The install leaves a table the verification read rejects (the legacy
	// `queue num` failure is exactly this shape).
	scriptHook(d, hook.HookModified, `chain "forward" is missing`)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	select {
	case <-fq.ran:
	case <-time.After(3 * time.Second):
		t.Fatal("queue never started")
	}
	if d.readyHook.Load() {
		t.Fatal("readyHook = true after an install the verification read rejected")
	}
	if d.Ready() {
		t.Fatal("Ready() = true after an unverified install")
	}
	if text := metricsText(d); !strings.Contains(text, "goshisen_hook_present 0") {
		t.Errorf("hook_present is not 0 after an unverified install:\n%s", text)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit")
	}
}
