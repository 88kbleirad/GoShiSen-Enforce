package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/config"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/hook"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/metrics"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/packet"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
)

// readyUp marks the readiness components a test does not exercise as up
// (backend + recovery) and the offload component as up, so a watcher that
// degrades or restores readiness has to do it itself.
func readyUp(d *Daemon) {
	d.readyBackend.Store(true)
	d.readyRecovery.Store(true)
	d.readyOffload.Store(true)
	d.readyHook.Store(true)
}

// scriptOffload scripts the ruleset watcher's single read with a flow-offload
// report and an intact application table. The watcher derives both facts from
// one read (contract H3), so a test that only cares about the offload contract
// must still say what the hook looks like — HookIntact keeps it out of the way.
func scriptOffload(d *Daemon, rep func() hook.FlowOffloadReport) {
	d.observeRuleset = func(context.Context, hook.Ruleset) rulesetObservation {
		return rulesetObservation{Offload: rep(), Hook: hook.HookIntact, HookHandle: 7}
	}
}

// scriptHook scripts the same read for the hook contract: the offload report is
// clean and the hook state (with its detail) is what the caller says.
func scriptHook(d *Daemon, state hook.HookState, detail string) {
	d.observeRuleset = func(context.Context, hook.Ruleset) rulesetObservation {
		return scriptedHook(state, detail)
	}
}

func scriptedHook(state hook.HookState, detail string) rulesetObservation {
	obs := rulesetObservation{Offload: hook.FlowOffloadReport{State: hook.FlowOffloadDisabled}, Hook: state, HookDetail: detail}
	if state == hook.HookModified || state == hook.HookIntact {
		obs.HookHandle = 7
	}
	return obs
}

func successfulInstall(context.Context, hook.Ruleset, hook.HookState, uint64) error { return nil }

func testOptions(t *testing.T) *config.Options {
	t.Helper()
	pol := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(pol, []byte("version: 1\nrules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &config.Options{
		File: config.File{
			Interface:  "lo",
			PolicyFile: pol,
			LogLevel:   "info",
			LogJSON:    false,
			PolicyDir:  t.TempDir(),
		},
		Sources: map[string]string{},
	}
}

func TestNewRejectsNilOptions(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("New(nil) succeeded, want error")
	}
}

func TestLevelOf(t *testing.T) {
	cases := map[string]string{"debug": "DEBUG", "info": "INFO", "warn": "WARN", "error": "ERROR", "bogus": "INFO"}
	for in, want := range cases {
		if got := strings.ToUpper(levelOf(in).String()); got != want {
			t.Errorf("levelOf(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestLoggerTextAndJSON(t *testing.T) {
	opts := testOptions(t)

	var text bytes.Buffer
	newLoggerTo(&text, opts).Info("hello", "k", "v")
	if !strings.Contains(text.String(), "msg=hello") {
		t.Errorf("text log = %q, want msg=hello", text.String())
	}

	opts.LogJSON = true
	var js bytes.Buffer
	newLoggerTo(&js, opts).Info("hello", "k", "v")
	var decoded map[string]any
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON log %q is not valid JSON: %v", js.String(), err)
	}
	if decoded["msg"] != "hello" || decoded["k"] != "v" {
		t.Errorf("JSON log = %v, want msg=hello k=v", decoded)
	}
}

func TestLoggerRespectsLevel(t *testing.T) {
	opts := testOptions(t)
	opts.LogLevel = "error"
	var buf bytes.Buffer
	newLoggerTo(&buf, opts).Info("suppressed")
	if buf.Len() != 0 {
		t.Errorf("info message emitted at error level: %q", buf.String())
	}
}

// fakeQueue is a minimal Queue implementation for lifecycle tests.
type fakeQueue struct {
	decider func(policy.Packet) policy.Verdict
	ran     chan struct{}
	closes  chan struct{}
}

func newFakeQueue() *fakeQueue {
	return &fakeQueue{ran: make(chan struct{}), closes: make(chan struct{})}
}

func (f *fakeQueue) SetDecider(d func(policy.Packet) policy.Verdict) { f.decider = d }
func (f *fakeQueue) Run(ctx context.Context) error {
	close(f.ran)
	<-ctx.Done()
	return nil
}
func (f *fakeQueue) Close() error { close(f.closes); return nil }
func (f *fakeQueue) Counters() packet.Counters {
	return packet.Counters{PacketsSeen: 7, Accepted: 2, Dropped: 5}
}

func TestRunLoadsPolicyBeforeHook(t *testing.T) {
	opts := testOptions(t)

	// Invalid policy: the daemon must refuse to start and never call
	// the hook installer.
	pol := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(pol, []byte("version: 9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	opts.PolicyFile = pol

	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	hookCalled := false
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error { hookCalled = true; return nil }
	err = d.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("Run = %v, want version error", err)
	}
	if hookCalled {
		t.Fatal("hook installed despite invalid policy")
	}
}

func TestRunGracefulShutdown(t *testing.T) {
	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	fq := newFakeQueue()
	scriptHook(d, hook.HookIntact, "hook present and application-owned")
	d.installHook = successfulInstall
	d.openQueue = func(packet.Options) (Queue, error) { return fq, nil }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	select {
	case <-fq.ran:
	case <-time.After(2 * time.Second):
		t.Fatal("queue never started")
	}

	// Simulate SIGTERM via context; the daemon must stop the queue and
	// return cleanly.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit after cancel")
	}

	select {
	case <-fq.closes:
	default:
		t.Error("queue not closed")
	}
}

func TestRunQueueStartFailure(t *testing.T) {
	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	scriptHook(d, hook.HookIntact, "hook present and application-owned")
	d.installHook = successfulInstall
	d.openQueue = func(packet.Options) (Queue, error) {
		return nil, os.ErrPermission
	}
	if err := d.Run(context.Background()); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Run = %v, want queue permission error", err)
	}
}

func TestDelta32Wrap(t *testing.T) {
	// prev near max, cur wrapped past zero: delta must still be the
	// real number of drops.
	if got := delta32(5, ^uint32(0)-10); got != 16 {
		t.Errorf("delta32(wrap) = %d, want 16", got)
	}
	if got := delta32(20, 10); got != 10 {
		t.Errorf("delta32(20,10) = %d, want 10", got)
	}
	if got := delta32(10, 20); got != 0 {
		t.Errorf("delta32(10,20) = %d, want 0 (counter went backwards)", got)
	}
	// A queue reset (counter back to 0) must not be read as a 4B wrap.
	if got := delta32(0, 100); got != 0 {
		t.Errorf("delta32(0,100) = %d, want 0 (reset)", got)
	}
}

// TestRunReadinessGatedOnQueueBind verifies /readyz semantics: false
// until the queue is bound, true only after, and false again once
// shutdown begins. This pins the fail-closed window — a daemon that is
// not yet enforcing must never report ready.
func TestRunReadinessGatedOnQueueBind(t *testing.T) {
	opts := testOptions(t)
	// Disable the API server for this test (readiness is exercised via
	// d.Ready()).
	opts.APIPort = 0
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}

	scriptHook(d, hook.HookIntact, "hook present and application-owned")
	hookReady := make(chan struct{})
	queueOpen := make(chan struct{})
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error {
		close(hookReady)
		<-queueOpen // hold the queue bind until the test says go
		return nil
	}
	fq := newFakeQueue()
	d.openQueue = func(packet.Options) (Queue, error) { return fq, nil }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	select {
	case <-hookReady:
	case <-time.After(2 * time.Second):
		t.Fatal("hook never installed")
	}
	// Hook installed, queue not yet open: must NOT be ready.
	if d.Ready() {
		t.Fatal("ready = true before queue bind")
	}
	close(queueOpen)

	select {
	case <-fq.ran:
	case <-time.After(2 * time.Second):
		t.Fatal("queue never started")
	}
	// Give Run a moment to set the ready flag.
	deadline := time.Now().Add(2 * time.Second)
	for !d.Ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !d.Ready() {
		t.Fatal("ready = false after queue bind")
	}

	// Shutdown must clear readiness immediately.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit after cancel")
	}
	if d.Ready() {
		t.Fatal("ready = true after shutdown")
	}
}

// TestRunReadinessFalseWhenQueueOpenFails verifies the daemon never
// reports ready when the queue cannot be bound.
func TestRunReadinessFalseWhenQueueOpenFails(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	d.installHook = successfulInstall
	d.openQueue = func(packet.Options) (Queue, error) {
		return nil, os.ErrPermission
	}
	// Scripted as verified so the failure below is attributable to the queue
	// bind, not to the test's missing kernel.
	scriptHook(d, hook.HookIntact, "hook present and application-owned")
	if err := d.Run(context.Background()); err == nil {
		t.Fatal("Run succeeded despite queue open failure")
	}
	if d.Ready() {
		t.Fatal("ready = true despite queue open failure")
	}
}

// TestWatchQueueOverflow verifies the watcher converts kernel queue
// drop deltas into bounded metrics and rate-limited warnings, and that
// it stops on context cancellation.
func TestWatchQueueOverflow(t *testing.T) {
	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	// Log to a mutex-guarded buffer so we can assert warning content: the
	// watcher goroutine logs while this test reads it.
	logBuf := &syncWriter{}
	d.log = newLoggerTo(logBuf, opts)

	stats := []map[int]packet.QueueStats{
		{0: {QueueNum: 0, Total: 5, Dropped: 0, UserDropped: 0, Sequence: 100}},
		{0: {QueueNum: 0, Total: 5, Dropped: 10, UserDropped: 0, Sequence: 100}},
		{0: {QueueNum: 0, Total: 5, Dropped: 10, UserDropped: 3, Sequence: 100}},
		{0: {QueueNum: 0, Total: 5, Dropped: 12, UserDropped: 3, Sequence: 100}},
	}
	idx := 0
	read := func() (map[int]packet.QueueStats, error) {
		if idx >= len(stats) {
			return map[int]packet.QueueStats{}, nil
		}
		s := stats[idx]
		idx++
		return s, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		d.watchQueueOverflow(ctx, read)
	}()

	// Poll the (mutex-guarded) registry until the expected overflow
	// counters appear; then stop the watcher.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var buf bytes.Buffer
		d.metrics.WritePrometheus(&buf)
		out := buf.String()
		if strings.Contains(out, `goshisen_queue_overflow_total{cause="kernel_drop"} 12`) &&
			strings.Contains(out, `goshisen_queue_overflow_total{cause="user_drop"} 3`) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-watched:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not stop after cancel")
	}

	var buf bytes.Buffer
	d.metrics.WritePrometheus(&buf)
	out := buf.String()
	if !strings.Contains(out, `goshisen_queue_overflow_total{cause="kernel_drop"} 12`) {
		t.Errorf("kernel_drop overflow counter wrong:\n%s", out)
	}
	if !strings.Contains(out, `goshisen_queue_overflow_total{cause="user_drop"} 3`) {
		t.Errorf("user_drop overflow counter wrong:\n%s", out)
	}
	if !strings.Contains(logBuf.String(), "kernel queue dropped packets before userspace") {
		t.Errorf("expected warning log, got:\n%s", logBuf.String())
	}
}

// TestWatchQueueOverflowUnavailable verifies that when the kernel does
// not expose queue stats (proc file missing), the watcher exits quietly
// without error.
func TestWatchQueueOverflowUnavailable(t *testing.T) {
	// An unreadable proc file is a monitoring failure, not a reason to stop
	// monitoring for the rest of the process's life: the watcher keeps retrying
	// (with a bounded backoff), reports the degraded state and stops only when
	// its context is cancelled. See queue_overflow_recovery_test.go for the
	// recovery, logging and backoff contract.
	withQueueStatsIntervals(t, 10*time.Millisecond, 20*time.Millisecond, time.Hour)
	opts := testOptions(t)
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	read := func() (map[int]packet.QueueStats, error) {
		return nil, errors.New("no such file")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.watchQueueOverflow(ctx, read)
	}()
	select {
	case <-done:
		t.Fatal("watcher exited on an unreadable stats file; it must keep retrying")
	case <-time.After(200 * time.Millisecond):
	}
	if got := statsAvailable(d); got != "0" {
		t.Fatalf("queue statistics availability = %q, want 0 while unreadable", got)
	}
	if got := statsReadErrors(d, "initial"); got == "" || got == "0" {
		t.Fatalf("initial read errors = %q, want a count", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not exit after cancel")
	}
}

// TestRunOffloadPolicyRefuse verifies that with offload_policy=refuse
// and flow offloading detected, Run fails BEFORE installing the hook
// (fail-closed by absence) and never binds the queue.
func TestRunOffloadPolicyRefuse(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.OffloadPolicy = config.OffloadPolicyRefuse
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	hookCalled := false
	queueCalled := false
	scriptOffload(d, func() hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flow add @ft"}
	})
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error { hookCalled = true; return nil }
	d.openQueue = func(packet.Options) (Queue, error) { queueCalled = true; return newFakeQueue(), nil }
	err = d.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "refuse") {
		t.Fatalf("Run = %v, want refuse error", err)
	}
	if hookCalled || queueCalled {
		t.Fatal("hook/queue touched despite offload_policy=refuse")
	}
	// The API must stay not-ready (Run returned before ever setting it).
	if d.Ready() {
		t.Fatal("ready = true despite refuse")
	}
}

// TestRunOffloadPolicyReadiness verifies that with offload_policy=readiness
// and flow offloading detected, the daemon runs and enforces but never
// becomes ready.
func TestRunOffloadPolicyReadiness(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.OffloadPolicy = config.OffloadPolicyReadiness
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	scriptOffload(d, func() hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flowtable f"}
	})
	hookCalled := false
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error { hookCalled = true; return nil }
	fq := newFakeQueue()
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
	if !hookCalled {
		t.Fatal("hook not installed under readiness policy")
	}
	// Give Run a moment to (not) set ready.
	deadline := time.Now().Add(2 * time.Second)
	for !d.Ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if d.Ready() {
		t.Fatal("ready = true under offload_policy=readiness with offload active")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit")
	}
}

// TestRunOffloadPolicyReadinessRecovers verifies that under
// offload_policy=readiness the watcher drops readiness when offloading
// appears AND restores it when offloading is removed (enforcement gap
// gone). Without recovery, readiness would stay false forever.
func TestRunOffloadPolicyReadinessRecovers(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.OffloadPolicy = config.OffloadPolicyReadiness
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	offload := atomic.Bool{}
	offload.Store(true)
	scriptOffload(d, func() hook.FlowOffloadReport {
		if offload.Load() {
			return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flowtable f"}
		}
		return hook.FlowOffloadReport{}
	})
	d.installHook = successfulInstall
	fq := newFakeQueue()
	d.openQueue = func(packet.Options) (Queue, error) { return fq, nil }
	d.offloadInterval = 10 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	select {
	case <-fq.ran:
	case <-time.After(3 * time.Second):
		t.Fatal("queue never started")
	}
	deadline := time.Now().Add(2 * time.Second)
	for d.Ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if d.Ready() {
		t.Fatal("ready = true under readiness policy while offload active")
	}

	// Offload clears; the watcher must restore readiness.
	offload.Store(false)
	deadline = time.Now().Add(5 * time.Second)
	for !d.Ready() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !d.Ready() {
		t.Fatal("ready stayed false after offload removed under readiness policy")
	}

	// Offload reappears; readiness drops again.
	offload.Store(true)
	deadline = time.Now().Add(5 * time.Second)
	for d.Ready() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if d.Ready() {
		t.Fatal("ready stayed true after offload reappeared under readiness policy")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit")
	}
}

// TestWatchFlowOffloadReadinessRecovery drives the watcher directly with
// a short interval to verify the ready-state transition on both edges.
func TestWatchFlowOffloadReadinessRecovery(t *testing.T) {
	opts := testOptions(t)
	opts.OffloadPolicy = config.OffloadPolicyReadiness
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	offload := atomic.Bool{}
	offload.Store(true)
	scriptOffload(d, func() hook.FlowOffloadReport {
		if offload.Load() {
			return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flow add @ft"}
		}
		return hook.FlowOffloadReport{}
	})
	readyUp(d) // simulate enforcement already up

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.watchRuleset(ctx, 10*time.Millisecond, hook.Ruleset{})

	waitReady := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for d.Ready() != want && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if d.Ready() != want {
			t.Fatalf("ready = %v, want %v", d.Ready(), want)
		}
	}

	waitReady(false) // offload active → not ready
	offload.Store(false)
	waitReady(true) // offload cleared → ready
	cancel()
}

// TestRunOffloadPolicyWarnDefault verifies the default policy keeps the
// existing behavior: warn + metric, but readiness becomes true (no
// gating).
func TestRunOffloadPolicyWarnDefault(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	if opts.OffloadPolicy != "" && opts.OffloadPolicy != config.OffloadPolicyWarn {
		t.Fatalf("default offload_policy = %q, want %q or empty", opts.OffloadPolicy, config.OffloadPolicyWarn)
	}
	if opts.OffloadPolicy == "" {
		opts.OffloadPolicy = config.OffloadPolicyWarn
	}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	scriptOffload(d, func() hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flow add @ft"}
	})
	d.installHook = successfulInstall
	fq := newFakeQueue()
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
	deadline := time.Now().Add(2 * time.Second)
	for !d.Ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !d.Ready() {
		t.Fatal("ready = false under warn policy")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit")
	}
}

// TestRunOffloadPolicyEnforceDisables verifies that offload_policy=enforce
// attempts the disable; when it verifies, the daemon runs and becomes ready.
func TestRunOffloadPolicyEnforceDisables(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.OffloadPolicy = config.OffloadPolicyEnforce
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	scriptOffload(d, func() hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flowtable f"}
	})
	disableCalled := false
	d.disableFlowOffload = func(context.Context) hook.FlowOffloadReport {
		disableCalled = true
		return hook.FlowOffloadReport{State: hook.FlowOffloadDisabled, Detail: "removed"}
	}
	hookCalled := false
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error { hookCalled = true; return nil }
	fq := newFakeQueue()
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
	if !disableCalled {
		t.Fatal("enforce did not call disable")
	}
	if !hookCalled {
		t.Fatal("hook not installed under enforce policy after successful disable")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !d.Ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !d.Ready() {
		t.Fatal("ready = false after successful enforce disable")
	}
	cancel()
	<-done
}

// TestRunOffloadPolicyEnforceFailsClosedOnDisableFailure verifies that
// enforce fails closed (no hook, not ready) when the disable does not
// take effect.
func TestRunOffloadPolicyEnforceFailsClosedOnDisableFailure(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.OffloadPolicy = config.OffloadPolicyEnforce
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	scriptOffload(d, func() hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "flowtable f"}
	})
	d.disableFlowOffload = func(context.Context) hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadFailed, Active: true, Detail: "still present"}
	}
	hookCalled := false
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error { hookCalled = true; return nil }
	d.openQueue = func(packet.Options) (Queue, error) { return newFakeQueue(), nil }

	err = d.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "enforce") {
		t.Fatalf("Run = %v, want enforce fail-closed error", err)
	}
	if hookCalled {
		t.Fatal("hook installed despite enforce disable failure")
	}
	if d.Ready() {
		t.Fatal("ready = true despite enforce disable failure")
	}
}

// TestRunOffloadPolicyEnforceFailsClosedOnUnknown verifies that enforce
// fails closed when detection is unknown (cannot prove safety).
func TestRunOffloadPolicyEnforceFailsClosedOnUnknown(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.OffloadPolicy = config.OffloadPolicyEnforce
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	scriptOffload(d, func() hook.FlowOffloadReport {
		return hook.FlowOffloadReport{State: hook.FlowOffloadUnknown, Detail: "nft missing"}
	})
	hookCalled := false
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error { hookCalled = true; return nil }
	d.openQueue = func(packet.Options) (Queue, error) { return newFakeQueue(), nil }

	err = d.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("Run = %v, want unknown fail-closed error", err)
	}
	if hookCalled {
		t.Fatal("hook installed despite unknown offload state under enforce")
	}
}

// TestRunOffloadPolicyEnforceAllowBypass verifies the explicit diagnostic
// escape hatch: enforce + allow_bypass continues when disable fails, and
// becomes ready (gap accepted, loudly warned).
func TestRunOffloadPolicyEnforceAllowBypass(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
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
		return hook.FlowOffloadReport{State: hook.FlowOffloadFailed, Active: true, Detail: "still present"}
	}
	hookCalled := false
	d.installHook = func(context.Context, hook.Ruleset, hook.HookState, uint64) error { hookCalled = true; return nil }
	fq := newFakeQueue()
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
	if !hookCalled {
		t.Fatal("hook not installed under enforce+allow_bypass")
	}
	// enforce+allow_bypass is not readiness-gated, so it becomes ready.
	deadline := time.Now().Add(2 * time.Second)
	for !d.Ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !d.Ready() {
		t.Fatal("ready = false under enforce+allow_bypass")
	}
	cancel()
	<-done
}

// TestWatchFlowOffloadEnforceReattemptsDisable verifies that an offload
// appearing after startup is re-detected and the disable is re-attempted
// by the watchdog under enforce policy.
func TestWatchFlowOffloadEnforceReattemptsDisable(t *testing.T) {
	opts := testOptions(t)
	opts.APIPort = 0
	opts.OffloadPolicy = config.OffloadPolicyEnforce
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	d.offloadInterval = 20 * time.Millisecond
	var mu sync.Mutex
	detections := 0
	scriptOffload(d, func() hook.FlowOffloadReport {
		mu.Lock()
		defer mu.Unlock()
		detections++
		if detections == 1 {
			return hook.FlowOffloadReport{State: hook.FlowOffloadDisabled}
		}
		return hook.FlowOffloadReport{State: hook.FlowOffloadEnabled, Active: true, Detail: "appeared"}
	})
	disables := 0
	d.disableFlowOffload = func(context.Context) hook.FlowOffloadReport {
		mu.Lock()
		defer mu.Unlock()
		disables++
		return hook.FlowOffloadReport{State: hook.FlowOffloadDisabled, Detail: "removed"}
	}
	d.installHook = successfulInstall
	fq := newFakeQueue()
	d.openQueue = func(packet.Options) (Queue, error) { return fq, nil }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = d.Run(ctx) }()
	select {
	case <-fq.ran:
	case <-time.After(3 * time.Second):
		t.Fatal("queue never started")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := disables
		mu.Unlock()
		if n >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("watchdog did not re-attempt disable after offload appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
}

// TestMetricsServerConnectToMetricsPath verifies the standalone metrics
// server's behavior for an HTTP/1 CONNECT request to its /metrics route
// (GO-2026-6613 precondition check, advisory evidence). The handler is
// registered for GET only (Go 1.22+ method pattern), so a CONNECT to the
// path-form /metrics no longer matches and the mux answers 405; the
// GO-2026-6613 "server continues to read and serve requests" condition no
// longer holds. Normal scraping is unaffected: GET (and HEAD, which the
// mux routes to the GET handler) still answer 200. This is an observation
// of the shipped handler, not an exploit: the metrics listener is
// loopback-only and disabled by default, and no proxy sits in front of it.
func TestMetricsServerConnectToMetricsPath(t *testing.T) {
	d := &Daemon{
		log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		metrics: metrics.New(),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.serveMetrics(ctx, 0)
	deadline := time.Now().Add(5 * time.Second)
	for d.MetricsAddr() == "" {
		if time.Now().After(deadline) {
			t.Fatal("metrics server did not bind within 5s")
		}
		time.Sleep(2 * time.Millisecond)
	}

	// CONNECT path-form to /metrics: the GET-only handler answers 405.
	conn, err := net.DialTimeout("tcp", d.MetricsAddr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	fmt.Fprintf(conn, "CONNECT /metrics HTTP/1.1\r\nHost: %s\r\n\r\n", d.MetricsAddr())
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("CONNECT /metrics: %v", err)
	}
	if !strings.Contains(line, "405") {
		t.Fatalf("CONNECT /metrics: expected 405, got %s", strings.TrimSpace(line))
	}

	// GET /metrics: 200, text/plain.
	getConn, err := net.DialTimeout("tcp", d.MetricsAddr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer getConn.Close()
	fmt.Fprintf(getConn, "GET /metrics HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", d.MetricsAddr())
	getConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	getBr := bufio.NewReader(getConn)
	statusLine, err := getBr.ReadString('\n')
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	if !strings.Contains(statusLine, "200") {
		t.Fatalf("GET /metrics: expected 200, got %s", strings.TrimSpace(statusLine))
	}
	var contentType string
	for {
		h, err := getBr.ReadString('\n')
		if err != nil {
			t.Fatalf("GET /metrics read headers: %v", err)
		}
		if strings.TrimSpace(h) == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(h), "content-type:") {
			contentType = strings.TrimSpace(strings.TrimPrefix(h, "Content-Type: "))
		}
	}
	if !strings.HasPrefix(contentType, "text/plain") {
		t.Fatalf("GET /metrics: expected Content-Type text/plain, got %q", contentType)
	}
	body, err := io.ReadAll(getBr)
	if err != nil {
		t.Fatalf("GET /metrics read body: %v", err)
	}
	if len(body) == 0 {
		t.Fatal("GET /metrics: expected non-empty body")
	}

	// HEAD /metrics: 200, no body.
	headConn, err := net.DialTimeout("tcp", d.MetricsAddr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer headConn.Close()
	fmt.Fprintf(headConn, "HEAD /metrics HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", d.MetricsAddr())
	headConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	headBr := bufio.NewReader(headConn)
	headLine, err := headBr.ReadString('\n')
	if err != nil {
		t.Fatalf("HEAD /metrics: %v", err)
	}
	if !strings.Contains(headLine, "200") {
		t.Fatalf("HEAD /metrics: expected 200, got %s", strings.TrimSpace(headLine))
	}
	for {
		h, err := headBr.ReadString('\n')
		if err != nil {
			t.Fatalf("HEAD /metrics read headers: %v", err)
		}
		if strings.TrimSpace(h) == "" {
			break
		}
	}
	headBody, err := io.ReadAll(headBr)
	if err != nil {
		t.Fatalf("HEAD /metrics read body: %v", err)
	}
	if len(headBody) != 0 {
		t.Fatalf("HEAD /metrics: expected no body, got %d bytes", len(headBody))
	}

	// CONNECT authority-form to an unknown host: no route -> 404, never 2xx.
	conn2, err := net.DialTimeout("tcp", d.MetricsAddr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	fmt.Fprintf(conn2, "CONNECT 127.0.0.1:9999 HTTP/1.1\r\nHost: %s\r\n\r\n", d.MetricsAddr())
	conn2.SetReadDeadline(time.Now().Add(5 * time.Second))
	line3, err := bufio.NewReader(conn2).ReadString('\n')
	if err != nil {
		t.Fatalf("CONNECT authority-form: %v", err)
	}
	if !strings.Contains(line3, "404") {
		t.Fatalf("CONNECT authority-form: expected 404, got %s", strings.TrimSpace(line3))
	}
}
