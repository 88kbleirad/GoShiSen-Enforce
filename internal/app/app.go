// Package app implements the goshisen daemon lifecycle: logging setup,
// startup readiness, signal handling, and graceful shutdown. Phase 1
// provides the process skeleton; Phase 3 wires the real NFQUEUE hook and
// enforcement loop.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/api"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/config"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/hook"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/metrics"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/packet"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/store"
)

// Version exposes the build version to the runtime logger.
var Version = "dev"

// Queue is the packet transport the daemon drives. *packet.Backend is
// the production implementation; tests substitute a fake to exercise the
// lifecycle without CAP_NET_ADMIN.
type Queue interface {
	SetDecider(func(policy.Packet) policy.Verdict)
	Run(ctx context.Context) error
	Close() error
	Counters() packet.Counters
}

// queueStatsReader reads kernel NFQUEUE stats for every bound queue of the
// namespace the daemon runs in. It returns an error when the kernel does not
// expose queue stats (no procfs entry).
type queueStatsReader func() (map[int]packet.QueueStats, error)

// queueStatsPath is the kernel per-queue stats file. It is namespace-
// scoped: when the daemon runs inside the lab router namespace, it
// reports that namespace's queue stats.
const queueStatsPath = "/proc/net/netfilter/nfnetlink_queue"

// newQueueStatsReader returns the reader the overflow watcher polls. Every
// bound queue is returned; the watcher accounts only the queues this daemon
// owns (queueNum and queueNum+1, see internal/hook). It is a named seam so the
// wiring (which queues are accounted) is testable without a kernel that exposes
// /proc/net/netfilter/nfnetlink_queue.
func newQueueStatsReader(path string) queueStatsReader {
	return func() (map[int]packet.QueueStats, error) {
		return packet.ReadAllQueueStats(path)
	}
}

// Intervals for the queue-statistics watcher. They are vars so tests can
// shrink them; production uses 1 s polls with a bounded backoff on failure.
var (
	queueStatsBaseInterval = time.Second
	queueStatsMaxInterval  = 30 * time.Second
	queueStatsReadLogEvery = 30 * time.Second
)

// watchQueueOverflow polls the kernel queue stats and records overflow
// (packets the kernel dropped before they reached the daemon) as bounded
// metrics and rate-limited warning logs.
//
// Both NFQUEUE instances the daemon binds are accounted: queue N (IPv4) and
// queue N+1 (IPv6). Counters are tracked per queue so that an independent
// reset (the queue was re-bound) is treated as a new baseline instead of a
// fabricated delta (`delta32`), a queue that disappears from the proc file is
// simply dropped from the accounting, and each queue contributes to the
// aggregate exactly once.
//
// This watcher is monitoring only: it never touches the queue, the verdicts or
// readiness, and a failure to read the statistics is not an enforcement
// failure. A read failure is retried with a bounded backoff instead of ending
// monitoring for the lifetime of the process, is counted
// (`goshisen_queue_stats_read_errors_total`) and is visible on
// `goshisen_queue_stats_available`. While the file is unreadable the per-queue
// baselines are dropped: the drops in that window are unknowable, so the first
// readable sample after the gap is a fresh baseline (undercount, never invent).
func (d *Daemon) watchQueueOverflow(ctx context.Context, read queueStatsReader) {
	owned := []int{d.opts.QueueNum, d.opts.QueueNum + 1}
	prev := map[int]packet.QueueStats{}
	available := false
	degraded := false
	interval := queueStatsBaseInterval
	var lastOverflowLog, lastReadErrorLog time.Time

	// The first attempt is immediate: the startup sample is the baseline, so the
	// daemon does not miss the first second of drops. A failure there is retried
	// like any other (it must not end monitoring).
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		phase := metrics.QueueStatsPhasePoll
		if !available {
			phase = metrics.QueueStatsPhaseInitial
		}
		cur, err := read()
		if err != nil {
			d.metrics.ObserveQueueStatsReadError(phase)
			d.metrics.SetQueueStatsAvailable(false)
			prev = map[int]packet.QueueStats{}
			available, degraded = false, true
			if time.Since(lastReadErrorLog) >= queueStatsReadLogEvery {
				lastReadErrorLog = time.Now()
				d.log.Warn("queue statistics unreadable; overflow monitoring is degraded (enforcement unaffected)",
					"error", err, "retry_in", interval)
			}
			interval = min(2*interval, queueStatsMaxInterval)
			timer.Reset(interval)
			continue
		}

		if !available {
			d.metrics.SetQueueStatsAvailable(true)
			available = true
			if degraded {
				d.log.Info("queue statistics readable again; overflow monitoring resumed")
				degraded = false
			}
		}
		interval = queueStatsBaseInterval

		var kernelDrop, userDrop uint32
		seen := 0
		for _, q := range owned {
			st, ok := cur[q]
			if !ok {
				// The queue is not bound (or vanished): forget its baseline so a
				// later reappearance starts from scratch instead of producing a
				// bogus delta against a stale snapshot. A queue that is simply
				// absent is not a read failure: the statistics were readable.
				delete(prev, q)
				continue
			}
			seen++
			last, had := prev[q]
			prev[q] = st
			if !had {
				continue // first observation of this queue is the baseline
			}
			kernelDrop += delta32(st.Dropped, last.Dropped)
			userDrop += delta32(st.UserDropped, last.UserDropped)
		}
		if seen == 0 {
			timer.Reset(interval)
			continue // neither configured queue is bound in this namespace
		}
		if kernelDrop > 0 {
			d.metrics.ObserveQueueOverflow(metrics.OverflowKernelDrop, uint64(kernelDrop))
		}
		if userDrop > 0 {
			d.metrics.ObserveQueueOverflow(metrics.OverflowUserDrop, uint64(userDrop))
		}
		if (kernelDrop > 0 || userDrop > 0) && time.Since(lastOverflowLog) >= 10*time.Second {
			lastOverflowLog = time.Now()
			d.log.Warn("kernel queue dropped packets before userspace (fail-closed)",
				"kernel_dropped", kernelDrop,
				"user_dropped", userDrop,
				"queues", owned,
				"queue_maxlen", d.opts.QueueMaxlen,
			)
		}
		timer.Reset(interval)
	}
}

// offloadReadinessEffect classifies one flow-offload observation for the
// enforcement path's readiness (GET /readyz). Readiness is a *report*:
// it never blocks, drops, or alters a packet. While /readyz answers 503
// the queue keeps deciding packets with the active policy — only
// established flows inside an open offload gap bypass it.
type offloadReadinessEffect int

const (
	// offloadReadinessUntouched: the policy does not carry offloading
	// into readiness (`warn`; `refuse`, which gates startup only; or
	// `enforce` downgraded by the explicit allow_bypass hatch). Startup
	// owns readiness.
	offloadReadinessUntouched offloadReadinessEffect = iota
	// offloadReadinessDegraded: the enforcement path cannot be proven
	// intact — a flow-offload gap is present, a disable did not take
	// effect (`failed`), or (under `enforce`) detection could not run at
	// all (`unknown`). /readyz must report 503 until the state is
	// provably safe again.
	offloadReadinessDegraded
	// offloadReadinessRestored: the observation proves no gap, so
	// readiness may be restored once the other conditions hold.
	offloadReadinessRestored
)

// offloadReadinessEffectFor is the single readiness contract for
// flow-offload observations. Daemon startup and the runtime watcher both
// use it, so the two can never disagree:
//
//	offload_policy     disabled    enabled/failed   unknown
//	warn               untouched   untouched        untouched
//	refuse             untouched   untouched        untouched
//	readiness          restored    degraded         restored (a)
//	enforce            restored    degraded         degraded
//	enforce+bypass     untouched   untouched        untouched
//
// (a) `readiness` reports only a *proven* gap, so an unprovable state is
// not one. `enforce` refuses to start with — and must not claim safety
// under — an unprovable state, so it degrades for `unknown` too.
// `enforce`+`allow_bypass` is documented warn semantics: it never changes
// readiness.
func offloadReadinessEffectFor(policy string, allowBypass bool, rep hook.FlowOffloadReport) offloadReadinessEffect {
	switch policy {
	case config.OffloadPolicyReadiness:
		if rep.Active {
			return offloadReadinessDegraded
		}
		return offloadReadinessRestored
	case config.OffloadPolicyEnforce:
		if allowBypass {
			return offloadReadinessUntouched
		}
		if rep.Active || rep.State == hook.FlowOffloadUnknown {
			return offloadReadinessDegraded
		}
		return offloadReadinessRestored
	default:
		return offloadReadinessUntouched
	}
}

// watchFlowOffload re-runs flow-offload detection periodically so a
// firewall reload that enables or disables offloading is reflected in
// the metric and the warning without a daemon restart. Best-effort.
//
// Readiness carries the result through offloadReadinessEffectFor, the
// same contract startup uses: under offload_policy=readiness it tracks
// the enforcement gap in both directions, and under offload_policy=enforce
// (without allow_bypass) an offload that appears after startup is
// re-attempted, dropping readiness for as long as the gap stays open
// (enabled/failed) or while detection cannot run at all (unknown) —
// enforce refuses to *start* in that state, so it must not claim safety
// at runtime either. `allow_bypass` restores warn semantics, which never
// changes readiness, and readiness is never raised during shutdown
// (ctx cancelled).
//
// Readiness is only a report: the queue keeps deciding packets while
// /readyz answers 503.
func (d *Daemon) watchFlowOffload(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		rep := d.detectFlowOffload()
		// Hit counters come from the pre-disable detection (a successful
		// disable leaves no flowtable to read).
		hitsAvailable, hitsPackets := rep.HitsAvailable, rep.HitsPackets
		if rep.State == hook.FlowOffloadEnabled && d.opts.OffloadPolicy == config.OffloadPolicyEnforce {
			dis := d.disableFlowOffload()
			d.metrics.RecordFlowOffloadDisable(dis.State == hook.FlowOffloadDisabled)
			if dis.State == hook.FlowOffloadDisabled {
				d.log.Info("offload_policy=enforce: flow offloading disabled (verified)", "detail", dis.Detail)
				rep = dis
			} else if !d.opts.AllowBypass {
				d.log.Error("offload_policy=enforce: flow offloading active and disable failed, enforcement gap remains",
					"state", dis.State.String(), "detail", dis.Detail)
				rep = dis
			} else {
				d.log.Warn("offload_policy=enforce + allow_bypass: disable failed, continuing (diagnostic only)",
					"detail", dis.Detail)
				rep = dis
			}
		}
		// The gauges describe the state after any enforce-mode disable, so
		// they never keep reporting an already-closed gap for a tick.
		d.metrics.SetFlowOffloadState(int(rep.State))
		d.metrics.SetFlowOffloadActive(rep.Active)
		d.metrics.SetFlowTableHits(hitsAvailable, hitsPackets)

		// Readiness degradation is a report, never a packet-path action:
		// the queue keeps deciding packets while /readyz answers 503. The
		// contract is shared with startup (offloadReadinessEffectFor), so
		// the two cannot disagree — `warn`/`refuse` and enforce under
		// allow_bypass leave readiness alone.
		switch {
		case rep.Active:
			d.log.Warn("flow offloading detected: established flows bypass goshisen queue (enforcement gap)",
				"state", rep.State.String(), "detail", rep.Detail)
		case rep.State == hook.FlowOffloadUnknown:
			d.log.Warn("flow-offload state could not be determined: cannot prove established flows reach the queue",
				"detail", rep.Detail)
		}
		// The watcher owns exactly one readiness component. It must never
		// touch the backend or recovery components: an unrelated failure
		// (a dead queue, a deny-first recovery) is not its to clear, and a
		// gap closing is not its to restore.
		switch offloadReadinessEffectFor(d.opts.OffloadPolicy, d.opts.AllowBypass, rep) {
		case offloadReadinessDegraded:
			d.readyOffload.Store(false)
		case offloadReadinessRestored:
			d.readyOffload.Store(true)
		}
	}
}

// delta32 returns the positive difference between two unsigned counters.
// The kernel counters are 32-bit; under sustained flooding they can wrap.
// Because we poll every second, a genuine wrap yields a small delta,
// while a queue reset (re-bind/restart) resets the counter to 0 and
// would otherwise look like a huge "wrap". Deltas over half the counter
// range are treated as a reset (0 drops).
func delta32(cur, prev uint32) uint32 {
	if cur >= prev {
		return cur - prev
	}
	wrap := cur + (^uint32(0) - prev) + 1
	if wrap > 1<<31 {
		return 0
	}
	return wrap
}

// Daemon is the running process. It owns the logger, the policy store,
// and the packet backend lifecycle.
type Daemon struct {
	opts    *config.Options
	log     *slog.Logger
	king    *policy.King
	metrics *metrics.Registry
	store   *store.Store

	// Readiness is composed, never a single flag a watcher can stomp on:
	//
	//   readyBackend  the nftables hook is installed AND the NFQUEUE is
	//                 bound; Run owns it and clears it on every exit path;
	//   readyOffload  the flow-offload contract holds (the offload watcher
	//                 owns it; `warn`/`refuse`/allow_bypass leave it true);
	//   readyRecovery a usable, authoritative policy is in force; false
	//                 while deny-first recovery is active.
	//
	// /readyz is their conjunction, so a recovery failure cannot be undone
	// by an unrelated watcher tick, and a RESTART cannot fix a store the
	// operator has not repaired (hence 503, not an exit).
	readyBackend  atomic.Bool
	readyOffload  atomic.Bool
	readyRecovery atomic.Bool

	// recov is the active deny-first recovery state (nil when healthy).
	recov atomic.Pointer[recoveryInfo]
	// live is the stored version the daemon is enforcing ("" when the live
	// policy is not a stored version: the recovery policy, or the
	// configured file on first boot). The API reports this, not the store's
	// pointer, so it can never present stale bytes as the active policy.
	live atomic.Value // string

	// reloadMu serializes every policy mutation in the process: REST API
	// apply/activate and SIGHUP file reload. Without it, two writers
	// could compute the same next version and tear a publish (one
	// WritePolicy overwriting the other), leaving the durable active
	// pointer and the in-memory snapshot disagreeing. The API server is
	// handed this mutex when it is constructed (api.Options.Mu).
	reloadMu sync.Mutex

	// metricsAddr records the actual bound address of the metrics HTTP
	// server once Serve begins (test seam; mirrors api.Server.actualAddr).
	metricsAddr atomic.Value // string

	// Seams (defaults set by New; overridable in tests).
	installHook func(hook.Ruleset) error
	openQueue   func(packet.Options) (Queue, error)
	// detectFlowOffload reports whether nftables flow offloading is
	// configured (established flows would bypass the queue). Overridable
	// in tests.
	detectFlowOffload func() hook.FlowOffloadReport
	// disableFlowOffload attempts to remove flow-offload state and
	// returns the post-verification report. Overridable in tests.
	disableFlowOffload func() hook.FlowOffloadReport
	// offloadInterval is the flow-offload re-check period (10 s in
	// production; shortened in tests).
	offloadInterval time.Duration
	// writePolicy/setActive are the durable-publish operations, as seams so
	// the recovery and durability paths (a failed write, an unpublished
	// pointer, a fsync-after-rename warning) are testable without a
	// fault-injecting filesystem.
	writePolicy func(version string, data []byte) error
	setActive   func(version string) (durabilityWarning string, err error)
}

// New returns a Daemon ready to run, with logging configured from the
// resolved options, a fail-closed (empty, DROP) policy store, and the
// durable policy store opened. It performs no system changes.
func New(opts *config.Options) (*Daemon, error) {
	if opts == nil {
		return nil, errors.New("app: nil options")
	}
	st, err := store.Open(opts.PolicyDir)
	if err != nil {
		return nil, err
	}
	return &Daemon{
		opts:        opts,
		log:         newLogger(opts),
		king:        policy.NewKing(),
		metrics:     metrics.New(),
		store:       st,
		installHook: hook.Install,
		openQueue: func(o packet.Options) (Queue, error) {
			return packet.Open(o)
		},
		detectFlowOffload:  hook.DetectFlowOffload,
		disableFlowOffload: hook.DisableFlowOffload,
		offloadInterval:    10 * time.Second,
		writePolicy:        st.WritePolicy,
		setActive:          st.SetActive,
	}, nil
}

// Metrics exposes the daemon registry (for tests and the API).
func (d *Daemon) Metrics() *metrics.Registry { return d.metrics }

// Store exposes the durable policy store.
func (d *Daemon) Store() *store.Store { return d.store }

// Logger exposes the daemon's logger.
func (d *Daemon) Logger() *slog.Logger { return d.log }

// Ready reports whether the enforcement path is fully up AND its policy is
// authoritative. It is the conjunction of three independent facts (see the
// Daemon fields), so no single watcher can clear or restore readiness it
// does not own:
//
//	backend up  (hook installed + NFQUEUE bound; truthful while running)
//	offload     (the offload admission contract holds)
//	recovery    (no deny-first recovery: a usable policy is in force)
//
// The API's /readyz handler reads this. Deny-first recovery deliberately
// answers 503: enforcement continues (packets keep being decided by the
// deny-all policy) but a restart would not fix the store, so the signal is
// a report for an operator, not a restart trigger.
func (d *Daemon) Ready() bool {
	return d.readyBackend.Load() && d.readyOffload.Load() && d.readyRecovery.Load()
}

// recoveryPolicyYAML is the in-memory policy enforced after a durable-policy
// recovery failure. It grants nothing and has no rules, so a recovery
// failure can never widen what the firewall permits.
const recoveryPolicyYAML = "version: 1\ndefault_action: DROP\nrules: []\n"

// recoveryInfo describes an active deny-first recovery.
type recoveryInfo struct {
	// Kind is "pointer", "read", or "invalid" — the classification the
	// counter uses.
	Kind string
	// Detail explains the failure; it never contains policy contents.
	Detail string
	// Version is the version that could not be used ("" when unknown).
	Version string
}

// enterRecovery records a durable-policy recovery failure: the daemon keeps
// enforcing (with the deny-all recovery policy) but is not ready until an
// explicit publish replaces it. State is observable through the existing
// counter, one ERROR log, and the management API.
func (d *Daemon) enterRecovery(kind, version, detail string) {
	d.metrics.ObservePolicyRecoveryFailure(recoveryMetricKind(kind))
	d.log.Error("durable active policy unusable; enforcing an in-memory deny-all policy until an explicit publish",
		"kind", kind, "version", version, "error", detail)
	d.recov.Store(&recoveryInfo{Kind: kind, Version: version, Detail: detail})
	d.live.Store("")
	d.readyRecovery.Store(false)
}

// LiveVersion reports the stored version the daemon is enforcing ("" when
// the live policy is the in-memory recovery policy or the configured file).
func (d *Daemon) LiveVersion() string {
	if v, ok := d.live.Load().(string); ok {
		return v
	}
	return ""
}

// PolicyPublished records that a new active policy is durable AND applied;
// it ends deny-first recovery. Called by the daemon's own publish path and
// by the API after a successful apply/activate.
func (d *Daemon) PolicyPublished(version string) {
	if d.recov.Load() != nil {
		d.log.Info("policy recovery ended: a new active policy was published", "version", version)
	}
	d.recov.Store(nil)
	d.live.Store(version)
	d.readyRecovery.Store(true)
}

// RecoveryView reports the deny-first recovery state for the API.
func (d *Daemon) RecoveryView() api.RecoveryState {
	r := d.recov.Load()
	if r == nil {
		return api.RecoveryState{}
	}
	return api.RecoveryState{Failed: true, Kind: r.Kind, Detail: r.Detail, UnusableVersion: r.Version}
}

// PreserveRecoveryEvidence moves the unusable active pointer aside before an
// API publish replaces it. It is a no-op without an active recovery, and it
// never deletes evidence: any failure is returned so the caller keeps the
// deny-all policy instead of publishing over the only copy.
func (d *Daemon) PreserveRecoveryEvidence() (string, error) {
	if d.recov.Load() == nil {
		return "", nil
	}
	return d.store.ArchiveActivePointer("corrupt-" + time.Now().UTC().Format("20060102t150405z"))
}

// recoveryMetricKind maps the classification onto the counter's kinds.
func recoveryMetricKind(kind string) metrics.PolicyRecoveryFailureKind {
	switch kind {
	case "read":
		return metrics.PolicyRecoveryRead
	case "invalid":
		return metrics.PolicyRecoveryInvalid
	default:
		return metrics.PolicyRecoveryPointer
	}
}

// apiOptions maps the resolved configuration onto the REST API options.
// It is a method, not an inline literal, so the config -> server wiring
// (the D1 read-auth opt-ins in particular) is covered end to end: the
// per-package fixtures each build their own options and stayed green when
// either opt-in was dropped here.
func (d *Daemon) apiOptions() api.Options {
	return api.Options{
		Host:                 d.opts.APIHost,
		Port:                 d.opts.APIPort,
		Token:                d.opts.APIToken,
		Store:                d.store,
		King:                 d.king,
		Metrics:              d.metrics,
		Log:                  d.log,
		Ready:                d.Ready,
		Mu:                   &d.reloadMu,
		RequireTokenForReads: d.opts.RequireTokenForReads,
		MetricsTokenRequired: d.opts.MetricsTokenRequired,
		RecoveryState:        d.RecoveryView,
		PreserveRecovery:     d.PreserveRecoveryEvidence,
		PolicyPublished:      d.PolicyPublished,
		LiveVersion:          d.LiveVersion,
	}
}

// Run starts the daemon and blocks until a termination signal arrives or
// ctx is cancelled. In Phase 3 it installs the nftables hook, binds
// NFQUEUE, and hands every queued packet to the policy engine. Any
// failure before the loop is a startup error; during the loop, engine
// faults fail closed (DROP). Shutdown is orderly: stop receiving, close
// the queue, leave the hook in place (fail-closed by design).
func (d *Daemon) Run(ctx context.Context) error {
	d.log.Info("goshisen starting",
		"version", Version,
		"interface", d.opts.Interface,
		"policy_file", d.opts.PolicyFile,
		"config_sources", d.opts.SourceSummary(),
	)

	// Resolve the authoritative policy BEFORE the configured file. The
	// durable active policy wins; the configured file is consulted only when
	// the store is genuinely empty (first initialization), so a bad file
	// can never block recovering a valid stored policy. Every other
	// unusable state is corruption: the daemon then enforces an in-memory
	// deny-all policy and never substitutes a policy nobody asked for
	// (docs/design/policy-recovery.md).
	//
	// Ambiguity is never read as initialization: a missing pointer while
	// version files exist, an unreadable directory, a malformed pointer,
	// an empty version, or a pointer whose version file is missing is a
	// recovery failure (store.Status).
	st := d.store.Status()
	var snap *policy.Snapshot
	switch st.Kind {
	case store.StatusOK:
		if data, rerr := d.store.ReadPolicy(st.Version); rerr != nil {
			d.enterRecovery("read", st.Version, rerr.Error())
		} else if s2, cerr := policy.Compile(data); cerr != nil {
			d.enterRecovery("invalid", st.Version, cerr.Error())
		} else {
			snap = s2
			d.live.Store(st.Version)
			d.log.Info("recovered active policy from store", "version", st.Version)
			if v, perr := strconv.ParseInt(st.Version, 10, 64); perr == nil {
				d.metrics.SetActivePolicyVersion(v)
			}
		}
	case store.StatusEmpty:
		// First initialization: the configured file is the intended policy.
		f, ferr := d.loadPolicy()
		if ferr != nil {
			// Nothing to enforce and nothing to recover: refuse to touch
			// the system firewall at all (fail-closed by absence).
			return fmt.Errorf("policy: %w", ferr)
		}
		snap = f
		if v, perr := strconv.ParseInt(strings.TrimSuffix(filepath.Base(d.opts.PolicyFile), ".yaml"), 10, 64); perr == nil {
			d.metrics.SetActivePolicyVersion(v)
		}
	default:
		d.enterRecovery(st.Kind.String(), st.Version, st.Detail)
	}
	if snap == nil {
		// Deny-first recovery: a valid policy that grants nothing. The
		// queue keeps deciding packets with it (enforcement continues).
		rs, rerr := policy.Compile([]byte(recoveryPolicyYAML))
		if rerr != nil {
			return fmt.Errorf("recovery policy: %w", rerr) // unreachable
		}
		snap = rs
	}
	d.king.Replace(snap)
	d.log.Info("policy loaded", "rules", snap.Len(), "default_action", snap.DefaultAction())
	if d.recov.Load() == nil {
		d.readyRecovery.Store(true)
	}

	// Start the REST API (localhost bind) and metrics endpoint before the
	// privileged hook work: they do not require CAP_NET_ADMIN and their
	// readiness reflects enforcement state. If the hook fails, the API
	// still reports not-ready and the daemon exits.
	//
	// The API listener is bound synchronously (Listen) so the log line
	// below only ever names an address that really accepts connections:
	// enforcement never depends on the API, but a management listener the
	// operator configured and does not get must be reported as such, not
	// advertised as listening.
	apiCtx, apiCancel := context.WithCancel(ctx)
	defer apiCancel()
	if d.opts.APIPort != 0 {
		srv, err := api.New(d.apiOptions())
		if err != nil {
			return fmt.Errorf("api: %w", err)
		}
		if err := srv.Listen(); err != nil {
			d.log.Error("REST API listener not available; the management API and /readyz are disabled for this process (enforcement continues)",
				"addr", srv.Addr(), "error", err)
		} else {
			go func() {
				if err := srv.Serve(apiCtx); err != nil {
					d.log.Warn("api server stopped", "error", err)
				}
			}()
			d.log.Info("REST API listening", "addr", srv.Addr())
		}
	}
	if d.opts.MetricsPort != 0 && d.opts.MetricsPort != d.opts.APIPort {
		go d.serveMetrics(apiCtx, d.opts.MetricsPort)
	}

	scope := hook.ScopeForwardAll
	switch d.opts.HookScope {
	case config.HookScopeOpenWrt:
		scope = hook.ScopeOpenWrt
	}
	queueNum := d.opts.QueueNum

	// Flow-offload gate. offload_policy selects the response to a
	// bypass-possible state (enabled) or an unprovable one (unknown):
	//   warn      log + gauge, always run
	//   refuse    fail at startup when enabled (fail-closed by absence)
	//   readiness enforce but never become ready while enabled
	//   enforce   actively disable; fail closed if the disable does not
	//             take effect or detection is unknown (unless the
	//             explicit allow_bypass escape hatch is set)
	offload := d.detectFlowOffload()
	switch d.opts.OffloadPolicy {
	case config.OffloadPolicyEnforce:
		if offload.State == hook.FlowOffloadUnknown {
			if !d.opts.AllowBypass {
				return fmt.Errorf("offload_policy=enforce: flow-offload state unknown (%s); "+
					"cannot prove enforcement safety (set allow_bypass=true for diagnostics only)", offload.Detail)
			}
			d.log.Warn("offload_policy=enforce + allow_bypass: offload state unknown, continuing (diagnostic only)",
				"detail", offload.Detail)
		} else if offload.State == hook.FlowOffloadEnabled {
			rep := d.disableFlowOffload()
			d.metrics.RecordFlowOffloadDisable(rep.State == hook.FlowOffloadDisabled)
			if rep.State == hook.FlowOffloadDisabled {
				d.log.Info("offload_policy=enforce: flow offloading disabled (verified)", "detail", rep.Detail)
				offload = rep
			} else if d.opts.AllowBypass {
				d.log.Warn("offload_policy=enforce + allow_bypass: disable failed, continuing (diagnostic only)",
					"detail", rep.Detail)
				offload = rep
			} else {
				return fmt.Errorf("offload_policy=enforce: flow offloading active and disable did not take effect (%s): "+
					"established flows bypass the queue (enforcement gap); "+
					"disable flow offloading on the firewall or set offload_policy=warn/readiness (%s)", rep.State, rep.Detail)
			}
		}
	case config.OffloadPolicyRefuse:
		if offload.State == hook.FlowOffloadEnabled {
			return fmt.Errorf("flow offloading is active but offload_policy=refuse: "+
				"established flows bypass the queue (enforcement gap); "+
				"disable flow offloading or set offload_policy=warn/readiness (%s)", offload.Detail)
		}
	}

	rs := hook.Ruleset{
		Filter: hook.FilterConfig{QueueNum: queueNum},
		Nat:    d.opts.Nat,
		Scope:  scope,
	}
	if err := d.installHook(rs); err != nil {
		return err
	}
	d.log.Info("nftables hook installed", "table", hook.Table, "nat_enabled", d.opts.Nat.Enabled, "scope", scope)

	// Flow-offload detection: if offloading is configured, established
	// flows bypass NFQUEUE entirely. We never silently modify the
	// user's firewall (except under offload_policy=enforce, where the
	// user explicitly opted in); we flag it loudly and expose a health
	// metric.
	d.metrics.SetFlowOffloadState(int(offload.State))
	d.metrics.SetFlowOffloadActive(offload.Active)
	d.metrics.SetFlowTableHits(offload.HitsAvailable, offload.HitsPackets)
	if offload.Active {
		d.log.Warn("flow offloading detected: established flows bypass goshisen queue (enforcement gap)",
			"state", offload.State.String(), "detail", offload.Detail)
	}

	be, err := d.openQueue(packet.Options{Queue: queueNum, Maxlen: d.opts.QueueMaxlen})
	if err != nil {
		return fmt.Errorf("nfqueue: %w", err)
	}
	defer be.Close()
	d.log.Info("NFQUEUE bound", "queue", queueNum, "maxlen", d.opts.QueueMaxlen)

	// The enforcement path is now fully up: hook installed and queue
	// bound. Only now can readiness become true. The same contract the
	// runtime watcher uses (offloadReadinessEffectFor) decides whether
	// the observed offload state still allows it: a degraded state keeps
	// /readyz at 503 while the queue keeps deciding packets (readiness is
	// a report, not a packet-path action).
	degradedOffload := offloadReadinessEffectFor(d.opts.OffloadPolicy, d.opts.AllowBypass, offload) == offloadReadinessDegraded
	d.readyOffload.Store(!degradedOffload)
	d.readyBackend.Store(true)
	switch {
	case degradedOffload:
		d.log.Error("flow offloading active: staying not-ready (/readyz 503) until the enforcement path is provably intact; the queue keeps deciding packets",
			"policy", d.opts.OffloadPolicy, "state", offload.State.String(), "detail", offload.Detail)
	case d.recov.Load() != nil:
		d.log.Error("policy recovery active: /readyz stays 503 until an explicit publish replaces the deny-all policy; the queue keeps deciding packets")
	}

	qCtx, qCancel := context.WithCancel(ctx)
	defer qCancel()
	go d.watchQueueOverflow(qCtx, newQueueStatsReader(queueStatsPath))
	go d.watchFlowOffload(qCtx, d.offloadInterval)

	// Surface backend errors (parse/panic/send) as metrics.
	if be2, ok := be.(*packet.Backend); ok {
		be2.SetErrorObserver(func(kind string) {
			switch kind {
			case "receive":
				d.metrics.ObserveBackendError(metrics.BackendErrReceive)
			case "send":
				d.metrics.ObserveBackendError(metrics.BackendErrSend)
			case "parse":
				d.metrics.ObserveBackendError(metrics.BackendErrParse)
			case "panic":
				d.metrics.ObserveBackendError(metrics.BackendErrPanic)
			}
		})
	}

	audit := newFlowAudit(maxAuditedFlows, auditFlowTTL, time.Now)
	be.SetDecider(func(p policy.Packet) policy.Verdict {
		start := time.Now()
		v := d.king.Process(p)
		stateIdx := metrics.StateUnknownIdx
		switch p.State {
		case policy.StateNew:
			stateIdx = metrics.StateNewIdx
		case policy.StateEstablished:
			stateIdx = metrics.StateEstablishedIdx
		case policy.StateRelated:
			stateIdx = metrics.StateRelatedIdx
		case policy.StateInvalid:
			stateIdx = metrics.StateInvalidIdx
		}
		actionIdx := metrics.ActionDropIdx
		if v.Action == policy.ActionAccept {
			actionIdx = metrics.ActionAcceptIdx
		}
		protoIdx := metrics.ProtoAnyIdx
		switch p.Protocol {
		case policy.ProtoTCP:
			protoIdx = metrics.ProtoTCPIdx
		case policy.ProtoUDP:
			protoIdx = metrics.ProtoUDPIdx
		}
		d.metrics.ObservePacket(metrics.VerdictLabels{
			ActionIdx: actionIdx, ProtocolIdx: protoIdx, StateIdx: stateIdx,
		}, time.Since(start))
		if v.Log && v.Matched && audit.first(flowKeyOf(p)) {
			d.log.Info("policy match (log: true)",
				"rule", v.RuleID,
				"action", v.Action.String(),
				"src", p.Src.String(), "dst", p.Dst.String(),
				"src_port", p.SrcPort, "dst_port", p.DstPort)
		}
		return v
	})

	// SIGHUP reloads the policy file atomically. The new policy must
	// compile before it replaces the old one; on failure the old policy
	// stays active. Existing accepted connections keep flowing.
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	done := make(chan error, 1)
	go func() { done <- be.Run(ctx) }()

	// The backend component must be cleared on every exit path (including
	// when the backend completes first and the select below takes the done
	// branch instead of ctx.Done()); the composed Ready() is then false.
	defer d.readyBackend.Store(false)

	for {
		select {
		case err := <-done:
			if err != nil {
				return fmt.Errorf("nfqueue: %w", err)
			}
			return nil
		case <-ctx.Done():
			d.log.Info("shutdown signal received, stopping queue")
			d.readyBackend.Store(false)
			<-done
			c := be.Counters()
			d.log.Info("queue stopped; hook left in place (fail-closed)",
				"packets", c.PacketsSeen,
				"accepted", c.Accepted,
				"dropped", c.Dropped,
				"parse_errors", c.ParseErrors,
				"receive_errors", c.ReceiveErrors,
			)
			return nil
		case <-reload:
			// Compile → durable store → king swap. Any failure keeps the
			// previous policy (both store and live ruleset).
			d.reloadFromFile()
		}
	}
}

// serveMetrics exposes the Prometheus metrics on its own port.
func (d *Daemon) serveMetrics(ctx context.Context, port int) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		d.metrics.WritePrometheus(w)
	})
	srv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", port),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		// Bounded like the API listener: a stalled client must not be
		// able to hold a metrics connection (and its goroutine) open
		// indefinitely. The listener is loopback-only, so the exposure
		// is a local process, not the network.
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  30 * time.Second,
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		d.log.Error("metrics listener not available; /metrics is not exposed for this process (enforcement continues)",
			"addr", srv.Addr, "error", err)
		return
	}
	d.metricsAddr.Store(ln.Addr().String())
	go func() { // #nosec G118 -- shutdown-only goroutine; the parent ctx is already cancelled
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		d.log.Warn("metrics server stopped", "error", err)
	}
}

// MetricsAddr returns the actual bound address of the metrics server
// once it is serving ("" before Serve starts). Test seam.
func (d *Daemon) MetricsAddr() string {
	if s, ok := d.metricsAddr.Load().(string); ok {
		return s
	}
	return ""
}

// loadPolicy reads and compiles the configured policy file. The policy
// is applied only after it compiles cleanly.
func (d *Daemon) loadPolicy() (*policy.Snapshot, error) {
	data, err := config.ReadFileBounded(d.opts.PolicyFile)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", d.opts.PolicyFile, err)
	}
	return policy.Compile(data)
}

// publish activates a compiled policy durably and atomically. The
// caller must have validated snap (Compile). The publish proceeds in a
// strict order:
//
//  1. serialize with the API's policy mutations (reloadMu),
//  2. compute the next version from the durable store,
//  3. write the policy file (immutable, fsync'd) and the active pointer
//     (fsync'd) — both or neither,
//  4. only after the store is durable, swap the in-memory snapshot
//     (king.Replace) and record the success.
//
// Any failure before step 4 leaves the store AND the live ruleset on
// the previous policy: the policy is never published half-applied. The
// previous policy is never lost. The returned version is the new active
// version, or "" when the publish was rejected.
//
// source names the reload trigger ("sighup" vs "api"); it appears only
// in logs, never in metrics (label cardinality stays bounded).
func (d *Daemon) publish(snap *policy.Snapshot, data []byte, source string) (string, error) {
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()

	// Preserve the unusable pointer BEFORE anything replaces it: recovery
	// evidence is never destroyed, and a failure here keeps deny-all
	// instead of publishing over the only copy.
	if archived, err := d.PreserveRecoveryEvidence(); err != nil {
		d.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		return "", fmt.Errorf("policy publish: preserve recovery evidence: %w", err)
	} else if archived != "" {
		d.log.Warn("preserved the unusable active pointer before replacing it", "archive", archived)
	}

	next, err := d.store.NextVersion()
	if err != nil {
		d.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		return "", fmt.Errorf("policy publish: %w", err)
	}
	if err := d.writePolicy(next, data); err != nil {
		d.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		return "", fmt.Errorf("policy publish: %w", err)
	}
	warning, err := d.setActive(next)
	if err != nil {
		d.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		return "", fmt.Errorf("policy publish: %w", err)
	}
	if warning != "" {
		// The commit point (rename) landed; only crash-durability is
		// uncertain. Applying the policy keeps live and durable agreed.
		d.log.Warn("active pointer updated without a directory fsync", "version", next, "detail", warning)
	}
	d.king.Replace(snap)
	if n, perr := strconv.ParseInt(next, 10, 64); perr == nil {
		d.metrics.SetActivePolicyVersion(n)
	}
	d.metrics.ObservePolicyUpdate(metrics.PolicyUpdateSuccess)
	d.PolicyPublished(next)
	d.log.Info("policy published", "version", next, "source", source,
		"rules", snap.Len(), "default_action", snap.DefaultAction().String())
	return next, nil
}

// reloadFromFile re-reads the configured policy file and publishes it.
// Invalid YAML, compile errors, or store failures keep the previous
// policy active (fail-closed: nothing is published half-applied).
func (d *Daemon) reloadFromFile() {
	d.log.Info("policy reload requested (SIGHUP)")
	data, err := config.ReadFileBounded(d.opts.PolicyFile)
	if err != nil {
		d.log.Warn("policy reload rejected; keeping previous policy", "error", err)
		d.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		return
	}
	snap, err := policy.Compile(data)
	if err != nil {
		d.log.Warn("policy reload rejected; keeping previous policy", "error", err)
		d.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		return
	}
	if _, err := d.publish(snap, data, "sighup"); err != nil {
		d.log.Warn("policy reload rejected; keeping previous policy", "error", err)
	}
}

// newLogger builds the process logger per configuration.
func newLogger(opts *config.Options) *slog.Logger {
	return newLoggerTo(os.Stderr, opts)
}

// newLoggerTo builds a logger writing to w; the writer is injectable for
// tests.
func newLoggerTo(w io.Writer, opts *config.Options) *slog.Logger {
	if opts.LogJSON {
		return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: levelOf(opts.LogLevel)}))
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: levelOf(opts.LogLevel)}))
}

func levelOf(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// RunCLI is the CLI entry used by cmd/goshisen. It resolves the daemon
// options from all layers, performs read-only host validation, and runs
// the daemon until signal. It returns a clear, actionable error for any
// invalid configuration.
func RunCLI(configFile string, ov config.Overrides, env func(string) (string, bool)) error {
	opts, err := config.Load(configFile, env, ov)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	if err := opts.Check(); err != nil {
		return fmt.Errorf("host validation: %w", err)
	}
	d, err := New(opts)
	if err != nil {
		return err
	}
	return d.Run(context.Background())
}
