// Package api implements the REST API for policy management and metrics.
//
// Properties:
//   - binds to 127.0.0.1 by default (localhost only)
//   - administrative operations require a bearer token
//   - repeated failed bearer-token attempts from one source are throttled
//     (429 with Retry-After) when the listener is bound beyond loopback,
//     see authThrottle
//   - request bodies are bounded (MaxBodyBytes)
//   - read/write/idle timeouts are set on the HTTP server
//   - errors are structured JSON {"error": code, "detail": msg}
//   - the active policy can be viewed
//   - a policy can be validated without applying it
//   - policies are applied by version with optimistic concurrency
//     (base_version compare-and-swap), so concurrent writers cannot
//     silently overwrite each other
//   - an invalid policy is rejected before any state changes, preserving
//     the active policy
//   - administrative actions are audit-logged (never with secrets)
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/config"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/metrics"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/store"
)

// MaxBodyBytes bounds request bodies (16 KiB covers realistic policies).
const MaxBodyBytes = 16 << 10

// Logger is the minimal logging surface the API needs.
type Logger interface {
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
}

// Server is the API server.
type Server struct {
	mu    *sync.Mutex // shared policy-mutation lock (nil → own)
	token string
	// throttle charges repeated failed bearer-token attempts per source
	// (F-01); throttleApplies reports when it is active. The zero value is
	// ready to use.
	throttle authThrottle
	// requireTokenForReads / metricsTokenRequired are opt-in hardening
	// switches: they only take effect when a token is configured.
	requireTokenForReads bool
	metricsTokenRequired bool
	store                *store.Store
	king                 *policy.King
	metrics              *metrics.Registry
	log                  Logger
	ready                func() bool
	recovery             func() RecoveryState
	preserveRecovery     func() (string, error)
	policyPublished      func(string)
	liveVersion          func() string
	srv                  *http.Server
	// ln is the bound listener: set by Listen, used by Serve. A
	// successful Listen is what makes actualAddr mean "bound".
	ln         net.Listener
	actualAddr atomic.Value // string
	// loopbackBound is set once in Serve. The Host guard applies only to a
	// loopback listener, which is the DNS-rebinding surface.
	loopbackBound atomic.Bool
}

// Options configures the server.
type Options struct {
	Host    string
	Port    int
	Token   string
	Store   *store.Store
	King    *policy.King
	Metrics *metrics.Registry
	Log     Logger
	// Mu optionally serializes policy mutations with the daemon's own
	// publish path (SIGHUP reload). When nil, the server uses its own
	// internal mutex; sharing one mutex guarantees a total order on
	// policy publishes so no update is lost between the API and a
	// daemon reload.
	Mu *sync.Mutex
	// Ready reports whether the daemon is ready to serve traffic
	// (policy active, hook installed, queue bound).
	Ready func() bool
	// RequireTokenForReads requires the bearer token for the policy read
	// endpoints (GET /v1/policy, GET /v1/policy/versions) when a token is
	// configured. /healthz and /readyz stay open. With no token
	// configured, reads stay open (mutations are already refused).
	RequireTokenForReads bool
	// MetricsTokenRequired requires the bearer token for GET /metrics
	// when a token is configured. Off by default so Prometheus scraping
	// keeps working.
	MetricsTokenRequired bool
	// RecoveryState reports the deny-first policy-recovery state, if any.
	// GET /v1/policy reports it so a client can tell an active stored
	// policy from a recovery policy, and the mutation endpoints use it to
	// accept the explicit-recovery base_version "".
	RecoveryState func() RecoveryState
	// PreserveRecovery runs before a mutation replaces an unusable active
	// pointer, so recovery evidence is archived rather than overwritten.
	// A non-nil error aborts the mutation (the deny-all policy stays in
	// force).
	PreserveRecovery func() (string, error)
	// PolicyPublished runs after a mutation made a new active version
	// durable AND applied it; it ends deny-first recovery.
	PolicyPublished func(version string)
	// LiveVersion reports the stored version the daemon is actually
	// enforcing, or "" when the live policy is not a stored version (the
	// in-memory recovery policy, or the configured file on first boot).
	// GET /v1/policy uses it so it never presents stored bytes that are not
	// the live policy as if they were.
	LiveVersion func() string
}

// RecoveryState is the policy-recovery view the API reports. The zero value
// means "no recovery": a usable active policy is in force.
type RecoveryState struct {
	// Failed is true while the daemon enforces the in-memory deny-all
	// recovery policy because the durable state is unusable.
	Failed bool `json:"failed"`
	// Kind is "pointer", "read", or "invalid" when Failed.
	Kind string `json:"kind,omitempty"`
	// Detail explains the failure; never policy contents.
	Detail string `json:"detail,omitempty"`
	// UnusableVersion is the version that could not be used, when known.
	UnusableVersion string `json:"unusable_version,omitempty"`
}

// New builds the API server (it does not listen until Serve).
func New(o Options) (*Server, error) {
	if o.Host == "" {
		o.Host = "127.0.0.1"
	}
	if o.Store == nil {
		return nil, errors.New("api: nil store")
	}
	if o.King == nil {
		return nil, errors.New("api: nil king")
	}
	if o.Metrics == nil {
		return nil, errors.New("api: nil metrics")
	}
	ready := o.Ready
	if ready == nil {
		ready = func() bool { return true }
	}
	mu := o.Mu
	if mu == nil {
		mu = &sync.Mutex{}
	}
	s := &Server{
		mu:                   mu,
		token:                o.Token,
		requireTokenForReads: o.RequireTokenForReads,
		metricsTokenRequired: o.MetricsTokenRequired,
		store:                o.Store,
		king:                 o.King,
		metrics:              o.Metrics,
		log:                  o.Log,
		ready:                ready,
		recovery:             o.RecoveryState,
		preserveRecovery:     o.PreserveRecovery,
		policyPublished:      o.PolicyPublished,
		liveVersion:          o.LiveVersion,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/policy", s.handleGetPolicy)
	mux.HandleFunc("GET /v1/policy/versions", s.handleListVersions)
	mux.HandleFunc("POST /v1/policy", s.handleApplyNew)
	mux.HandleFunc("POST /v1/policy/validate", s.handleValidate)
	mux.HandleFunc("POST /v1/policy/versions/{version}/activate", s.handleActivate)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /metrics", s.handleMetrics)

	s.srv = &http.Server{
		Addr:              net.JoinHostPort(o.Host, strconv.Itoa(o.Port)),
		Handler:           s.hostGuard(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	return s, nil
}

// Listen binds the API listener without serving. Serve calls it when the
// caller has not bound yet; the daemon calls it first so a bind failure is
// reported as a startup fact (Address in use) instead of being discovered
// asynchronously after it already logged the listener as up. It is
// idempotent.
func (s *Server) Listen() error {
	if s.ln != nil {
		return nil
	}
	ln, err := net.Listen("tcp", s.srv.Addr)
	if err != nil {
		return fmt.Errorf("api: listen: %w", err)
	}
	s.ln = ln
	s.actualAddr.Store(ln.Addr().String())
	s.loopbackBound.Store(config.IsLoopbackAPIHost(hostOf(s.srv.Addr)))
	s.warnIfExposed()
	return nil
}

// Serve binds (when Listen has not run) and serves until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	if err := s.Listen(); err != nil {
		return err
	}
	ln := s.ln
	errCh := make(chan error, 1)
	go func() {
		err := s.srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

// Addr returns the bound address (usable after Serve has begun).
func (s *Server) Addr() string {
	if v, ok := s.actualAddr.Load().(string); ok && v != "" {
		return v
	}
	return s.srv.Addr
}

// warnIfExposed logs exactly one warning when the API is deliberately
// bound beyond loopback. It runs after net.Listen has succeeded, so the
// exposure is real: with a token configured the GET endpoints stay
// unauthenticated unless require_token_for_reads / metrics_token_required
// is set, and failed bearer-token attempts are rate limited per source
// (see authThrottle).
func (s *Server) warnIfExposed() {
	if s.log == nil {
		return
	}
	host, _, err := net.SplitHostPort(s.srv.Addr)
	if err != nil {
		host = s.srv.Addr
	}
	if config.IsLoopbackAPIHost(host) {
		return
	}
	s.log.Warn("api listener bound to a non-loopback address: the API is reachable from the network; the GET endpoints are unauthenticated unless require_token_for_reads / metrics_token_required is set; failed bearer-token attempts are rate limited per source, but use a long random token",
		"api_host", host)
}

// hostOf returns the host part of a host:port address, or the address
// unchanged when it carries no port.
func hostOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// hostGuardAllows reports whether a request Host header names the loopback
// interface. It accepts two loopback spellings that net.SplitHostPort and
// config.IsLoopbackAPIHost do not accept on their own: a trailing dot
// ("localhost.") and a bracketed IPv6 literal with no port ("[::1]").
func hostGuardAllows(hostHeader string) bool {
	if hostHeader == "" {
		return true
	}
	host := strings.TrimSuffix(hostOf(hostHeader), ".")
	if len(host) > 1 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	if host == "" {
		return false
	}
	return config.IsLoopbackAPIHost(host)
}

// hostGuard rejects requests whose Host header is not a loopback name when
// the listener is bound to loopback. A page on an attacker origin can
// DNS-rebind to 127.0.0.1 and become same-origin with the API, whose GET
// endpoints are unauthenticated by default; requiring a loopback Host
// breaks that. A non-loopback listener is left alone: the operator opted
// into network exposure (warnIfExposed).
func (s *Server) hostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.loopbackBound.Load() && !hostGuardAllows(r.Host) {
			writeError(w, http.StatusForbidden, "forbidden_host",
				"requests must address the listener by a loopback name")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------------------
// Structured errors
// ---------------------------------------------------------------------------

type apiError struct {
	Error  string `json:"error"`
	Detail string `json:"detail,omitempty"`
}

func writeError(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apiError{Error: code, Detail: detail})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// storeError logs the real store error and sends a generic detail to the
// client: store errors embed filesystem paths, which a rebound page could
// otherwise read over the unauthenticated GET endpoints.
func (s *Server) storeError(w http.ResponseWriter, r *http.Request, status int, code, detail string, err error) {
	if s.log != nil {
		s.log.Warn("api: store error", "path", r.URL.Path, "remote", remoteIP(r), "code", code, "error", err.Error())
	}
	writeError(w, status, code, detail)
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

// authorized reports whether the request carries the valid bearer token.
// When no token is configured, mutations are disabled entirely.
func (s *Server) authorized(r *http.Request) bool {
	if s.token == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	return constantTimeEqual(strings.TrimPrefix(auth, "Bearer "), s.token)
}

// requireReadAuth enforces authentication for a read endpoint when the
// operator opted in (RequireTokenForReads / MetricsTokenRequired) AND a
// token is configured. With no token configured the read stays open
// (there is nothing to check against, and mutations are refused anyway).
func (s *Server) requireReadAuth(w http.ResponseWriter, r *http.Request, action string, enabled bool) bool {
	if !enabled || s.token == "" {
		return true
	}
	return s.requireAuth(w, r, action)
}

// requireAuth enforces authentication for an administrative operation and
// audit-logs the outcome. It returns false when the caller must stop.
//
// A source inside a lockout is answered 429 before the token is even
// compared, so a guessing client pays a delay it cannot skip; the lockout is
// audited once, when it starts (see authThrottle). With no token configured
// there is no credential to guess and nothing to throttle: the request is
// simply refused.
func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request, action string) bool {
	source := throttleKey(r)
	throttled := s.throttleApplies()
	if throttled {
		if retryAfter, locked := s.throttle.locked(source); locked {
			// Ceil to whole seconds; Retry-After carries no sub-second form.
			seconds := int((retryAfter + time.Second - 1) / time.Second)
			if seconds < 1 {
				seconds = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			writeError(w, http.StatusTooManyRequests, "rate_limited",
				"too many failed bearer-token attempts; retry after the Retry-After delay")
			return false
		}
	}
	if !s.authorized(r) {
		// Never log the presented credential.
		s.audit(r, action, "denied", "", "missing or invalid token")
		if throttled {
			if lockout, started := s.throttle.noteFailure(source); started {
				s.audit(r, action, "throttled", "", "too many failed bearer-token attempts; locked out for "+lockout.String())
			}
		}
		writeError(w, http.StatusUnauthorized, "unauthorized", "valid bearer token required")
		return false
	}
	if throttled {
		s.throttle.noteSuccess(source)
	}
	return true
}

// throttleApplies reports whether failed-auth throttling is active: only when
// a token is configured AND the listener is bound beyond loopback.
//
// The accounting key is the TCP peer IP (an IPv6 source is grouped by its /64,
// see throttleKey), and every local client shares 127.0.0.1 on a loopback-bound
// listener: throttling there would let any local process lock every other local
// client out of the API, for no gain against a remote attacker (there is none —
// the listener is not reachable from the network). The exposed case, which is
// what the finding is about, is throttled. loopbackBound is set by Serve before
// any request is handled.
func (s *Server) throttleApplies() bool {
	return s.token != "" && !s.loopbackBound.Load()
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// audit writes one audit record for an administrative action. Secrets are
// never included.
func (s *Server) audit(r *http.Request, action, outcome, version, detail string) {
	if s.log == nil {
		return
	}
	args := []any{
		"audit", true,
		"action", action,
		"outcome", outcome,
		"remote", remoteIP(r),
	}
	if version != "" {
		args = append(args, "version", version)
	}
	if detail != "" {
		args = append(args, "detail", detail)
	}
	if outcome == "denied" || outcome == "throttled" {
		s.log.Warn("admin action", args...)
		return
	}
	s.log.Info("admin action", args...)
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---------------------------------------------------------------------------
// Request decoding
// ---------------------------------------------------------------------------

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large",
				fmt.Sprintf("request body exceeds %d bytes", MaxBodyBytes))
			return nil, false
		}
		writeError(w, http.StatusBadRequest, "bad_request", "could not read body")
		return nil, false
	}
	return body, true
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

// recoveryState returns the daemon's recovery view, or the zero value when
// no hook is configured (tests without a daemon).
func (s *Server) recoveryState() RecoveryState {
	if s.recovery == nil {
		return RecoveryState{}
	}
	return s.recovery()
}

// handleGetPolicy reports the policy that is actually enforcing. It must
// never present a stored file whose bytes are unusable as "the active
// policy": during deny-first recovery the live policy is the in-memory
// recovery policy, so the response carries null version/policy and the
// recovery block instead.
func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.requireReadAuth(w, r, "get_policy", s.requireTokenForReads) {
		return
	}
	snap := s.king.Snapshot()
	rec := s.recoveryState()
	live := ""
	if s.liveVersion != nil {
		live = s.liveVersion()
	} else {
		// No live view (an API server built without the daemon, e.g. in
		// tests): the store is the only source, and an unusable store is
		// still not something to echo.
		st := s.store.Status()
		switch st.Kind {
		case store.StatusEmpty:
			writeError(w, http.StatusNotFound, "no_active_policy",
				"no policy has been applied yet; the daemon enforces the configured policy file")
			return
		case store.StatusOK:
			live = st.Version
		default:
			writeError(w, http.StatusInternalServerError, "store_error",
				fmt.Sprintf("policy store unavailable: %s: %s", st.Kind, st.Detail))
			return
		}
	}
	if rec.Failed || live == "" {
		// The live policy is not a stored version: it is either the
		// in-memory deny-all recovery policy (reported with the recovery
		// block) or the configured file on first boot (reported as before).
		if !rec.Failed {
			writeError(w, http.StatusNotFound, "no_active_policy",
				"no policy has been applied yet; the daemon enforces the configured policy file")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"version":        nil,
			"policy":         nil,
			"rules":          snap.Len(),
			"default_action": snap.DefaultAction().String(),
			"recovery":       rec,
		})
		return
	}
	// A stored version is live; its bytes are what the daemon enforces.
	data, err := s.store.ReadPolicy(live)
	if err != nil {
		// The live policy is in memory; only its durable copy is gone.
		writeJSON(w, http.StatusOK, map[string]any{
			"version":        live,
			"policy":         nil,
			"rules":          snap.Len(),
			"default_action": snap.DefaultAction().String(),
			"recovery":       rec,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":        live,
		"policy":         string(data),
		"rules":          snap.Len(),
		"default_action": snap.DefaultAction().String(),
		"recovery":       rec,
	})
}

func (s *Server) handleListVersions(w http.ResponseWriter, r *http.Request) {
	if !s.requireReadAuth(w, r, "list_versions", s.requireTokenForReads) {
		return
	}
	versions, err := s.store.List()
	if err != nil {
		s.storeError(w, r, http.StatusInternalServerError, "store_error", "policy store unavailable", err)
		return
	}
	active, _ := s.store.Active()
	writeJSON(w, http.StatusOK, map[string]any{"active": active, "versions": versions})
}

// handleValidate compiles a policy without applying it.
func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, "validate_policy") {
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Policy string `json:"policy"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Policy == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "missing policy")
		return
	}
	snap, err := policy.Compile([]byte(req.Policy))
	if err != nil {
		s.audit(r, "validate_policy", "invalid", "", "")
		writeError(w, http.StatusUnprocessableEntity, "invalid_policy", err.Error())
		return
	}
	s.audit(r, "validate_policy", "ok", "", "")
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":          true,
		"rules":          snap.Len(),
		"default_action": snap.DefaultAction().String(),
	})
}

// activeForCAS returns the version a client must send as base_version,
// and whether that value is authoritative.
//
// During deny-first recovery the store has no usable pointer, so the
// expected base_version is "" and the request is the explicit-recovery
// publish the contract requires. Outside recovery an unreadable store is a
// hard error (the caller must not guess a base version).
func (s *Server) activeForCAS() (string, error) {
	active, err := s.store.Active()
	if err == nil {
		return active, nil
	}
	if s.recoveryState().Failed {
		return "", nil
	}
	return "", err
}

// preserveRecoveryEvidence archives an unusable active pointer before a
// mutation replaces it. It returns an error the caller must treat as fatal
// for the mutation (deny-all stays in force, evidence stays intact).
func (s *Server) preserveRecoveryEvidence() error {
	if s.preserveRecovery == nil {
		return nil
	}
	archived, err := s.preserveRecovery()
	if err != nil {
		return err
	}
	if archived != "" && s.log != nil {
		s.log.Warn("preserved the unusable active pointer before replacing it", "archive", archived)
	}
	return nil
}

// commitPointer applies a written version as the active pointer, honoring
// the durability caveat: a warning means the rename landed but the
// directory fsync failed, which is not a reason to leave the live policy
// behind the durable pointer.
func (s *Server) commitPointer(version string) error {
	warning, err := s.store.SetActive(version)
	if err != nil {
		return err
	}
	if warning != "" && s.log != nil {
		s.log.Warn("active pointer updated without a directory fsync", "version", version, "detail", warning)
	}
	return nil
}

// published ends deny-first recovery once a mutation is durable AND applied.
func (s *Server) published(version string) {
	if s.policyPublished != nil {
		s.policyPublished(version)
	}
}

// handleApplyNew stores a new immutable version and activates it, guarded
// by base_version compare-and-swap.
func (s *Server) handleApplyNew(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, "apply_policy") {
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Policy      string `json:"policy"`
		BaseVersion string `json:"base_version"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Policy == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "missing policy")
		return
	}

	// Compile before touching state: an invalid policy changes nothing.
	snap, err := policy.Compile([]byte(req.Policy))
	if err != nil {
		s.audit(r, "apply_policy", "invalid", "", "rejected")
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		writeError(w, http.StatusUnprocessableEntity, "invalid_policy", err.Error())
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	active, err := s.activeForCAS()
	if err != nil {
		s.storeError(w, r, http.StatusInternalServerError, "store_error", "policy store unavailable", err)
		return
	}
	if req.BaseVersion != active {
		s.audit(r, "apply_policy", "conflict", active, "base_version mismatch")
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateConflict)
		writeError(w, http.StatusConflict, "version_conflict",
			fmt.Sprintf("active version is %q, not %q", active, req.BaseVersion))
		return
	}
	// Recovery evidence is archived before the new pointer replaces it.
	if err := s.preserveRecoveryEvidence(); err != nil {
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		s.storeError(w, r, http.StatusInternalServerError, "store_error",
			"could not preserve the unusable active pointer; the deny-all recovery policy stays in force", err)
		return
	}

	next, err := s.store.NextVersion()
	if err != nil {
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		s.storeError(w, r, http.StatusInternalServerError, "store_error", "policy store unavailable", err)
		return
	}
	if err := s.store.WritePolicy(next, []byte(req.Policy)); err != nil {
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		s.storeError(w, r, http.StatusConflict, "store_write_failed", "could not persist the policy version", err)
		return
	}
	if err := s.commitPointer(next); err != nil {
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		s.storeError(w, r, http.StatusInternalServerError, "store_error", "policy store unavailable", err)
		return
	}
	s.king.Replace(snap)
	s.setVersionMetric(next)
	s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateSuccess)
	s.published(next)
	s.audit(r, "apply_policy", "applied", next, fmt.Sprintf("rules=%d", snap.Len()))
	writeJSON(w, http.StatusCreated, map[string]any{"applied": next, "previous": active})
}

// handleActivate activates an already-stored version (rollback), guarded
// by base_version compare-and-swap.
func (s *Server) handleActivate(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r, "activate_policy") {
		return
	}
	target := r.PathValue("version")
	if err := store.ValidateVersion(target); err != nil {
		writeError(w, http.StatusBadRequest, "bad_version", err.Error())
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req struct {
		BaseVersion string `json:"base_version"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
			return
		}
	}

	data, err := s.store.ReadPolicy(target)
	if err != nil {
		s.storeError(w, r, http.StatusNotFound, "unknown_version", "no such policy version", err)
		return
	}
	snap, err := policy.Compile(data)
	if err != nil {
		// Stored policies are validated on write; this protects against
		// tampering/corruption and preserves the active policy.
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		writeError(w, http.StatusUnprocessableEntity, "invalid_stored_policy", err.Error())
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	active, err := s.activeForCAS()
	if err != nil {
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		s.storeError(w, r, http.StatusInternalServerError, "store_error", "policy store unavailable", err)
		return
	}
	if req.BaseVersion != active {
		s.audit(r, "activate_policy", "conflict", active, "base_version mismatch")
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateConflict)
		writeError(w, http.StatusConflict, "version_conflict",
			fmt.Sprintf("active version is %q, not %q", active, req.BaseVersion))
		return
	}
	if err := s.preserveRecoveryEvidence(); err != nil {
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		s.storeError(w, r, http.StatusInternalServerError, "store_error",
			"could not preserve the unusable active pointer; the deny-all recovery policy stays in force", err)
		return
	}
	if err := s.commitPointer(target); err != nil {
		s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateFailure)
		s.storeError(w, r, http.StatusInternalServerError, "store_error", "policy store unavailable", err)
		return
	}
	s.king.Replace(snap)
	s.setVersionMetric(target)
	s.metrics.ObservePolicyUpdate(metrics.PolicyUpdateSuccess)
	s.published(target)
	s.audit(r, "activate_policy", "activated", target, "")
	writeJSON(w, http.StatusOK, map[string]any{"active": target, "previous": active})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, _ *http.Request) {
	if !s.ready() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "not_ready",
			"reason": "firewall not fully started or no active policy",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.requireReadAuth(w, r, "get_metrics", s.metricsTokenRequired) {
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	s.metrics.WritePrometheus(w)
}

func (s *Server) setVersionMetric(version string) {
	if n, err := strconv.ParseInt(version, 10, 64); err == nil {
		s.metrics.SetActivePolicyVersion(n)
	}
}
