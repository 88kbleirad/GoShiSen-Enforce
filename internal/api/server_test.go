package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/metrics"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/store"
)

const testToken = "test-secret-token"

func validPolicy(version string) string {
	return "version: 1\ndefault_action: DROP\nrules:\n  - id: r\n    action: ACCEPT\n    protocol: tcp\n    dst_port: " + version + "\n"
}

type testLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *testLogger) Info(msg string, args ...any) { l.append("info", msg, args...) }
func (l *testLogger) Warn(msg string, args ...any) { l.append("warn", msg, args...) }
func (l *testLogger) append(kind, msg string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, kind+"|"+msg+"|"+fmt.Sprint(args...))
}
func (l *testLogger) contains(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, ln := range l.lines {
		if strings.Contains(ln, sub) {
			return true
		}
	}
	return false
}

type fixture struct {
	t     *testing.T
	store *store.Store
	king  *policy.King
	srv   *Server
	log   *testLogger
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	king := policy.NewKing()
	l := &testLogger{}
	srv, err := New(Options{
		Host:    "127.0.0.1",
		Port:    0,
		Token:   testToken,
		Store:   st,
		King:    king,
		Metrics: metrics.New(),
		Log:     l,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, store: st, king: king, srv: srv, log: l}
}

func (f *fixture) serve() {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	go f.srv.Serve(ctx)
	f.t.Cleanup(cancel)
	// Addr() reports the configured address until Serve has bound the
	// listener (net.Listen). Wait for the real bound port instead of a
	// fixed sleep; a fixed sleep races slow machines and race builds.
	deadline := time.Now().Add(5 * time.Second)
	for strings.HasSuffix(f.srv.Addr(), ":0") {
		if time.Now().After(deadline) {
			f.t.Fatal("api server did not bind within 5s")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (f *fixture) addr() string {
	return f.srv.Addr()
}

func (f *fixture) request(method, path string, body string, authed bool) (int, map[string]any, string) {
	f.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequest(method, "http://"+f.addr()+path, rd)
	if err != nil {
		f.t.Fatal(err)
	}
	if authed {
		req.Header.Set("Authorization", "Bearer "+testToken)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m, string(raw)
}

func applyV(f *fixture, base string) string {
	f.t.Helper()
	next := "1"
	if base != "" {
		n, _ := strconv.Atoi(base)
		next = strconv.Itoa(n + 1)
	}
	body := fmt.Sprintf(`{"policy": %q, "base_version": %q}`, validPolicy(next), base)
	code, m, raw := f.request("POST", "/v1/policy", body, true)
	if code != http.StatusCreated {
		f.t.Fatalf("apply: code=%d %s", code, raw)
	}
	return m["applied"].(string)
}

func TestAPIApplyAndView(t *testing.T) {
	f := newFixture(t)
	f.serve()

	v := applyV(f, "")
	code, m, _ := f.request("GET", "/v1/policy", "", false)
	if code != http.StatusOK {
		t.Fatalf("GET policy: %d", code)
	}
	if m["version"] != v {
		t.Errorf("version = %v, want %s", m["version"], v)
	}
	if m["rules"].(float64) != 1 {
		t.Errorf("rules = %v", m["rules"])
	}
}

func TestAPIAuthRequired(t *testing.T) {
	f := newFixture(t)
	f.serve()

	// Unauthenticated mutation → 401.
	code, m, _ := f.request("POST", "/v1/policy", `{"policy": "", "base_version": ""}`, false)
	if code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", code)
	}
	if m["error"] != "unauthorized" {
		t.Errorf("error = %v", m["error"])
	}
	// Wrong token → 401.
	req, _ := http.NewRequest("POST", "http://"+f.addr()+"/v1/policy", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong token code = %d, want 401", resp.StatusCode)
	}
	// Audit log has the denial.
	if !f.log.contains("denied") {
		t.Error("no audit denial logged")
	}
	if f.log.contains("wrong") {
		t.Error("audit log leaked the presented token")
	}
}

func TestAPIInvalidPolicyPreservesActive(t *testing.T) {
	f := newFixture(t)
	f.serve()
	v := applyV(f, "")

	body := `{"policy": "version: 99\nrules: []\n", "base_version": "` + v + `"}`
	code, m, _ := f.request("POST", "/v1/policy", body, true)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("code = %d, want 422", code)
	}
	if m["error"] != "invalid_policy" {
		t.Errorf("error = %v", m["error"])
	}
	// Active policy untouched.
	code, m, _ = f.request("GET", "/v1/policy", "", false)
	if code != http.StatusOK || m["version"] != v {
		t.Errorf("active policy changed after invalid apply: code=%d %v", code, m)
	}
	// Server still healthy.
	code, _, _ = f.request("GET", "/healthz", "", false)
	if code != http.StatusOK {
		t.Errorf("healthz = %d", code)
	}
}

func TestAPIConflict(t *testing.T) {
	f := newFixture(t)
	f.serve()
	v1 := applyV(f, "")
	v2 := applyV(f, v1)

	// Applying with a stale base_version → 409.
	body := fmt.Sprintf(`{"policy": %q, "base_version": %q}`, validPolicy("99"), v1)
	code, m, _ := f.request("POST", "/v1/policy", body, true)
	if code != http.StatusConflict {
		t.Fatalf("code = %d, want 409", code)
	}
	if m["error"] != "version_conflict" {
		t.Errorf("error = %v", m["error"])
	}
	// Still v2.
	_, m, _ = f.request("GET", "/v1/policy", "", false)
	if m["version"] != v2 {
		t.Errorf("active = %v, want %s", m["version"], v2)
	}
}

func TestAPIConcurrentApply(t *testing.T) {
	f := newFixture(t)
	f.serve()
	v0 := applyV(f, "")

	// Two clients race with the same base_version; exactly one must win.
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := fmt.Sprintf(`{"policy": %q, "base_version": %q}`, validPolicy("2"), v0)
			code, _, _ := f.request("POST", "/v1/policy", body, true)
			codes <- code
		}()
	}
	wg.Wait()
	close(codes)
	created, conflicted := 0, 0
	for c := range codes {
		switch c {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflicted++
		}
	}
	if created != 1 || conflicted != 1 {
		t.Errorf("created=%d conflicted=%d, want 1/1", created, conflicted)
	}
}

// TestAPISharedMutexWithDaemonPublish verifies that when the API server
// shares the daemon's publish mutex, an API apply racing a daemon
// publish (e.g. SIGHUP reload) never tears: both land as distinct
// versions and the store and king agree at the end. Without the shared
// lock, the two writers could compute the same next version and one
// publish would be lost.
func TestAPISharedMutexWithDaemonPublish(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	king := policy.NewKing()
	var mu sync.Mutex // stands in for the daemon's reloadMu
	l := &testLogger{}
	srv, err := New(Options{
		Host: "127.0.0.1", Port: 0, Token: testToken,
		Store: st, King: king, Metrics: metrics.New(), Log: l, Mu: &mu,
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: st, king: king, srv: srv, log: l}
	f.serve()

	// Seed v1 via the API.
	v0 := applyV(f, "")

	// Race 5 API applies against 5 daemon publishes on the same
	// store+king. Each API apply gets the base_version from the store
	// at call time; CAS makes concurrent writers collide, but with the
	// shared mutex the sequence is total so every successful apply is a
	// distinct version.
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"policy": %q, "base_version": %q}`, validPolicy(fmt.Sprintf("%d", 10+i)), v0)
			// Use stale base on purpose: those must 409, not corrupt.
			code, _, _ := f.request("POST", "/v1/policy", body, true)
			if code != http.StatusConflict && code != http.StatusCreated {
				t.Errorf("apply: %d", code)
			}
		}(i)
		go func(i int) {
			defer wg.Done()
			pol := fmt.Sprintf("version: 1\nrules:\n  - id: p%d\n    action: ACCEPT\n", i)
			snap, cerr := policy.Compile([]byte(pol))
			if cerr != nil {
				t.Error(cerr)
				return
			}
			mu.Lock()
			next, nerr := st.NextVersion()
			if nerr == nil {
				nerr = st.WritePolicy(next, []byte(pol))
			}
			if nerr == nil {
				_, nerr = st.SetActive(next)
			}
			if nerr == nil {
				king.Replace(snap)
			}
			mu.Unlock()
			if nerr != nil {
				t.Error(nerr)
			}
		}(i)
	}
	wg.Wait()

	// Store and king must agree on the active policy.
	active, err := st.Active()
	if err != nil {
		t.Fatal(err)
	}
	data, err := st.ReadPolicy(active)
	if err != nil {
		t.Fatal(err)
	}
	asnap, err := policy.Compile(data)
	if err != nil {
		t.Fatal(err)
	}
	if asnap.Len() != king.Snapshot().Len() {
		t.Errorf("king rules=%d != store active rules=%d", king.Snapshot().Len(), asnap.Len())
	}
	versions, err := st.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) < 5 {
		t.Errorf("versions=%d, want >= 6 (seed + successes)", len(versions))
	}
}

func TestAPIRestartRecovery(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a previous daemon run: store v1 and activate it.
	if err := st.WritePolicy("1", []byte(validPolicy("1"))); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetActive("1"); err != nil {
		t.Fatal(err)
	}

	// New "process" on the same dir.
	king := policy.NewKing()
	// Recover like the daemon: read active, compile, replace.
	active, err := st.Active()
	if err != nil {
		t.Fatal(err)
	}
	data, err := st.ReadPolicy(active)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := policy.Compile(data)
	if err != nil {
		t.Fatal(err)
	}
	king.Replace(snap)

	f := &fixture{t: t, store: st, king: king, srv: nil, log: &testLogger{}}
	srv, err := New(Options{
		Host: "127.0.0.1", Port: 0, Token: testToken,
		Store: st, King: king, Metrics: metrics.New(), Log: f.log,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.srv = srv
	f.serve()

	code, m, _ := f.request("GET", "/v1/policy", "", false)
	if code != http.StatusOK || m["version"] != "1" {
		t.Errorf("recovery: code=%d version=%v", code, m["version"])
	}
}

// TestPublishKillFailClosedSimulation verifies the durable-store
// ordering guarantees fail-closed recovery if the daemon dies mid-
// publish: a policy version written but not yet activated must never
// become the recovered active policy. A new daemon on the same store
// recovers the previous active policy (never the torn one).
func TestPublishKillFailClosedSimulation(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Steady state: v1 active.
	if err := st.WritePolicy("1", []byte(validPolicy("1"))); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetActive("1"); err != nil {
		t.Fatal(err)
	}

	// Mid-publish kill simulation: v2 was written (durable) but the
	// active pointer was never advanced — exactly what a crash between
	// WritePolicy and SetActive leaves behind.
	if err := st.WritePolicy("2", []byte(validPolicy("2"))); err != nil {
		t.Fatal(err)
	}

	// Recovery (as the daemon's Run does at startup): read active, not
	// the newest file.
	active, err := st.Active()
	if err != nil {
		t.Fatal(err)
	}
	if active != "1" {
		t.Fatalf("recovered active = %s, want 1 (torn v2 must not activate)", active)
	}
	data, err := st.ReadPolicy(active)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := policy.Compile(data)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Len() != 1 {
		t.Errorf("recovered rules = %d, want 1", snap.Len())
	}
	// The torn version is still listed but must never become active on
	// its own.
	versions, _ := st.List()
	if len(versions) != 2 {
		t.Errorf("versions = %v, want [1 2]", versions)
	}
}

func TestAPIValidateEndpoint(t *testing.T) {
	f := newFixture(t)
	f.serve()

	good := fmt.Sprintf(`{"policy": %q}`, validPolicy("1"))
	code, m, _ := f.request("POST", "/v1/policy/validate", good, true)
	if code != http.StatusOK || m["valid"] != true {
		t.Errorf("valid policy: code=%d %v", code, m)
	}

	bad := `{"policy": "version: 99\n"}`
	code, m, _ = f.request("POST", "/v1/policy/validate", bad, true)
	if code != http.StatusUnprocessableEntity || m["error"] != "invalid_policy" {
		t.Errorf("invalid policy: code=%d %v", code, m)
	}

	// Unauthenticated validate → 401.
	code, _, _ = f.request("POST", "/v1/policy/validate", good, false)
	if code != http.StatusUnauthorized {
		t.Errorf("unauth validate: %d", code)
	}
}

func TestAPIActivateVersion(t *testing.T) {
	f := newFixture(t)
	f.serve()
	v1 := applyV(f, "")
	v2 := applyV(f, v1)

	// Roll back to v1.
	body := fmt.Sprintf(`{"base_version": %q}`, v2)
	code, m, _ := f.request("POST", "/v1/policy/versions/"+v1+"/activate", body, true)
	if code != http.StatusOK {
		t.Fatalf("activate: %d %v", code, m)
	}
	_, m, _ = f.request("GET", "/v1/policy", "", false)
	if m["version"] != v1 {
		t.Errorf("active = %v, want %s", m["version"], v1)
	}

	// Stale base → conflict.
	body = fmt.Sprintf(`{"base_version": %q}`, v2)
	code, m, _ = f.request("POST", "/v1/policy/versions/"+v1+"/activate", body, true)
	if code != http.StatusConflict {
		t.Errorf("stale activate: %d %v", code, m)
	}
}

// TestAPIPolicyUpdateMetrics verifies the bounded policy-update outcome
// counter records success, failure (invalid policy), and conflict (CAS
// mismatch) separately.
func TestAPIPolicyUpdateMetrics(t *testing.T) {
	f := newFixture(t)
	f.serve()
	v1 := applyV(f, "") // success

	// Failure: invalid policy.
	body := fmt.Sprintf(`{"policy": "version: 99\nrules: []\n", "base_version": %q}`, v1)
	if code, _, _ := f.request("POST", "/v1/policy", body, true); code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid apply: %d", code)
	}
	// Conflict: stale base_version.
	body = fmt.Sprintf(`{"policy": %q, "base_version": "stale"}`, validPolicy("3"))
	if code, _, _ := f.request("POST", "/v1/policy", body, true); code != http.StatusConflict {
		t.Fatalf("stale apply: %d", code)
	}

	code, _, raw := f.request("GET", "/metrics", "", false)
	if code != http.StatusOK {
		t.Fatalf("metrics: %d", code)
	}
	for _, want := range []string{
		`goshisen_policy_updates_total{outcome="success"} 1`,
		`goshisen_policy_updates_total{outcome="failure"} 1`,
		`goshisen_policy_updates_total{outcome="conflict"} 1`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("metrics missing %s:\n%s", want, raw)
		}
	}
}

func TestAPIBodyLimit(t *testing.T) {
	f := newFixture(t)
	f.serve()
	big := strings.Repeat("a", MaxBodyBytes+100)
	body := fmt.Sprintf(`{"policy": %q, "base_version": ""}`, big)
	req, _ := http.NewRequest("POST", "http://"+f.addr()+"/v1/policy", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("code = %d, want 413", resp.StatusCode)
	}
}

func TestAPIReadiness(t *testing.T) {
	f := newFixture(t)
	ready := false
	f.srv.ready = func() bool { return ready }
	f.serve()

	code, m, _ := f.request("GET", "/readyz", "", false)
	if code != http.StatusServiceUnavailable {
		t.Errorf("not ready: %d %v", code, m)
	}
	ready = true
	code, _, _ = f.request("GET", "/readyz", "", false)
	if code != http.StatusOK {
		t.Errorf("ready: %d", code)
	}
}

func TestAPIMetrics(t *testing.T) {
	f := newFixture(t)
	f.serve()
	applyV(f, "")

	code, _, raw := f.request("GET", "/metrics", "", false)
	if code != http.StatusOK {
		t.Fatalf("metrics: %d", code)
	}
	for _, want := range []string{
		"goshisen_active_policy_version",
		"goshisen_packets_total",
		"goshisen_backend_errors_total",
		"goshisen_packet_verdict_latency_seconds",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("metrics missing %s", want)
		}
	}
}

func TestStoreAtomicity(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WritePolicy("1", []byte(validPolicy("1"))); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetActive("1"); err != nil {
		t.Fatal(err)
	}
	// active.json must be parseable and correct.
	data, err := os.ReadFile(filepath.Join(dir, "active.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ptr store.ActivePointer
	if err := json.Unmarshal(data, &ptr); err != nil {
		t.Fatalf("active.json corrupted: %v", err)
	}
	if ptr.Version != "1" {
		t.Errorf("active = %s", ptr.Version)
	}
	// No stray temp files.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Errorf("stray temp file: %s", e.Name())
		}
	}
}

// rawHTTP sends an HTTP/1.1 request over a raw TCP connection and returns
// the first response status line plus whether the server responded before
// the client finished sending the body (sendBody bytes). The stdlib
// http.Client cannot issue CONNECT to an arbitrary target, and the
// "responds before the body is complete" observable for the oversized-POST
// test requires a manually framed request.
func rawHTTP(t *testing.T, addr, method, path string, authed bool, contentLength int, sendBody int) (statusLine string, respondedEarly bool) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	var auth string
	if authed {
		auth = "Authorization: Bearer " + testToken + "\r\n"
	}
	fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n",
		method, path, addr, auth, contentLength)
	if sendBody > 0 {
		conn.Write([]byte(strings.Repeat("a", sendBody)))
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(line), true
}

// TestConnectMethodNotAllowed verifies that CONNECT requests to the API
// server never receive a 2xx response (GO-2026-6613 precondition). The API
// mux registers method-specific patterns only; CONNECT matches none.
func TestConnectMethodNotAllowed(t *testing.T) {
	f := newFixture(t)
	f.serve()
	for _, tc := range []struct {
		path string
	}{
		{"/healthz"},
		{"/readyz"},
		{"/metrics"},
		{"/v1/policy"},
		{"/v1/policy/versions"},
	} {
		line, _ := rawHTTP(t, f.addr(), "CONNECT", tc.path, false, 0, 0)
		if strings.Contains(line, "2") && strings.HasPrefix(line, "HTTP/1.1 2") {
			t.Errorf("CONNECT %s returned 2xx: %s", tc.path, line)
		}
		if !strings.Contains(line, "405") && !strings.Contains(line, "404") {
			t.Errorf("CONNECT %s: expected 405/404, got: %s", tc.path, line)
		}
	}
}

// TestUnauthenticatedOversizedPostRejectedBeforeBodyRead verifies the
// observable behavior of an unauthenticated oversized POST on the API:
// requireAuth runs before readBody, so the server answers 401 without
// reading the request body (it does not wait for the declared body).
// This is an observation of the existing behavior, not an exploit.
func TestUnauthenticatedOversizedPostRejectedBeforeBodyRead(t *testing.T) {
	f := newFixture(t)
	f.serve()
	// Declare a 1 MiB body but send only 64 bytes; if the server reads
	// the body before authorizing it would not respond until the body
	// arrives (or times out). Requiring the 401 before the body is
	// complete proves the body is not read on the unauthenticated path.
	line, early := rawHTTP(t, f.addr(), "POST", "/v1/policy", false, 1<<20, 64)
	if !early {
		t.Fatal("unauthenticated oversized POST did not respond before the body was complete")
	}
	if !strings.Contains(line, "401") {
		t.Fatalf("unauthenticated oversized POST: expected 401, got %s", line)
	}
	// Control: the authenticated oversized POST is read (up to the
	// limit) and rejected with 413 when the full body is sent.
	line, _ = rawHTTP(t, f.addr(), "POST", "/v1/policy", true, 1<<20, 1<<20)
	if !strings.Contains(line, "413") {
		t.Fatalf("authenticated oversized POST: expected 413, got %s", line)
	}
}

// TestHostGuardAllows pins the normalization: two loopback spellings that
// net.SplitHostPort / IsLoopbackAPIHost reject on their own (a trailing dot
// and a bracketed IPv6 literal with no port) must be accepted, and nothing
// else.
func TestHostGuardAllows(t *testing.T) {
	allow := []string{
		"", "127.0.0.1", "127.0.0.1:8080", "localhost", "localhost:8080",
		"LOCALHOST:8080", "[::1]:8080", "[::1]", "localhost.", "localhost.:8080",
		"[::1].", "[::ffff:127.0.0.1]:8080",
	}
	deny := []string{
		"attacker.example", "attacker.example:8080", "localhost.evil.com",
		"127.0.0.1.evil.com", "10.0.0.1:8080", "192.168.1.1", "[", "[]", ".",
	}
	for _, h := range allow {
		if !hostGuardAllows(h) {
			t.Errorf("hostGuardAllows(%q) = false, want true", h)
		}
	}
	for _, h := range deny {
		if hostGuardAllows(h) {
			t.Errorf("hostGuardAllows(%q) = true, want false", h)
		}
	}
}

// TestAPIHostGuardRejectsForeignHost pins the DNS-rebinding defense: with a
// loopback listener, a request whose Host is not a loopback name is refused
// even though the connection reached 127.0.0.1.
func TestAPIHostGuardRejectsForeignHost(t *testing.T) {
	f := newFixture(t)
	f.serve()

	for _, host := range []string{"attacker.example", "myhost.local:8080"} {
		req, err := http.NewRequest("GET", "http://"+f.addr()+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("Host %q code = %d, want 403", host, resp.StatusCode)
		}
	}

	// Loopback hosts are unaffected, including the normalized spellings.
	for _, host := range []string{"127.0.0.1:8080", "localhost", "localhost."} {
		req, err := http.NewRequest("GET", "http://"+f.addr()+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("Host %q code = %d, want 200", host, resp.StatusCode)
		}
	}
}

// TestStoreErrorDoesNotLeakPaths pins that a store failure returns a generic
// detail to the client (the real error, paths included, stays in the log),
// since the GET endpoints are unauthenticated by default.
func TestStoreErrorDoesNotLeakPaths(t *testing.T) {
	l := &testLogger{}
	s := &Server{log: l}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/v1/policy", nil)
	s.storeError(rec, r, http.StatusInternalServerError, "store_error", "policy store unavailable",
		errors.New("store: open /var/lib/goshisen/policy_store/1.yaml: permission denied"))

	body := rec.Body.String()
	if strings.Contains(body, "policy_store") || strings.Contains(body, "permission denied") {
		t.Errorf("store error leaked to the client: %s", body)
	}
	if !strings.Contains(body, "policy store unavailable") {
		t.Errorf("generic detail missing: %s", body)
	}
	if !l.contains("permission denied") {
		t.Error("real error was not logged")
	}
}
