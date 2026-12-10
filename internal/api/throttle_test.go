package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/metrics"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/store"
)

// Sources for the throttle tests: the key is the peer IP only — the port is
// stripped and never part of it (throttleKey, and TestThrottleKey pins that) —
// so these three are three budgets because their addresses differ, not because
// their ports do.
const (
	lockedSource  = "203.0.113.10:41000"
	otherSource   = "203.0.113.11:41001"
	blockedSource = "203.0.113.12:41002"
)

// authRequest drives the server's handler directly so a test can choose the
// client address (the throttle's accounting key) without a real listener.
// These servers never call Serve, so loopbackBound is false — the state
// throttling is scoped to (see throttleApplies), i.e. the exposed-listener
// path, exercised without binding a non-loopback address.
func authRequest(t *testing.T, s *Server, method, path, body, token, source string) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = source
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(rec, req)
	return rec
}

// authFailures sends n bad-token requests from source and requires each to be
// refused with 401 (i.e. still inside the failure budget, not locked out).
func authFailures(t *testing.T, s *Server, method, path, source string, n int) {
	t.Helper()
	for i := 1; i <= n; i++ {
		if rec := authRequest(t, s, method, path, "{}", "wrong", source); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d from %s: code = %d (%s), want 401", i, source, rec.Code, rec.Body.String())
		}
	}
}

func wantThrottled(t *testing.T, rec *httptest.ResponseRecorder, wantRetryAfter time.Duration) {
	t.Helper()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("code = %d (%s), want 429", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "rate_limited") {
		t.Errorf("body = %s, want the rate_limited error", rec.Body.String())
	}
	got := rec.Header().Get("Retry-After")
	want := strconv.Itoa(int((wantRetryAfter + time.Second - 1) / time.Second))
	if got != want {
		t.Errorf("Retry-After = %q, want %q", got, want)
	}
}

// TestAPIAuthThrottleLocksOutOneSource pins F-01: repeated bad tokens from one
// source start a lockout (429 + Retry-After) after authFailureLimit failures,
// while the valid token from another source keeps working — the budget is per
// source, not global.
func TestAPIAuthThrottleLocksOutOneSource(t *testing.T) {
	f := newFixture(t)

	authFailures(t, f.srv, "POST", "/v1/policy", lockedSource, authFailureLimit)

	wantThrottled(t, authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", lockedSource), authLockoutBase)

	// Another source is unaffected: its valid token still applies a policy.
	body := fmt.Sprintf(`{"policy": %q, "base_version": ""}`, validPolicy("1"))
	if rec := authRequest(t, f.srv, "POST", "/v1/policy", body, testToken, otherSource); rec.Code != http.StatusCreated {
		t.Fatalf("valid token from another source: code = %d (%s), want 201", rec.Code, rec.Body.String())
	}

	// The 429 is decided before the token is compared, so even the correct
	// token from the locked source waits: a lucky guess gains no signal.
	if rec := authRequest(t, f.srv, "POST", "/v1/policy", body, testToken, lockedSource); rec.Code != http.StatusTooManyRequests {
		t.Errorf("valid token from the locked source: code = %d, want 429", rec.Code)
	}
}

// TestAPIAuthThrottleNotAppliedOnLoopback pins the scope: a loopback-bound
// listener is not throttled, so one local process cannot lock every other
// local client out of the API (they all share the loopback source address).
func TestAPIAuthThrottleNotAppliedOnLoopback(t *testing.T) {
	f := newFixture(t)
	f.serve() // binds 127.0.0.1: loopbackBound is set before requests are served

	for i := 1; i <= authFailureLimit+2; i++ {
		code, _, _ := f.request("POST", "/v1/policy", "{}", false)
		if code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: code = %d, want 401 (a loopback listener is not throttled)", i, code)
		}
	}
}

// TestAPIAuthThrottleAuditedOnce pins that the lockout is audited when it
// starts and that throttled requests do not each write a line: a guessing
// client must not be able to flood the log.
func TestAPIAuthThrottleAuditedOnce(t *testing.T) {
	f := newFixture(t)

	authFailures(t, f.srv, "POST", "/v1/policy", lockedSource, authFailureLimit)
	for range 10 {
		wantThrottled(t, authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", lockedSource), authLockoutBase)
	}

	if !f.log.contains("throttled") {
		t.Error("no throttled audit line")
	}
	if got := strings.Count(strings.Join(f.log.lines, "\n"), "throttled"); got != 1 {
		t.Errorf("throttled audit lines = %d, want 1 (one per lockout, not per request)", got)
	}
	if f.log.contains("wrong") {
		t.Error("audit log leaked the presented token")
	}
}

// TestAPIAuthThrottleLockoutExpiryAndDoubling pins the time behaviour: the
// lockout lifts when it expires, and the next lockout doubles — a source that
// keeps guessing pays more each round.
func TestAPIAuthThrottleLockoutExpiryAndDoubling(t *testing.T) {
	f := newFixture(t)
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f.srv.throttle.now = func() time.Time { return current }

	authFailures(t, f.srv, "POST", "/v1/policy", lockedSource, authFailureLimit)
	wantThrottled(t, authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", lockedSource), authLockoutBase)

	// One second short of expiry is still locked.
	current = current.Add(authLockoutBase - time.Second)
	wantThrottled(t, authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", lockedSource), time.Second)

	// Past expiry the attempt is a plain 401 again; five of them start a
	// doubled lockout.
	current = current.Add(2 * time.Second)
	authFailures(t, f.srv, "POST", "/v1/policy", lockedSource, authFailureLimit)
	wantThrottled(t, authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", lockedSource), authLockout(1))
}

// TestAPIAuthThrottleWindowResets pins that failures spread further apart than
// authFailureWindow do not accumulate into a lockout.
func TestAPIAuthThrottleWindowResets(t *testing.T) {
	f := newFixture(t)
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f.srv.throttle.now = func() time.Time { return current }

	authFailures(t, f.srv, "POST", "/v1/policy", lockedSource, authFailureLimit-1)
	current = current.Add(authFailureWindow)
	authFailures(t, f.srv, "POST", "/v1/policy", lockedSource, authFailureLimit-1)

	// The fifth failure of the *new* window starts the lockout; the request
	// after it is throttled.
	if rec := authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", lockedSource); rec.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401: the failures are in a fresh window", rec.Code)
	}
	wantThrottled(t, authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", lockedSource), authLockoutBase)
}

// TestAPIAuthThrottleSuccessClearsHistory pins that a valid token forgets the
// source's failures, so an operator who mistypes the token is not one attempt
// away from a lockout afterwards.
func TestAPIAuthThrottleSuccessClearsHistory(t *testing.T) {
	f := newFixture(t)

	authFailures(t, f.srv, "POST", "/v1/policy", lockedSource, authFailureLimit-1)
	body := fmt.Sprintf(`{"policy": %q, "base_version": ""}`, validPolicy("1"))
	if rec := authRequest(t, f.srv, "POST", "/v1/policy", body, testToken, lockedSource); rec.Code != http.StatusCreated {
		t.Fatalf("valid token: code = %d (%s), want 201", rec.Code, rec.Body.String())
	}

	authFailures(t, f.srv, "POST", "/v1/policy", lockedSource, authFailureLimit-1)
	if rec := authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", lockedSource); rec.Code != http.StatusUnauthorized {
		t.Errorf("code = %d, want 401: a success must clear the failure count", rec.Code)
	}
}

// TestAPIAuthThrottleAppliesToReads pins the read-path half of F-01: the D1
// opt-ins route reads through requireAuth, so they are throttled too, while
// /healthz (never authenticated) stays untouched.
func TestAPIAuthThrottleAppliesToReads(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WritePolicy("1", []byte("version: 1\ndefault_action: DROP\nrules: []\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetActive("1"); err != nil {
		t.Fatal(err)
	}
	l := &testLogger{}
	srv, err := New(Options{
		Host:                 "127.0.0.1",
		Port:                 0,
		Token:                testToken,
		Store:                st,
		King:                 policy.NewKing(),
		Metrics:              metrics.New(),
		Log:                  l,
		RequireTokenForReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	authFailures(t, srv, "GET", "/v1/policy", blockedSource, authFailureLimit)
	wantThrottled(t, authRequest(t, srv, "GET", "/v1/policy", "", "wrong", blockedSource), authLockoutBase)

	if rec := authRequest(t, srv, "GET", "/v1/policy", "", testToken, otherSource); rec.Code != http.StatusOK {
		t.Errorf("valid token from another source: code = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	// /healthz never authenticates, so it is never throttled.
	if rec := authRequest(t, srv, "GET", "/healthz", "", "", blockedSource); rec.Code != http.StatusOK {
		t.Errorf("healthz from a locked source: code = %d, want 200", rec.Code)
	}
}

// TestAuthLockoutBounded pins the lockout schedule: monotonic, starting at
// authLockoutBase and capped at authLockoutMax.
func TestAuthLockoutBounded(t *testing.T) {
	if got := authLockout(0); got != authLockoutBase {
		t.Errorf("authLockout(0) = %v, want %v", got, authLockoutBase)
	}
	previous := time.Duration(0)
	for i := range 64 {
		got := authLockout(i)
		if got < previous {
			t.Fatalf("authLockout(%d) = %v shrank from %v", i, got, previous)
		}
		if got > authLockoutMax {
			t.Fatalf("authLockout(%d) = %v exceeds the cap %v", i, got, authLockoutMax)
		}
		previous = got
	}
	if got := authLockout(64); got != authLockoutMax {
		t.Errorf("authLockout(64) = %v, want the cap %v", got, authLockoutMax)
	}
}

// TestAuthThrottleStateBounded pins that many distinct sources cannot grow the
// record map without limit.
func TestAuthThrottleStateBounded(t *testing.T) {
	var th authThrottle
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	th.now = func() time.Time { return current }

	for i := range authStateMax + 50 {
		th.noteFailure(fmt.Sprintf("198.51.100.%d:%d", i%256, i))
		current = current.Add(time.Millisecond)
	}
	th.mu.Lock()
	n := len(th.state)
	th.mu.Unlock()
	if n > authStateMax {
		t.Errorf("throttle holds %d sources, want at most %d", n, authStateMax)
	}
}

// TestThrottleKey pins the key normalisation: IPv4 unchanged, IPv6 grouped by
// /64, IPv4-mapped IPv6 folded onto its IPv4 address, zone identifiers dropped,
// and the raw-text fallback for a RemoteAddr with no host:port form.
func TestThrottleKey(t *testing.T) {
	for _, tc := range []struct{ remote, want string }{
		{"203.0.113.10:41000", "203.0.113.10"},
		// Same address, another port: still one key.
		{"203.0.113.10:55555", "203.0.113.10"},
		{"[2001:db8:aaaa:bbbb::1]:41000", "2001:db8:aaaa:bbbb::/64"},
		{"[2001:db8:aaaa:bbbb::99]:41001", "2001:db8:aaaa:bbbb::/64"},
		{"[2001:db8:aaaa:cccc::1]:41000", "2001:db8:aaaa:cccc::/64"},
		{"[::ffff:203.0.113.77]:41002", "203.0.113.77"},
		{"[fe80::1%eth0]:41000", "fe80::/64"},
		{"[::1]:41000", "::/64"},
		// No host:port form: the raw text is the key, as it always was.
		{"1.2.3.4", "1.2.3.4"},
		{"not-an-address", "not-an-address"},
		{"", ""},
	} {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = tc.remote
		if got := throttleKey(req); got != tc.want {
			t.Errorf("throttleKey(%q) = %q, want %q", tc.remote, got, tc.want)
		}
	}
}

// TestAPIAuthThrottleKeysOnIPNotPort pins that a reconnect from a new port is
// still the same source: the port must not hand out a fresh budget.
func TestAPIAuthThrottleKeysOnIPNotPort(t *testing.T) {
	f := newFixture(t)

	authFailures(t, f.srv, "POST", "/v1/policy", "203.0.113.20:41000", authFailureLimit)
	wantThrottled(t, authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", "203.0.113.20:55555"), authLockoutBase)
}

// TestAPIAuthThrottleMalformedRemoteAddr pins the fallback: an address with no
// host:port form keys as its raw text and still gets a working budget.
func TestAPIAuthThrottleMalformedRemoteAddr(t *testing.T) {
	f := newFixture(t)

	authFailures(t, f.srv, "POST", "/v1/policy", "not-an-address", authFailureLimit)
	wantThrottled(t, authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", "not-an-address"), authLockoutBase)
}

// TestAPIAuthThrottleV6Slash64Grouping pins the IPv6 half of the key: two
// addresses in one /64 share one budget, and another /64 has its own.
func TestAPIAuthThrottleV6Slash64Grouping(t *testing.T) {
	f := newFixture(t)

	a := "[2001:db8:aaaa:bbbb::1]:41000"
	b := "[2001:db8:aaaa:bbbb::99]:41001"
	other := "[2001:db8:aaaa:cccc::1]:41002"

	authFailures(t, f.srv, "POST", "/v1/policy", a, authFailureLimit)
	wantThrottled(t, authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", b), authLockoutBase)
	if rec := authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", other); rec.Code != http.StatusUnauthorized {
		t.Errorf("source in another /64: code = %d (%s), want 401", rec.Code, rec.Body.String())
	}
}

// TestAPIAuthThrottleMappedV4SharesBudget pins the IPv4-mapped folding: a
// client seen as ::ffff:a.b.c.d and as a.b.c.d is one source.
func TestAPIAuthThrottleMappedV4SharesBudget(t *testing.T) {
	f := newFixture(t)

	authFailures(t, f.srv, "POST", "/v1/policy", "203.0.113.77:41000", authFailureLimit)
	wantThrottled(t, authRequest(t, f.srv, "POST", "/v1/policy", "{}", "wrong", "[::ffff:203.0.113.77]:41001"), authLockoutBase)
}

// TestAuthThrottleCapKeepsLockedVictim pins the eviction rule: at the cap, a
// flood of distinct unlocked sources must never evict an active lockout —
// forgetting it would let that source guess again.
func TestAuthThrottleCapKeepsLockedVictim(t *testing.T) {
	var th authThrottle
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	th.now = func() time.Time { return now }

	victim := "203.0.113.10"
	for range authFailureLimit {
		th.noteFailure(victim)
	}
	if _, locked := th.locked(victim); !locked {
		t.Fatal("victim not locked after the failure budget")
	}

	for i := range authStateMax + 50 {
		th.noteFailure(fmt.Sprintf("198.51.100.%d:%d", i%256, i))
		now = now.Add(time.Millisecond)
	}

	if _, locked := th.locked(victim); !locked {
		t.Error("the flood evicted the locked victim")
	}
	th.mu.Lock()
	n := len(th.state)
	_, present := th.state[victim]
	th.mu.Unlock()
	if !present {
		t.Error("the locked victim's record was removed")
	}
	if n > authStateMax {
		t.Errorf("throttle holds %d sources, want at most %d", n, authStateMax)
	}
}

// TestAuthThrottleAllLockedEvictsSoonest pins the last-resort rule: when every
// record is locked there is nothing safe to drop, so the lock that expires
// soonest — the one forgotten for the shortest time — is evicted.
func TestAuthThrottleAllLockedEvictsSoonest(t *testing.T) {
	var th authThrottle
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	th.now = func() time.Time { return now }
	lock := func(source string) {
		for range authFailureLimit {
			th.noteFailure(source)
		}
	}

	soonest := "203.0.113.1"
	lock(soonest) // locked first, so its lock expires first

	for i := range authStateMax {
		now = now.Add(time.Millisecond)
		lock(fmt.Sprintf("198.51.100.%d:%d", i%256, i))
	}

	th.mu.Lock()
	defer th.mu.Unlock()
	if _, present := th.state[soonest]; present {
		t.Error("the soonest-expiring lock was not the record evicted")
	}
	if len(th.state) != authStateMax {
		t.Errorf("map = %d, want %d", len(th.state), authStateMax)
	}
	for source, entry := range th.state {
		if !entry.lockedUntil.After(now) {
			t.Fatalf("%s survived unlocked while every record was locked", source)
		}
	}
}

// TestAuthThrottleEvictsUnlockedEmptyKey pins that the empty key — a legal
// key, since a RemoteAddr with no host:port form keys as its raw text — is a
// candidate like any other: with it idle the eviction must still prefer it
// over an actively locked record, which an empty-string "no candidate" sentinel
// would get wrong.
func TestAuthThrottleEvictsUnlockedEmptyKey(t *testing.T) {
	var th authThrottle
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	th.now = func() time.Time { return now }
	lock := func(source string) {
		for range authFailureLimit {
			th.noteFailure(source)
		}
	}

	spare := ""
	th.noteFailure(spare) // one failure: unlocked, inside its window

	for i := range authStateMax {
		now = now.Add(time.Millisecond)
		lock(fmt.Sprintf("198.51.100.%d:%d", i%256, i))
	}

	th.mu.Lock()
	_, present := th.state[spare]
	n := len(th.state)
	th.mu.Unlock()
	if present {
		t.Error("the unlocked empty-key record was kept while a locked record was evicted")
	}
	if n > authStateMax {
		t.Errorf("throttle holds %d sources, want at most %d", n, authStateMax)
	}
}

// TestAuthThrottleIdleExpiryBelowCap pins that the 1 h idle expiry also fires
// below the cap, on the amortised sweep.
func TestAuthThrottleIdleExpiryBelowCap(t *testing.T) {
	var th authThrottle
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	th.now = func() time.Time { return now }

	th.noteFailure("203.0.113.10")
	now = now.Add(2 * time.Hour)
	th.noteFailure("203.0.113.11")

	th.mu.Lock()
	n := len(th.state)
	_, stale := th.state["203.0.113.10"]
	th.mu.Unlock()
	if stale {
		t.Errorf("stale record survived below the cap (map = %d)", n)
	}
	if n != 1 {
		t.Errorf("map = %d, want the one live record", n)
	}
}
