package api

import (
	"sync"
	"time"
)

// Failed-auth throttling (F-01). authorized() compares the bearer token in
// constant time, so an attempt leaks nothing about the token, but without a
// cost per attempt a source that can reach the listener — a local process, or
// any host when allow_non_loopback_api_host is set — can guess forever. This
// limiter charges each failing source: authFailureLimit failures inside
// authFailureWindow start a lockout that answers 429 until it expires.
//
// The accounting key is the TCP peer address only (remoteIP). X-Forwarded-For
// is deliberately not trusted: it is client-controlled, and honouring it here
// would let an attacker mint a fresh "source" per request. The consequence is
// intended and documented: clients behind one proxy or NAT share a budget.
const (
	// authFailureLimit is the number of failed bearer-token attempts from one
	// source, inside authFailureWindow, that starts a lockout.
	authFailureLimit = 5
	// authFailureWindow is the span those failures count in. A quiet gap this
	// long starts a fresh count.
	authFailureWindow = time.Minute
	// authLockoutBase is the first lockout. It doubles per consecutive
	// lockout (a success clears the streak) up to authLockoutMax.
	authLockoutBase = 30 * time.Second
	// authLockoutMax caps the doubling.
	authLockoutMax = 30 * time.Minute
	// authStateIdle is how long a source's record is kept after its last
	// attempt; a source quiet for this long is forgotten.
	authStateIdle = time.Hour
	// authStateMax bounds the record map so many distinct sources cannot grow
	// it without limit. At the cap the least recently seen source is dropped:
	// per-source state is best effort under a flood of distinct sources.
	authStateMax = 1024
)

// authThrottle holds the per-source failed-attempt state. The zero value is
// ready to use.
type authThrottle struct {
	mu    sync.Mutex
	state map[string]*authSource
	// now is a test seam; nil means time.Now.
	now func() time.Time
}

// authSource is one source's failed-attempt history.
type authSource struct {
	failures    int       // failures inside the current window
	windowStart time.Time // when the current window opened
	lockouts    int       // consecutive lockouts; cleared by a success
	lockedUntil time.Time
	lastSeen    time.Time
}

func (t *authThrottle) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

// locked reports whether source is inside a lockout, and for how much longer.
func (t *authThrottle) locked(source string) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.state[source]
	if entry == nil {
		return 0, false
	}
	now := t.clock()
	if entry.lockedUntil.IsZero() || !now.Before(entry.lockedUntil) {
		return 0, false
	}
	return entry.lockedUntil.Sub(now), true
}

// noteFailure records one failed attempt from source. It reports whether that
// failure started a lockout, and for how long, so the caller can audit it once
// instead of once per throttled request.
func (t *authThrottle) noteFailure(source string) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.clock()
	if t.state == nil {
		t.state = make(map[string]*authSource)
	}
	entry := t.state[source]
	if entry == nil {
		t.prune(now) // before inserting, so the map stays bounded
		entry = &authSource{}
		t.state[source] = entry
	}
	entry.lastSeen = now
	if entry.windowStart.IsZero() || now.Sub(entry.windowStart) >= authFailureWindow {
		entry.failures = 0
		entry.windowStart = now
	}
	entry.failures++
	if entry.failures < authFailureLimit {
		return 0, false
	}
	lockout := authLockout(entry.lockouts)
	entry.lockouts++
	entry.lockedUntil = now.Add(lockout)
	entry.failures = 0
	entry.windowStart = time.Time{}
	return lockout, true
}

// noteSuccess forgets a source's history: a valid token clears the lockout
// streak, so an operator who corrects a typo is not penalised later.
func (t *authThrottle) noteSuccess(source string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.state, source)
}

// authLockout returns the lockout after the given number of consecutive
// lockouts: authLockoutBase doubling, capped at authLockoutMax.
func authLockout(consecutive int) time.Duration {
	lockout := authLockoutBase
	for i := 0; i < consecutive && lockout < authLockoutMax; i++ {
		lockout *= 2
	}
	if lockout > authLockoutMax {
		lockout = authLockoutMax
	}
	return lockout
}

// prune keeps the record map bounded: it drops records idle for authStateIdle,
// then, if the map is still at the cap, the least recently seen record. The
// caller holds t.mu.
func (t *authThrottle) prune(now time.Time) {
	if len(t.state) < authStateMax {
		return
	}
	for source, entry := range t.state {
		if now.Sub(entry.lastSeen) >= authStateIdle {
			delete(t.state, source)
		}
	}
	for len(t.state) >= authStateMax {
		var oldestSource string
		var oldest time.Time
		for source, entry := range t.state {
			if oldestSource == "" || entry.lastSeen.Before(oldest) {
				oldestSource, oldest = source, entry.lastSeen
			}
		}
		delete(t.state, oldestSource)
	}
}
