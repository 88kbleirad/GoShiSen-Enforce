package api

import (
	"net"
	"net/http"
	"net/netip"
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
// The accounting key is the TCP peer address only (throttleKey). X-Forwarded-For
// is deliberately not trusted: it is client-controlled, and honouring it here
// would let an attacker mint a fresh "source" per request. The consequence is
// intended and documented: clients behind one proxy or NAT share a budget.
// IPv6 sources are grouped by their /64 prefix, because a routed /64 belongs to
// one client and per-address keys would hand that client 2^64 budgets.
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
	// attempt; a source quiet for this long is forgotten, also below the cap
	// (see the sweep in noteFailure).
	authStateIdle = time.Hour
	// authStateMax bounds the record map so many distinct sources cannot grow
	// it without limit. At the cap one record is evicted per new source, but
	// never an actively locked record while an unlocked one exists (see
	// prune): forgetting a lockout would let its source guess again.
	authStateMax = 1024
	// authSweepInterval is the minimum gap between idle sweeps. The idle
	// expiry is enforced amortised on the failure path — at most one scan per
	// interval — rather than by a goroutine or a timer.
	authSweepInterval = time.Minute
)

// authThrottle holds the per-source failed-attempt state. The zero value is
// ready to use.
type authThrottle struct {
	mu    sync.Mutex
	state map[string]*authSource
	// lastSweep is when the idle sweep last ran (see noteFailure).
	lastSweep time.Time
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

// throttleKey returns the accounting key for a request's peer address. The port
// is never part of the key: a client that reconnects from a new port must not
// be handed a fresh budget.
func throttleKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		// Not a host:port form. Keep the raw text as the key, which is what the
		// address-only fallback has always done: a malformed address still gets
		// a stable budget of its own.
		return r.RemoteAddr
	}
	return throttleKeyHost(host)
}

// throttleKeyHost normalises one peer host into its accounting key:
//
//   - IPv4: the address unchanged.
//   - IPv6: grouped by its /64 prefix, so one routed /64 is one budget.
//   - IPv4-mapped IPv6 (::ffff:a.b.c.d): the plain IPv4 address, so a client
//     that appears in either form counts once.
//   - A zone identifier (%eth0) is dropped: local interface detail, not part
//     of the source.
//
// A host that does not parse keys as itself, unchanged.
func throttleKeyHost(host string) string {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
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
	if t.lastSweep.IsZero() || now.Sub(t.lastSweep) >= authSweepInterval {
		t.sweep(now)
		t.lastSweep = now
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

// noteSuccess forgets a source's failure history — the failure count, the
// window and the lockout streak — so an operator who corrects a typo is not
// penalised later. It is only reached for a source that is not locked (a
// locked source is answered 429 before the token is compared), so a valid
// token can never lift an active lockout; that one waits out its deadline.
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

// sweep drops records idle for authStateIdle. It runs on the failure path, at
// most once per authSweepInterval (see noteFailure), so the expiry holds below
// the cap too and costs one scan per interval rather than a goroutine or a
// timer. A running lockout is never cut short by it: a lock is at most
// authLockoutMax (30 min) while a record is idle only after authStateIdle
// (1 h), so an entry whose lockout is still active is never idle-expired. The
// caller holds t.mu.
func (t *authThrottle) sweep(now time.Time) {
	for source, entry := range t.state {
		if now.Sub(entry.lastSeen) >= authStateIdle {
			delete(t.state, source)
		}
	}
}

// prune keeps the record map bounded: while it is at authStateMax it evicts one
// record per call, and the caller inserts right after, so the map settles at
// the cap. Eviction never drops a lockout while it can drop something else —
// forgetting a locked source would let it guess again (fail-open) — so a flood
// of distinct unlocked sources cannot clear a victim's lockout. evictOne picks
// the victim. The caller holds t.mu.
func (t *authThrottle) prune(now time.Time) {
	for len(t.state) >= authStateMax {
		t.evictOne(now)
	}
}

// evictOne removes one record, preferring, in order:
//
//  1. a record idle for authStateIdle,
//  2. the least recently updated unlocked record,
//  3. only when every record is locked, the one whose lock expires soonest —
//     the least harmful lockout to forget.
//
// The candidates carry explicit found flags: "" is a legal key (a RemoteAddr
// with no host:port form keys as its raw text), so it cannot double as "no
// candidate yet".
//
// The caller holds t.mu.
func (t *authThrottle) evictOne(now time.Time) {
	var (
		idleSource   string
		idleSeen     time.Time
		haveIdle     bool
		unlockedSrc  string
		unlockedSeen time.Time
		haveUnlocked bool
		lockedSrc    string
		lockedUntil  time.Time
		haveLocked   bool
	)
	for source, entry := range t.state {
		switch locked := entry.lockedUntil.After(now); {
		case !locked && now.Sub(entry.lastSeen) >= authStateIdle:
			if !haveIdle || entry.lastSeen.Before(idleSeen) {
				idleSource, idleSeen, haveIdle = source, entry.lastSeen, true
			}
		case !locked:
			if !haveUnlocked || entry.lastSeen.Before(unlockedSeen) {
				unlockedSrc, unlockedSeen, haveUnlocked = source, entry.lastSeen, true
			}
		default:
			if !haveLocked || entry.lockedUntil.Before(lockedUntil) {
				lockedSrc, lockedUntil, haveLocked = source, entry.lockedUntil, true
			}
		}
	}
	switch {
	case haveIdle:
		delete(t.state, idleSource)
	case haveUnlocked:
		delete(t.state, unlockedSrc)
	default:
		delete(t.state, lockedSrc)
	}
}
