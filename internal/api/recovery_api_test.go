package api

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/metrics"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/store"
)

// Recovery-aware API behaviour (docs/design/policy-recovery.md): GET
// /v1/policy must report the live enforcement policy and never present an
// unusable stored file as active; the mutation endpoints accept the
// explicit-recovery base_version "" and archive the unusable pointer first.

type recoveryHooks struct {
	mu          sync.Mutex
	state       RecoveryState
	live        string
	preserveErr error
	archives    int
	published   []string
}

// setLive mirrors the daemon adopting a stored version as the live policy.
func (h *recoveryHooks) setLive(v string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.live = v
}

func (h *recoveryHooks) liveVersion() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.live
}

func (h *recoveryHooks) recoveryState() RecoveryState {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state
}

func (h *recoveryHooks) preserve() (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.preserveErr != nil {
		return "", h.preserveErr
	}
	h.archives++
	return "active.json.corrupt-20261210t130405z", nil
}

func (h *recoveryHooks) publishedVersion(v string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.published = append(h.published, v)
	// The daemon clears recovery and adopts the published version live.
	h.state = RecoveryState{}
	h.live = v
}

func (h *recoveryHooks) counts() (archives int, published []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.archives, append([]string(nil), h.published...)
}

// newHookedFixture builds an API fixture whose recovery callbacks are the
// supplied hooks, serving a store at a temporary directory.
func newHookedFixture(t *testing.T, h *recoveryHooks) (*fixture, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	king := policy.NewKing()
	l := &testLogger{}
	srv, err := New(Options{
		Host:             "127.0.0.1",
		Port:             0,
		Token:            testToken,
		Store:            st,
		King:             king,
		Metrics:          metrics.New(),
		Log:              l,
		RecoveryState:    h.recoveryState,
		PreserveRecovery: h.preserve,
		PolicyPublished:  h.publishedVersion,
		LiveVersion:      h.liveVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: st, king: king, srv: srv, log: l}
	f.serve()
	return f, dir
}

// TestAPIGetPolicyReportsRecoveryNotTheUnusableFile pins the honesty
// requirement: during deny-first recovery the endpoint reports the live
// in-memory policy and never echoes the unusable stored bytes as active.
func TestAPIGetPolicyReportsRecoveryNotTheUnusableFile(t *testing.T) {
	h := &recoveryHooks{state: RecoveryState{
		Failed: true, Kind: "invalid", UnusableVersion: "1",
		Detail: "policy: parse: yaml: line 2",
	}}
	f, dir := newHookedFixture(t, h)
	// The store holds a policy whose bytes are unusable, and the live policy
	// is the deny-all recovery policy (as the daemon installs it).
	corrupt := "SECRET-CORRUPT-BYTES version: 1\nrules: [ {\n"
	if err := os.WriteFile(filepath.Join(dir, "1.yaml"), []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "active.json"), []byte(`{"version":"1","filename":"1.yaml"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := policy.Compile([]byte("version: 1\ndefault_action: DROP\nrules: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	f.king.Replace(snap)

	code, m, raw := f.request("GET", "/v1/policy", "", false)
	if code != 200 {
		t.Fatalf("GET policy during recovery = %d, want 200: %s", code, raw)
	}
	if m["version"] != nil {
		t.Errorf("version = %v, want null during recovery", m["version"])
	}
	if m["policy"] != nil {
		t.Errorf("policy = %v, want null during recovery", m["policy"])
	}
	if m["rules"].(float64) != 0 || m["default_action"] != "DROP" {
		t.Errorf("live policy = rules %v / %v, want 0 / DROP", m["rules"], m["default_action"])
	}
	rec, _ := m["recovery"].(map[string]any)
	if rec["failed"] != true || rec["kind"] != "invalid" || rec["unusable_version"] != "1" {
		t.Errorf("recovery = %v, want failed/invalid/1", m["recovery"])
	}
	if strings.Contains(raw, "SECRET-CORRUPT-BYTES") {
		t.Error("the response leaked the unusable stored bytes as if they were the active policy")
	}
}

// TestAPIGetPolicyReportsTheLiveStoredPolicy pins the healthy shape, plus
// the explicit recovery:false that lets a client distinguish the two.
func TestAPIGetPolicyReportsTheLiveStoredPolicy(t *testing.T) {
	h := &recoveryHooks{}
	f, _ := newHookedFixture(t, h)
	if err := f.store.WritePolicy("1", []byte(validPolicy("1"))); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.SetActive("1"); err != nil {
		t.Fatal(err)
	}
	snap, err := policy.Compile([]byte(validPolicy("1")))
	if err != nil {
		t.Fatal(err)
	}
	f.king.Replace(snap)
	h.setLive("1")

	code, m, raw := f.request("GET", "/v1/policy", "", false)
	if code != 200 {
		t.Fatalf("GET policy = %d: %s", code, raw)
	}
	if m["version"] != "1" || !strings.Contains(m["policy"].(string), "version: 1") {
		t.Errorf("version/policy = %v/%v, want the stored version 1", m["version"], m["policy"])
	}
	rec, _ := m["recovery"].(map[string]any)
	if rec["failed"] != false {
		t.Errorf("recovery = %v, want failed:false", m["recovery"])
	}
}

// TestAPIGetPolicyEmptyStoreIsNoActivePolicy pins first-boot semantics: an
// empty store has no durable policy to report.
func TestAPIGetPolicyEmptyStoreIsNoActivePolicy(t *testing.T) {
	h := &recoveryHooks{}
	f, _ := newHookedFixture(t, h)
	code, m, _ := f.request("GET", "/v1/policy", "", false)
	if code != 404 || m["error"] != "no_active_policy" {
		t.Fatalf("GET policy on an empty store = %d %v, want 404 no_active_policy", code, m)
	}
}

// TestAPIApplyDuringRecoveryRequiresEmptyBaseVersion pins the explicit
// recovery flow: only base_version "" is accepted while the store is
// unusable, the unusable pointer is archived first, and success is reported
// to the daemon (which ends recovery).
func TestAPIApplyDuringRecoveryRequiresEmptyBaseVersion(t *testing.T) {
	h := &recoveryHooks{state: RecoveryState{Failed: true, Kind: "pointer"}}
	f, _ := newHookedFixture(t, h)

	// A stale base version cannot match: there is no active version.
	body := `{"policy": "version: 1\ndefault_action: DROP\nrules: []\n", "base_version": "1"}`
	code, m, _ := f.request("POST", "/v1/policy", body, true)
	if code != 409 || m["error"] != "version_conflict" {
		t.Fatalf("apply during recovery with base 1 = %d %v, want 409 version_conflict", code, m)
	}

	// The explicit recovery publish succeeds and reports the new version.
	body = `{"policy": "version: 1\ndefault_action: DROP\nrules: []\n", "base_version": ""}`
	code, m, raw := f.request("POST", "/v1/policy", body, true)
	if code != 201 {
		t.Fatalf("explicit recovery apply = %d, want 201: %s", code, raw)
	}
	archives, published := h.counts()
	if archives != 1 {
		t.Errorf("preserve callback ran %d time(s), want 1 (evidence archived before replacing)", archives)
	}
	if len(published) != 1 || published[0] != m["applied"] {
		t.Errorf("published callback = %v, want the applied version %v", published, m["applied"])
	}
	if active, err := f.store.Active(); err != nil || active != m["applied"] {
		t.Errorf("store active = %q, %v; want %v", active, err, m["applied"])
	}
	// Recovery has ended: the endpoint now reports the published policy.
	code, m2, _ := f.request("GET", "/v1/policy", "", false)
	if code != 200 || m2["version"] != m["applied"] {
		t.Errorf("GET after recovery = %d %v, want version %v", code, m2, m["applied"])
	}
}

// TestAPIApplyKeepsDenyAllWhenEvidenceCannotBePreserved pins the failure
// path: if the unusable pointer cannot be archived, nothing is published and
// the denial policy stays in force.
func TestAPIApplyKeepsDenyAllWhenEvidenceCannotBePreserved(t *testing.T) {
	h := &recoveryHooks{
		state:       RecoveryState{Failed: true, Kind: "pointer"},
		preserveErr: os.ErrPermission,
	}
	f, _ := newHookedFixture(t, h)
	body := `{"policy": "version: 1\ndefault_action: DROP\nrules: []\n", "base_version": ""}`
	code, m, _ := f.request("POST", "/v1/policy", body, true)
	if code != 500 || m["error"] != "store_error" {
		t.Fatalf("apply with a failing archive = %d %v, want 500 store_error", code, m)
	}
	if active, err := f.store.Active(); err != nil || active != "" {
		t.Errorf("store changed despite the failed archive: %q, %v", active, err)
	}
	if _, published := h.counts(); len(published) != 0 {
		t.Errorf("published callback ran despite the failed archive: %v", published)
	}
}

// TestAPIActivateDuringRecovery pins the rollback path during recovery: an
// already-stored version can end recovery with base_version "".
func TestAPIActivateDuringRecovery(t *testing.T) {
	h := &recoveryHooks{state: RecoveryState{Failed: true, Kind: "read"}}
	f, _ := newHookedFixture(t, h)
	if err := f.store.WritePolicy("2", []byte(validPolicy("2"))); err != nil {
		t.Fatal(err)
	}

	code, m, _ := f.request("POST", "/v1/policy/versions/2/activate", `{"base_version":"9"}`, true)
	if code != 409 {
		t.Fatalf("activate during recovery with base 9 = %d %v, want 409", code, m)
	}
	code, m, raw := f.request("POST", "/v1/policy/versions/2/activate", `{"base_version":""}`, true)
	if code != 200 {
		t.Fatalf("activate during recovery = %d, want 200: %s", code, raw)
	}
	if m["active"] != "2" {
		t.Errorf("active = %v, want 2", m["active"])
	}
	archives, published := h.counts()
	if archives != 1 || len(published) != 1 || published[0] != "2" {
		t.Errorf("archives=%d published=%v, want 1 and [2]", archives, published)
	}
	if active, err := f.store.Active(); err != nil || active != "2" {
		t.Errorf("store active = %q, %v; want 2", active, err)
	}
}
