package app

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/api"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/config"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
)

const wireTestToken = "wire-test-token"

// TestReadAuthOptInsWiredFromConfigFile drives config file -> config.Load
// -> Daemon -> apiOptions -> HTTP. The per-layer fixtures (internal/config
// proves the file's opt-ins reach Options; internal/api proves a server
// given the flags by hand returns 401) both stay green when internal/app
// drops either opt-in while building api.Options, so this test asserts the
// wiring's observable behaviour instead: with the opt-ins in the file, an
// unauthenticated read is 401 and the authenticated one is 200.
func TestReadAuthOptInsWiredFromConfigFile(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.yaml")
	const polDoc = "version: 1\ndefault_action: DROP\nrules: []\n"
	if err := os.WriteFile(polPath, []byte(polDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := "policy_file: " + polPath + "\n" +
		"policy_dir: " + filepath.Join(dir, "store") + "\n" +
		"api_token: " + wireTestToken + "\n" +
		"require_token_for_reads: true\n" +
		"metrics_token_required: true\n"
	cfgPath := filepath.Join(dir, "goshisen.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	opts, err := config.Load(cfgPath, func(string) (string, bool) { return "", false }, config.Overrides{})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	// This test builds the API server directly (Run's privileged path is
	// out of reach), so ask for an ephemeral port instead of the
	// configured 8080. Everything else the server is built from comes from
	// the daemon's own apiOptions.
	opts.APIPort = 0
	d, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Seed an active policy so the authorized read is 200, not 404.
	if err := d.store.WritePolicy("1", []byte(polDoc)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.store.SetActive("1"); err != nil {
		t.Fatal(err)
	}
	d.king.Replace(policy.NewSnapshot(policy.ActionDrop, nil))
	// GET /v1/policy reports the *live* version, so mark version 1 as
	// adopted (what a successful publish does); a stored pointer alone is
	// not evidence that a policy is enforcing.
	d.PolicyPublished("1")

	srv, err := api.New(d.apiOptions())
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for strings.HasSuffix(srv.Addr(), ":0") {
		if time.Now().After(deadline) {
			t.Fatal("api server did not bind")
		}
		time.Sleep(2 * time.Millisecond)
	}

	status := func(path, auth string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "http://"+srv.Addr()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	for _, path := range []string{"/v1/policy", "/metrics"} {
		if got := status(path, ""); got != http.StatusUnauthorized {
			t.Errorf("GET %s without token = %d, want 401 (the config file opted in)", path, got)
		}
		if got := status(path, wireTestToken); got != http.StatusOK {
			t.Errorf("GET %s with token = %d, want 200", path, got)
		}
	}
}
