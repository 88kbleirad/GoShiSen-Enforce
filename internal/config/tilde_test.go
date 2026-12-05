package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoadExpandsTildePolicyFile pins that "~" in policy_file is expanded in
// the resolved config, not only in `config check`. The daemon opens the value
// Load returns, so an unexpanded "~/policy.yaml" passed the pre-flight check
// (which expands) and then failed at startup against the literal path.
func TestLoadExpandsTildePolicyFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	cfg := filepath.Join(t.TempDir(), "goshisen.yaml")
	if err := os.WriteFile(cfg, []byte("policy_file: ~/policy.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o, err := Load(cfg, func(string) (string, bool) { return "", false }, Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := filepath.Join(home, "policy.yaml")
	if o.PolicyFile != want {
		t.Errorf("PolicyFile = %q, want %q (tilde must be expanded once, at resolution)", o.PolicyFile, want)
	}
}
