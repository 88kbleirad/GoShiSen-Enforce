package config

import (
	"os"
	"path/filepath"
	"strings"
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

// TestLoadRejectsUnresolvableTildePolicyFile pins option A+: the leading "~/"
// expansion is kept, and a value that is still "~"-relative after resolution
// (HOME unset or empty, or the unsupported "~user/..." form) is rejected by
// validate() instead of being opened as a literal path.
func TestLoadRejectsUnresolvableTildePolicyFile(t *testing.T) {
	cases := []struct {
		name  string
		unset bool
		home  string
		path  string
	}{
		{"HOME unset", true, "", "~/policy.yaml"},
		{"HOME empty", false, "", "~/policy.yaml"},
		{"~user form with HOME set", false, "/tmp/somewhere", "~root/policy.yaml"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.unset {
				old, had := os.LookupEnv("HOME")
				if err := os.Unsetenv("HOME"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if had {
						_ = os.Setenv("HOME", old)
					} else {
						_ = os.Unsetenv("HOME")
					}
				})
			} else {
				t.Setenv("HOME", c.home)
			}

			cfg := filepath.Join(t.TempDir(), "goshisen.yaml")
			if err := os.WriteFile(cfg, []byte("policy_file: "+c.path+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(cfg, func(string) (string, bool) { return "", false }, Overrides{})
			if err == nil {
				t.Fatalf("Load accepted policy_file %q with HOME=%q; want the ~ rejection", c.path, c.home)
			}
			if !strings.Contains(err.Error(), "home directory is unavailable") {
				t.Errorf("error %q does not explain the ~ rejection", err)
			}
		})
	}
}
