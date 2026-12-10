package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestActiveRefusesSymlink pins the store's ownership boundary: active.json
// is a file the daemon writes inside its private directory, so a symlink
// there is never a supported configuration. Following one would let
// whoever can write the pointer redirect the daemon's read (inside or
// outside the store); both are refused.
func TestActiveRefusesSymlink(t *testing.T) {
	base := t.TempDir()
	payload := []byte(`{"version":"1","filename":"1.yaml"}`)
	outside := filepath.Join(base, "outside.json")
	if err := os.WriteFile(outside, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(base, "inside.json")
	if err := os.WriteFile(inside, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, target string }{
		{"outside the store dir", outside},
		{"inside the store dir", inside},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "store")
			s, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target, filepath.Join(dir, "active.json")); err != nil {
				t.Skipf("symlink: %v", err)
			}
			got, err := s.Active()
			if err == nil {
				t.Fatalf("Active() = %q, nil; want an error for a symlinked pointer", got)
			}
			if !strings.Contains(err.Error(), "symbolic link") {
				t.Errorf("error %q does not say it refused a symlink", err)
			}
		})
	}
}

// TestActiveRegularPointerStillWorks guards the refusal against
// over-reach: the daemon's own atomically-written pointer must read back —
// and, since the recovery contract, so must the version file it names (a
// pointer whose version is missing is corruption, not an active policy).
func TestActiveRegularPointerStillWorks(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Active(); err != nil || got != "" {
		t.Fatalf("Active() on an empty store = %q, %v; want \"\", nil", got, err)
	}
	if err := os.WriteFile(s.VersionPath("7"), []byte("version: 1\ndefault_action: DROP\nrules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetActive("7"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Active()
	if err != nil {
		t.Fatalf("Active(): %v", err)
	}
	if got != "7" {
		t.Errorf("Active() = %q, want 7", got)
	}
	// The same pointer without its version file is corruption.
	if err := os.Remove(s.VersionPath("7")); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Active(); err == nil {
		t.Fatalf("Active() = %q, nil; want an error once the named version is gone", got)
	}
}

// TestActiveRejectsCorruptPointer pins the fail-closed read: a pointer the
// daemon did not write (bad JSON, unsafe version, an empty version, a
// mismatched file name) is an error, so the caller never mistakes it for an
// empty store — it enters deny-first recovery instead of trusting the
// pointer or falling back to the configured policy file.
func TestActiveRejectsCorruptPointer(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string // substring of the error
	}{
		{"malformed json", `{`, "active pointer malformed"},
		{"version with slash", `{"version":"../escape","filename":"x"}`, "active pointer"},
		{"version with nul", `{"version":"1\u0000","filename":"1.yaml"}`, "active pointer"},
		{"filename mismatch", `{"version":"1","filename":"2.yaml"}`, "names"},
		{"empty version", `{"version":""}`, "names no version"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			s, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "active.json"), []byte(c.body), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := s.Active()
			if err == nil {
				t.Fatalf("Active() = %q, nil; want an error containing %q", got, c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not contain %q", err, c.want)
			}
		})
	}
}

// TestValidateVersion pins the version grammar. "." and ".." are accepted
// because VersionPath appends ".yaml", so they name "...yaml"/"..yaml"
// inside the store; everything that could reach a path separator, a NUL,
// a non-ASCII byte, or an over-long name is rejected.
func TestValidateVersion(t *testing.T) {
	cases := []struct {
		name string
		v    string
		ok   bool
	}{
		{"empty", "", false},
		{"one digit", "1", true},
		{"dot", ".", true},
		{"dotdot", "..", true},
		{"slash", "a/b", false},
		{"backslash", `a\b`, false},
		{"parent traversal", "../1", false},
		{"absolute", "/1", false},
		{"unicode", "v1µ", false},
		{"non-ascii latin", "v1é", false},
		{"nul", "a\x00b", false},
		{"space", "a b", false},
		{"colon", "1:2", false},
		{"max length", strings.Repeat("a", 64), true},
		{"too long", strings.Repeat("a", 65), false},
		{"leading dash", "-1", true},
		{"uppercase", "V1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ValidateVersion(c.v)
			if c.ok && err != nil {
				t.Errorf("ValidateVersion(%q) = %v, want nil", c.v, err)
			}
			if !c.ok && err == nil {
				t.Errorf("ValidateVersion(%q) = nil, want error", c.v)
			}
		})
	}
}

// TestWritePolicyRejectsUnsafeVersion keeps the write path's guard alive:
// without the ValidateVersion call a traversal version would create a file
// outside the store.
func TestWritePolicyRejectsUnsafeVersion(t *testing.T) {
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "store"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WritePolicy("../escape", []byte("version: 1\n")); err == nil {
		t.Fatal("WritePolicy(../escape) succeeded; want an error")
	}
	if _, err := os.Stat(filepath.Join(root, "escape.yaml")); err == nil {
		t.Fatal("WritePolicy wrote outside the store")
	}
}
