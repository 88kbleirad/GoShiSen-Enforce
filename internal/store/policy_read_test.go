package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStoreThroughSymlinkedParent pins the benign case: on OpenWrt /var is
// a symlink into /tmp, so the store directory is commonly reached through
// a symlinked parent. Only a symlink at the *final* component is refused
// (O_NOFOLLOW checks that component alone); the store must work normally
// when a parent component is a link and the store itself is a real dir.
func TestStoreThroughSymlinkedParent(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink: %v", err)
	}

	s, err := Open(filepath.Join(link, "goshisen"))
	if err != nil {
		t.Fatalf("Open through a symlinked parent: %v", err)
	}
	if err := s.WritePolicy("1", []byte("version: 1\ndefault_action: DROP\nrules: []\n")); err != nil {
		t.Fatalf("WritePolicy through a symlinked parent: %v", err)
	}
	if _, err := s.SetActive("1"); err != nil {
		t.Fatalf("SetActive through a symlinked parent: %v", err)
	}
	if got, err := s.Active(); err != nil || got != "1" {
		t.Fatalf("Active through a symlinked parent = %q, %v; want 1, nil", got, err)
	}
	if data, err := s.ReadPolicy("1"); err != nil || !strings.Contains(string(data), "version: 1") {
		t.Fatalf("ReadPolicy through a symlinked parent = %q, %v", data, err)
	}
}

// TestReadPolicyRefusesSymlink pins the other half: a link at
// <version>.yaml is never a stored policy, even when it points inside the
// store, and a regular file still reads.
func TestReadPolicyRefusesSymlink(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "store")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("version: 1\ndefault_action: DROP\nrules: []\n")
	outside := filepath.Join(root, "outside.yaml")
	if err := os.WriteFile(outside, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(root, "inside.yaml")
	if err := os.WriteFile(inside, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, target string }{
		{"outside the store dir", outside},
		{"inside the store dir", inside},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A fresh store per case so a leftover file cannot mask the link.
			d := filepath.Join(t.TempDir(), "store")
			st, err := Open(d)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target, st.VersionPath("1")); err != nil {
				t.Skipf("symlink: %v", err)
			}
			if data, err := st.ReadPolicy("1"); err == nil {
				t.Fatalf("ReadPolicy followed a symlink: %q", data)
			} else if !strings.Contains(err.Error(), "symbolic link") {
				t.Errorf("error %q does not say it refused a symlink", err)
			}
		})
	}

	if err := s.WritePolicy("2", payload); err != nil {
		t.Fatal(err)
	}
	if data, err := s.ReadPolicy("2"); err != nil || !strings.Contains(string(data), "version: 1") {
		t.Fatalf("ReadPolicy(regular file) = %q, %v", data, err)
	}
}
