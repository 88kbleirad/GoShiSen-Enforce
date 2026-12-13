// Phase 4 F5: a real ENOSPC on the policy store's write path.
//
// The unit-level fault injections (internal/store/store_fault_test.go) cover the
// post-rename fsync window and permission failures; a genuinely full filesystem
// cannot be produced without a mount, so this scenario lives in the privileged
// package where root is guaranteed (the CI job that runs this package also
// rejects skips, so it cannot pass vacuously).
package integration

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/store"
)

func TestPolicyStoreWriteFailsClosedOnENOSPC(t *testing.T) {
	if skip := checkPrereqs(t); skip != "" {
		t.Skip(skip)
	}

	base, err := os.MkdirTemp("", "gsh-enospc-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(base) }()

	// A 1 MiB tmpfs: small enough that a policy larger than the whole
	// filesystem fails, and real (no seam), so the error is the kernel's.
	if out, err := exec.Command("mount", "-t", "tmpfs", "-o", "size=1m", "tmpfs", base).CombinedOutput(); err != nil {
		t.Fatalf("mount tmpfs on %s: %v (%s)\nthe privileged job runs as root; an environment that cannot mount a tmpfs cannot exercise the ENOSPC path",
			base, err, strings.TrimSpace(string(out)))
	}
	defer func() { _ = exec.Command("umount", base).Run() }()

	s, err := store.Open(filepath.Join(base, "policy_store"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	tooBig := make([]byte, 2<<20) // 2 MiB onto a 1 MiB filesystem
	err = s.WritePolicy("1", tooBig)
	if err == nil {
		t.Fatal("WritePolicy reported success although the filesystem is full")
	}
	if !errors.Is(err, syscall.ENOSPC) && !strings.Contains(strings.ToLower(err.Error()), "no space") {
		t.Errorf("error = %v; want ENOSPC (or the platform's 'no space' error)", err)
	}

	// Fail closed: no version file, no pointer, no temp left behind, and the
	// store still classifies as an empty initialization state rather than
	// claiming a policy it does not have.
	if _, err := os.Stat(s.VersionPath("1")); !os.IsNotExist(err) {
		t.Errorf("a version file appeared despite the full filesystem: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(s.VersionPath("1")), "active.json")); !os.IsNotExist(err) {
		t.Errorf("active.json appeared despite the failed write: %v", err)
	}
	if temps, _ := filepath.Glob(filepath.Join(filepath.Dir(s.VersionPath("1")), "*.tmp-*")); len(temps) != 0 {
		t.Errorf("temp files left behind on the full filesystem: %v", temps)
	}
	if st := s.Status(); st.Kind != store.StatusEmpty {
		t.Fatalf("Status() = %v after the failed write, want %v", st.Kind, store.StatusEmpty)
	}

	// The failure was about space, not corruption: once the bytes fit, the
	// publication lands and the store is consistent.
	small := []byte("version: 1\ndefault_action: DROP\nrules: []\n")
	if err := s.WritePolicy("1", small); err != nil {
		t.Fatalf("WritePolicy with enough space: %v", err)
	}
	if _, err := s.SetActive("1"); err != nil {
		t.Fatalf("SetActive after freeing space: %v", err)
	}
	if st := s.Status(); st.Kind != store.StatusOK || st.Version != "1" {
		t.Fatalf("Status() = %v/%q, want ok/1", st.Kind, st.Version)
	}
}
