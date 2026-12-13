package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Phase 4 F5 (docs/design/phase4-reliability-investigation.md §2/F5): the
// version-file write path had no fault-injection coverage — only SetActive did
// (status_test.go). These tests pin what a failed publication may and may not
// do. The commit point is rename(2): a failure after it is a durability caveat
// on bytes that are already visible, never a silent success, and never a state
// where the durable pointer names a policy the store does not have.

// TestWritePolicyPostRenameFsyncFailureIsAVisibleCaveat injects a directory
// fsync failure into the version-file path and pins both halves of the
// asymmetry: the bytes land (rename is the commit point) while WritePolicy
// reports an error, and the pointer therefore does not move — live and durable
// still agree, and no temp file survives.
func TestWritePolicyPostRenameFsyncFailureIsAVisibleCaveat(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.WritePolicy("1", []byte(dropPolicy)); err != nil {
		t.Fatalf("WritePolicy(1): %v", err)
	}
	if _, err := s.SetActive("1"); err != nil {
		t.Fatalf("SetActive(1): %v", err)
	}

	orig := syncDirFunc
	t.Cleanup(func() { syncDirFunc = orig })
	syncDirFunc = func(string) error { return errors.New("injected directory fsync failure") }

	err = s.WritePolicy("2", []byte(allowPolicy))
	if err == nil {
		t.Fatal("WritePolicy reported success although the directory fsync failed")
	}
	if !strings.Contains(err.Error(), "fsync dir") {
		t.Errorf("error = %v; want it to name the failed directory fsync", err)
	}

	// The rename landed: every reader sees the new bytes, complete.
	got, rerr := os.ReadFile(s.VersionPath("2"))
	if rerr != nil {
		t.Fatalf("read the version file after the failed fsync: %v", rerr)
	}
	if string(got) != allowPolicy {
		t.Errorf("version file = %q, want the complete policy (a landed rename must not leave torn bytes)", got)
	}

	// The pointer never moved, so an operator who aborts on the error keeps the
	// previous policy live and durable.
	if st := s.Status(); st.Kind != StatusOK || st.Version != "1" {
		t.Fatalf("Status() = %v/%q, want StatusOK/1 (the failed write must not move the pointer)", st.Kind, st.Version)
	}
	if got := s.pointerVersion(); got != "1" {
		t.Errorf("pointerVersion() = %q, want 1", got)
	}
	if temps, _ := filepath.Glob(filepath.Join(dir, "*.tmp-*")); len(temps) != 0 {
		t.Errorf("temp files left behind by the failed write: %v", temps)
	}

	// The other half, made explicit: the same post-rename failure is a warning
	// on the pointer path and an error on the version path. Republishing by
	// pointing at the version that is already visible makes live and durable
	// agree again, which is exactly why the version-file error must not be read
	// as "nothing was written".
	warning, err := s.SetActive("2")
	if err != nil {
		t.Fatalf("SetActive(2) after a landed rename: %v", err)
	}
	if warning == "" {
		t.Error("SetActive did not report the failed directory fsync as a durability warning")
	}
	if st := s.Status(); st.Kind != StatusOK || st.Version != "2" {
		t.Fatalf("Status() = %v/%q, want StatusOK/2", st.Kind, st.Version)
	}
	if got := s.pointerVersion(); got != "2" {
		t.Errorf("pointerVersion() = %q, want 2", got)
	}
}

// TestUnwritableStoreFailsClosedAndRecovers pins the permission path: a store
// directory the daemon cannot write must reject the publication, leave the
// previous version active and durable, leave no partial file, and work again
// once the permission is restored (a read-only store is an availability
// problem, not corruption).
func TestUnwritableStoreFailsClosedAndRecovers(t *testing.T) {
	if os.Geteuid() == 0 {
		// Root bypasses the directory permission; the privileged job cannot
		// exercise this path, so skip rather than assert something untrue.
		t.Skip("running as root: directory permissions do not deny writes")
	}
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.WritePolicy("1", []byte(dropPolicy)); err != nil {
		t.Fatalf("WritePolicy(1): %v", err)
	}
	if _, err := s.SetActive("1"); err != nil {
		t.Fatalf("SetActive(1): %v", err)
	}

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod store dir: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }() // before t.TempDir's cleanup

	if err := s.WritePolicy("2", []byte(allowPolicy)); err == nil {
		t.Fatal("WritePolicy succeeded in a store directory the daemon cannot write")
	}
	if _, err := s.SetActive("2"); err == nil {
		t.Fatal("SetActive succeeded in a store directory the daemon cannot write")
	}

	// Fail closed: nothing became active, nothing partial appeared, and the
	// previous version is still readable and still the durable one.
	if _, err := os.Stat(s.VersionPath("2")); !os.IsNotExist(err) {
		t.Errorf("a version file appeared despite the failed write: %v", err)
	}
	if temps, _ := filepath.Glob(filepath.Join(dir, "*.tmp-*")); len(temps) != 0 {
		t.Errorf("temp files left behind: %v", temps)
	}
	if st := s.Status(); st.Kind != StatusOK || st.Version != "1" {
		t.Fatalf("Status() = %v/%q, want StatusOK/1", st.Kind, st.Version)
	}
	if data, err := s.ReadPolicy("1"); err != nil || string(data) != dropPolicy {
		t.Fatalf("ReadPolicy(1) = %q, %v; want the untouched previous policy", data, err)
	}

	// Restoring the permission restores the writer: the next publish succeeds
	// and the store is consistent again.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod store dir back: %v", err)
	}
	if err := s.WritePolicy("2", []byte(allowPolicy)); err != nil {
		t.Fatalf("WritePolicy after the permission was restored: %v", err)
	}
	if _, err := s.SetActive("2"); err != nil {
		t.Fatalf("SetActive after the permission was restored: %v", err)
	}
	if st := s.Status(); st.Kind != StatusOK || st.Version != "2" {
		t.Fatalf("Status() = %v/%q, want StatusOK/2", st.Kind, st.Version)
	}
}
