package store

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestOpenRestrictedPerms guards the store directory/file permissions:
// the store holds operator policy state and must be private to the
// daemon's user (CWE-276 hardening). The dir is 0700; version files and
// active.json are 0600 (the rename in atomicWrite keeps the temp file's
// mode).
func TestOpenRestrictedPerms(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "policy_store")

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	di, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if got := di.Mode().Perm(); got != 0o700 {
		t.Errorf("store dir perms = %o, want 700", got)
	}

	// WritePolicy temp->rename must leave a 0600 policy file.
	if err := s.WritePolicy("1", []byte("version: 1\ndefault_action: DROP\nrules: []\n")); err != nil {
		t.Fatalf("WritePolicy: %v", err)
	}
	pi, err := os.Stat(s.VersionPath("1"))
	if err != nil {
		t.Fatalf("stat policy: %v", err)
	}
	if got := pi.Mode().Perm(); got != 0o600 {
		t.Errorf("policy file perms = %o, want 600", got)
	}

	// active.json is written via atomicWrite -> 0600.
	if _, err := s.SetActive("1"); err != nil {
		t.Fatalf("SetActive: %v", err)
	}
	ai, err := os.Stat(filepath.Join(dir, "active.json"))
	if err != nil {
		t.Fatalf("stat active: %v", err)
	}
	if got := ai.Mode().Perm(); got != 0o600 {
		t.Errorf("active.json perms = %o, want 600", got)
	}
}

// TestWriteSurvivesLeftoverTemp pins recovery from an interrupted write: a
// temp file left by a crash (killed between create and rename) must not
// wedge every later write with EEXIST.
func TestWriteSurvivesLeftoverTemp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "policy_store")
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, stale := range []string{"1.yaml.tmp", "active.json.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, stale), []byte("half-written"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.WritePolicy("1", []byte("version: 1\ndefault_action: DROP\nrules: []\n")); err != nil {
		t.Fatalf("WritePolicy after a leftover temp: %v", err)
	}
	if _, err := s.SetActive("1"); err != nil {
		t.Fatalf("SetActive after a leftover temp: %v", err)
	}
}

// TestWriteDoesNotFollowAPlantedTempSymlink keeps the #171 ownership boundary
// on the write path: the store never writes through a symlink and never
// unlinks one. A symlink planted at the old deterministic temp name is not
// used at all (os.CreateTemp picks an unpredictable name with O_EXCL, which
// refuses an existing path of any kind), so its target is untouched and the
// planted link survives.
func TestWriteDoesNotFollowAPlantedTempSymlink(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "policy_store")
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	const untouched = "do not touch"
	victim := filepath.Join(base, "victim.txt")
	if err := os.WriteFile(victim, []byte(untouched), 0o600); err != nil {
		t.Fatal(err)
	}
	links := []string{filepath.Join(dir, "1.yaml.tmp"), filepath.Join(dir, "active.json.tmp")}
	for _, l := range links {
		if err := os.Symlink(victim, l); err != nil {
			t.Skipf("symlink: %v", err)
		}
	}

	content := []byte("version: 1\ndefault_action: DROP\nrules: []\n")
	if err := s.WritePolicy("1", content); err != nil {
		t.Fatalf("WritePolicy with a planted temp symlink: %v", err)
	}
	if _, err := s.SetActive("1"); err != nil {
		t.Fatalf("SetActive with a planted temp symlink: %v", err)
	}

	// The symlink target is never written through.
	if got, err := os.ReadFile(victim); err != nil || string(got) != untouched {
		t.Errorf("symlink target was modified: %q, %v", got, err)
	}
	// Nothing was unlinked or replaced: the planted links are still links.
	for _, l := range links {
		fi, err := os.Lstat(l)
		if err != nil {
			t.Errorf("%s: lstat: %v", l, err)
			continue
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s was replaced by a regular file (mode %v)", l, fi.Mode())
		}
	}
	// And the policy really is written.
	if data, err := s.ReadPolicy("1"); err != nil || string(data) != string(content) {
		t.Errorf("ReadPolicy = %q, %v; want the written policy", data, err)
	}
}

// TestLeftoverTempIsNotAVersion pins that a temp file left by a crash (the
// os.CreateTemp names "1.yaml.tmp-NNNN") is invisible to version listing, so it
// cannot appear as a rollback target or shift NextVersion.
func TestLeftoverTempIsNotAVersion(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "policy_store")
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.WritePolicy("1", []byte("version: 1\ndefault_action: DROP\nrules: []\n")); err != nil {
		t.Fatalf("WritePolicy: %v", err)
	}
	for _, stale := range []string{"1.yaml.tmp-1234567890", "1.yaml.tmp", "active.json.tmp-1234567890", "2.yaml.bak"} {
		if err := os.WriteFile(filepath.Join(dir, stale), []byte("crash residue"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	versions, err := s.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(versions) != 1 || versions[0] != "1" {
		t.Errorf("List = %v, want [1] (a leftover temp must not be a version)", versions)
	}
	next, err := s.NextVersion()
	if err != nil {
		t.Fatalf("NextVersion: %v", err)
	}
	if next != "2" {
		t.Errorf("NextVersion = %q, want \"2\" (a leftover temp must not shift it)", next)
	}
}

// TestReadsRejectNonRegular guards the store reads against a planted
// non-regular file: a local writer with access to the store directory
// could otherwise make an API read (GET /v1/policy, activate) block
// forever (FIFO) or exhaust memory (device). Regression from the v0.2.7
// post-publish anomaly sweep.
func TestReadsRejectNonRegular(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Version file as a FIFO: ReadPolicy must fail fast, not block.
	fifo := s.VersionPath("1")
	if err := exec.Command("mkfifo", fifo).Run(); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.ReadPolicy("1")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ReadPolicy(fifo) succeeded; want error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ReadPolicy(fifo) blocked; non-regular files must be rejected before opening")
	}

	// active.json as a character device: Active must fail, not stream.
	if _, err := os.Stat("/dev/urandom"); err == nil {
		if err := os.Remove(filepath.Join(dir, "active.json")); err == nil {
			t.Fatal("active.json unexpectedly existed")
		}
		if err := os.Symlink("/dev/urandom", filepath.Join(dir, "active.json")); err != nil {
			t.Skipf("symlink: %v", err)
		}
		done2 := make(chan error, 1)
		go func() {
			_, err := s.Active()
			done2 <- err
		}()
		select {
		case err := <-done2:
			if err == nil {
				t.Fatal("Active(device) succeeded; want error")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Active(device) blocked; non-regular files must be rejected")
		}
	}
}
