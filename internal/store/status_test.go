package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	dropPolicy  = "version: 1\ndefault_action: DROP\nrules: []\n"
	allowPolicy = "version: 1\ndefault_action: DROP\nrules:\n  - id: allow-http\n    action: ACCEPT\n    protocol: tcp\n    dst_port: 80\n    state: [NEW]\n"
)

// writePointer writes the given active.json body verbatim (corruption and
// recovery tests need exact bytes).
func writePointer(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "active.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestStatusClassification pins the conservative classification that the
// recovery contract is built on: only a genuinely empty store is
// initialization; every other unusable state is corruption, so the daemon
// can never read "no usable pointer" as "use the configured file".
func TestStatusClassification(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(t *testing.T, s *Store, dir string)
		want    ActiveKind
		version string
		detail  string
	}{
		{
			name:  "genuinely empty store is initialization",
			setup: func(*testing.T, *Store, string) {},
			want:  StatusEmpty,
		},
		{
			name: "temp file from an interrupted first write is still initialization",
			setup: func(t *testing.T, _ *Store, dir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, "1.yaml.tmp-1234"), []byte(allowPolicy), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			want: StatusEmpty,
		},
		{
			name: "usable pointer and version is OK",
			setup: func(t *testing.T, s *Store, dir string) {
				t.Helper()
				if err := os.WriteFile(s.VersionPath("3"), []byte(dropPolicy), 0o600); err != nil {
					t.Fatal(err)
				}
				writePointer(t, dir, `{"version":"3","filename":"3.yaml"}`)
			},
			want:    StatusOK,
			version: "3",
		},
		{
			name: "missing pointer with stored versions is corruption",
			setup: func(t *testing.T, s *Store, _ string) {
				t.Helper()
				if err := os.WriteFile(s.VersionPath("2"), []byte(dropPolicy), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			want:   StatusPointer,
			detail: "active pointer missing",
		},
		{
			name: "malformed pointer is corruption",
			setup: func(t *testing.T, s *Store, dir string) {
				t.Helper()
				if err := os.WriteFile(s.VersionPath("1"), []byte(dropPolicy), 0o600); err != nil {
					t.Fatal(err)
				}
				writePointer(t, dir, `{not json`)
			},
			want:   StatusPointer,
			detail: "malformed",
		},
		{
			name: "empty version is corruption, not initialization",
			setup: func(t *testing.T, _ *Store, dir string) {
				t.Helper()
				writePointer(t, dir, `{"version":""}`)
			},
			want:   StatusPointer,
			detail: "names no version",
		},
		{
			name: "filename mismatch is corruption",
			setup: func(t *testing.T, s *Store, dir string) {
				t.Helper()
				if err := os.WriteFile(s.VersionPath("1"), []byte(dropPolicy), 0o600); err != nil {
					t.Fatal(err)
				}
				writePointer(t, dir, `{"version":"1","filename":"9.yaml"}`)
			},
			want:   StatusPointer,
			detail: "maps to",
		},
		{
			name: "symlinked pointer is corruption",
			setup: func(t *testing.T, _ *Store, dir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, "real.json"), []byte(`{"version":"1","filename":"1.yaml"}`), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(dir, "real.json"), filepath.Join(dir, "active.json")); err != nil {
					t.Fatal(err)
				}
			},
			want: StatusPointer,
		},
		{
			name: "pointer to a missing version is corruption",
			setup: func(t *testing.T, _ *Store, dir string) {
				t.Helper()
				writePointer(t, dir, `{"version":"5","filename":"5.yaml"}`)
			},
			want:    StatusRead,
			version: "5",
			detail:  "missing",
		},
		{
			name: "symlinked version file is corruption",
			setup: func(t *testing.T, s *Store, dir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, "real.yaml"), []byte(dropPolicy), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(dir, "real.yaml"), s.VersionPath("1")); err != nil {
					t.Fatal(err)
				}
				writePointer(t, dir, `{"version":"1","filename":"1.yaml"}`)
			},
			want:    StatusRead,
			version: "1",
			detail:  "unreadable",
		},
		{
			name: "version path that is a directory is corruption",
			setup: func(t *testing.T, s *Store, dir string) {
				t.Helper()
				if err := os.Mkdir(s.VersionPath("1"), 0o700); err != nil {
					t.Fatal(err)
				}
				writePointer(t, dir, `{"version":"1","filename":"1.yaml"}`)
			},
			want:    StatusRead,
			version: "1",
			detail:  "unreadable",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			s, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			c.setup(t, s, dir)
			st := s.Status()
			if st.Kind != c.want {
				t.Fatalf("Status().Kind = %v (%s), want %v", st.Kind, st.Detail, c.want)
			}
			if st.Version != c.version {
				t.Errorf("Status().Version = %q, want %q", st.Version, c.version)
			}
			if c.detail != "" && !strings.Contains(st.Detail, c.detail) {
				t.Errorf("Status().Detail = %q, want it to contain %q", st.Detail, c.detail)
			}
			// Active() must agree: empty only for the empty store.
			got, err := s.Active()
			switch c.want {
			case StatusEmpty:
				if err != nil || got != "" {
					t.Errorf("Active() = %q, %v; want \"\", nil", got, err)
				}
			case StatusOK:
				if err != nil || got != c.version {
					t.Errorf("Active() = %q, %v; want %q, nil", got, err, c.version)
				}
			default:
				if err == nil {
					t.Errorf("Active() = %q, nil; want an error for corruption", got)
				}
			}
		})
	}
}

// TestStatusUnreadableDirectoryIsCorruption proves a permission failure is
// classified, not mistaken for an empty store (the daemon then enforces
// deny-all rather than the configured file).
func TestStatusUnreadableDirectoryIsCorruption(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.VersionPath("1"), []byte(dropPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	writePointer(t, dir, `{"version":"1","filename":"1.yaml"}`)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if st := s.Status(); st.Kind != StatusPointer {
		t.Fatalf("Status() = %v (%s), want StatusPointer for an unreadable store", st.Kind, st.Detail)
	}
}

// TestArchiveActivePointerPreservesEvidence pins the archiving step that
// must precede replacing an unusable pointer.
func TestArchiveActivePointerPreservesEvidence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// No pointer → no-op.
	if path, err := s.ArchiveActivePointer("corrupt-x"); err != nil || path != "" {
		t.Fatalf("ArchiveActivePointer without a pointer = %q, %v; want \"\", nil", path, err)
	}

	writePointer(t, dir, `{not json`)
	path, err := s.ArchiveActivePointer("corrupt-20261210T130405Z")
	if err != nil {
		t.Fatalf("ArchiveActivePointer: %v", err)
	}
	if got, want := filepath.Base(path), "active.json.corrupt-20261210130405"; got != want {
		t.Errorf("archive name = %q, want %q", got, want)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "{not json" {
		t.Errorf("archived bytes = %q, %v; want the original pointer preserved", data, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "active.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("active.json still present after archiving: %v", err)
	}
	// The archive of the same tag must not be overwritten.
	writePointer(t, dir, `{not json`)
	if _, err := s.ArchiveActivePointer("corrupt-20261210T130405Z"); err == nil {
		t.Fatal("second archive with the same tag succeeded; evidence must not be overwritten")
	}
	// The tag is sanitized like a version, so a hostile tag cannot escape.
	path2, err := s.ArchiveActivePointer("../../escape")
	if err != nil {
		t.Fatalf("ArchiveActivePointer(sanitized): %v", err)
	}
	if filepath.Dir(path2) != dir {
		t.Errorf("archive escaped the store directory: %q", path2)
	}
}

// TestSetActiveSurfacesRenameFailure pins the error branch: when the rename
// itself fails, the pointer is unchanged and the error is returned.
func TestSetActiveSurfacesRenameFailure(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A directory at the target path makes rename(2) fail while the temp
	// file itself is still creatable.
	if err := os.Mkdir(filepath.Join(dir, "active.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetActive("1"); err == nil {
		t.Fatal("SetActive succeeded although active.json is a directory")
	}
	if st := s.Status(); st.Kind != StatusPointer {
		t.Errorf("Status() = %v, want StatusPointer after a failed pointer write", st.Kind)
	}
}

// TestSetActiveDurabilityWarningAfterRename is the deterministic
// fsync-after-rename injection the recovery review asks for. It proves the
// commit point: once rename(2) lands the pointer IS updated, so SetActive
// reports a durability caveat (warning, nil error) rather than a failure
// that would let the durable pointer and the live policy diverge.
func TestSetActiveDurabilityWarningAfterRename(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.VersionPath("1"), []byte(dropPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetActive("1"); err != nil {
		t.Fatal(err)
	}

	orig := syncDirFunc
	t.Cleanup(func() { syncDirFunc = orig })
	injected := errors.New("injected directory fsync failure")
	syncDirFunc = func(string) error { return injected }

	if err := os.WriteFile(s.VersionPath("2"), []byte(allowPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	warning, err := s.SetActive("2")
	if err != nil {
		t.Fatalf("SetActive returned an error after the rename landed: %v", err)
	}
	if warning == "" {
		t.Fatal("SetActive did not report the failed directory fsync")
	}
	if !strings.Contains(warning, "visible now") {
		t.Errorf("warning = %q; want it to state the update is visible", warning)
	}
	// The pointer really is the new one: durable and (once the caller
	// applies it) live agree.
	if st := s.Status(); st.Kind != StatusOK || st.Version != "2" {
		t.Fatalf("Status() = %v/%q, want StatusOK/2", st.Kind, st.Version)
	}
	if got := s.pointerVersion(); got != "2" {
		t.Errorf("pointerVersion() = %q, want 2", got)
	}
}
