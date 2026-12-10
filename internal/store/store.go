// Package store implements durable policy storage. Policies are stored as
// immutable, versioned YAML files (<version>.yaml); the active policy is a
// small atomically-updated JSON pointer (active.json). Writes are
// write-temp-fsync-rename-fsync, so a crash at any point leaves either the
// old active pointer or the new one — never a torn file.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/safefile"
)

// ActivePointer is the on-disk "which policy is active" record.
type ActivePointer struct {
	// Version is the active policy version.
	Version string `json:"version"`
	// Filename is the policy file name (redundant with Version; kept
	// for operator readability).
	Filename string `json:"filename"`
}

// Store is a directory-backed policy store.
type Store struct {
	dir string
}

// Open validates/creates the store directory.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("store: empty directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: create dir %s: %w", dir, err)
	}
	return &Store{dir: dir}, nil
}

// OpenReadOnly opens an existing store directory without creating it.
// It fails if the directory does not exist, so a read-only caller (e.g.
// `policy dry-run`) never materializes filesystem state.
func OpenReadOnly(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("store: empty directory")
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("store: %s is not a directory", dir)
	}
	return &Store{dir: dir}, nil
}

// Dir returns the store directory.
func (s *Store) Dir() string { return s.dir }

// VersionPath returns the absolute path of a policy file.
func (s *Store) VersionPath(version string) string {
	return filepath.Join(s.dir, sanitizeVersion(version)+".yaml")
}

// sanitizeVersion restricts version strings to safe file-name characters.
func sanitizeVersion(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ValidateVersion rejects unsafe version strings before they reach the
// filesystem.
func ValidateVersion(v string) error {
	if v == "" {
		return errors.New("store: empty version")
	}
	if sanitizeVersion(v) != v {
		return fmt.Errorf("store: version %q contains unsafe characters (allow a-z0-9-_.)", v)
	}
	if len(v) > 64 {
		return fmt.Errorf("store: version too long")
	}
	return nil
}

// WritePolicy stores a policy under version with atomic file semantics:
// temp file in the same directory, fsync, rename over the target,
// fsync the directory. Existing files are never modified (immutable).
func (s *Store) WritePolicy(version string, data []byte) error {
	if err := ValidateVersion(version); err != nil {
		return err
	}
	path := s.VersionPath(version)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("store: policy %q already exists", version)
	}
	// Unique temp name (not a fixed ".tmp"): a crash that leaves a temp
	// behind must not wedge every later write with EEXIST.
	f, err := os.CreateTemp(s.dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("store: create temp: %w", err)
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if _, err := f.Write(data); err != nil {
		f.Close() // #nosec G104 -- close error is secondary to the returned write error
		cleanup()
		return fmt.Errorf("store: write temp: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close() // #nosec G104 -- close error is secondary to the returned fsync error
		cleanup()
		return fmt.Errorf("store: fsync temp: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return fmt.Errorf("store: close temp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return fmt.Errorf("store: rename: %w", err)
	}
	if err := syncDirFunc(s.dir); err != nil {
		return fmt.Errorf("store: fsync dir: %w", err)
	}
	return nil
}

// SetActive atomically updates the active pointer. It does not require
// the policy file to exist — the caller ensures durability ordering.
//
// The commit point is rename(2) inside atomicWrite: once the rename lands,
// every reader (and a restart) sees the new pointer. The directory fsync
// that follows only extends durability across a crash, which is the
// filesystem's call and not a guarantee this package can make. So when the
// fsync fails *after* the rename landed, SetActive returns the pointer as
// updated with a non-empty durabilityWarning and a nil error, instead of
// reporting a failure that is not true. A caller that treats the warning as
// fatal would make the live policy diverge from the durable pointer.
func (s *Store) SetActive(version string) (durabilityWarning string, err error) {
	if err := ValidateVersion(version); err != nil {
		return "", err
	}
	ptr := ActivePointer{Version: version, Filename: filepath.Base(s.VersionPath(version))}
	data, err := json.MarshalIndent(ptr, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	warning, err := atomicWrite(filepath.Join(s.dir, "active.json"), data)
	if err == nil {
		return warning, nil
	}
	// Reconcile: if the rename landed anyway, the update is real.
	if s.pointerVersion() == version {
		return fmt.Sprintf("active pointer updated to %s but the directory fsync failed (%v): "+
			"the update is visible now and survives unless the machine crashes before the next sync", version, err), nil
	}
	return "", err
}

// pointerVersion returns the version named by active.json, or "" when the
// pointer is absent, unreadable, or malformed. It is the reconciliation
// check for SetActive; Status() is the caller-facing classification.
func (s *Store) pointerVersion() string {
	data, err := safefile.ReadBoundedNoFollow(filepath.Join(s.dir, "active.json"))
	if err != nil {
		return ""
	}
	var ptr ActivePointer
	if err := json.Unmarshal(data, &ptr); err != nil {
		return ""
	}
	return ptr.Version
}

// Active returns the usable active version ("", empty if none).
//
// It is a convenience view of Status: "" with no error means the store is
// genuinely empty (initialization); every unusable state is an error, so a
// caller can never mistake a corrupt store for an empty one. Callers that
// act on the classification (the daemon's recovery path) use Status
// directly.
func (s *Store) Active() (string, error) {
	st := s.Status()
	switch st.Kind {
	case StatusEmpty:
		return "", nil
	case StatusOK:
		return st.Version, nil
	default:
		return "", fmt.Errorf("store: active policy %s: %s", st.Kind, st.Detail)
	}
}

// ReadPolicy returns a stored policy's raw bytes. Like Active, it refuses
// to follow a symlink at the final path component: the store is the
// daemon's own directory, a version file is written by WritePolicy, and a
// planted link there would redirect the read (a symlinked *parent* — e.g.
// /var -> /tmp on OpenWrt — is fine, because only the final component is
// checked).
func (s *Store) ReadPolicy(version string) ([]byte, error) {
	if err := ValidateVersion(version); err != nil {
		return nil, err
	}
	data, err := safefile.ReadBoundedNoFollow(s.VersionPath(version))
	if err != nil {
		return nil, fmt.Errorf("store: read policy %q: %w", version, err)
	}
	return data, nil
}

// List returns stored policy versions sorted lexically.
func (s *Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("store: list: %w", err)
	}
	var versions []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".yaml") {
			continue
		}
		v := strings.TrimSuffix(name, ".yaml")
		if s, err := strconv.Atoi(v); err == nil && s >= 0 {
			versions = append(versions, v)
		}
	}
	sort.Strings(versions)
	return versions, nil
}

// NextVersion returns the next numeric policy version to assign (max
// existing version + 1, or "1" when the store is empty).
func (s *Store) NextVersion() (string, error) {
	versions, err := s.List()
	if err != nil {
		return "", err
	}
	max := 0
	for _, v := range versions {
		n, err := strconv.Atoi(v)
		if err != nil {
			continue
		}
		if n > max {
			max = n
		}
	}
	return strconv.Itoa(max + 1), nil
}

// syncDirFunc is the directory fsync used by the atomic writers. It is a
// package variable so fault-injection tests can make the fsync fail after a
// rename has already landed — the exact window that decides whether a
// failed publication can leave the durable pointer newer than the live
// policy (docs/design/policy-recovery.md §5).
var syncDirFunc = syncDir

// atomicWrite writes path atomically (temp in the same directory, fsync,
// rename, fsync the directory). It returns a non-empty durabilityWarning
// when the rename landed but the directory fsync failed: the new content is
// what every reader sees now; only the crash-survival is uncertain. The
// caller must not report that as "not written" — that is the difference
// between a durability caveat and a lie.
func atomicWrite(path string, data []byte) (durabilityWarning string, err error) {
	// Unique temp name: see WritePolicy.
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("store: create temp: %w", err)
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if _, err := f.Write(data); err != nil {
		f.Close() // #nosec G104 -- close error is secondary to the returned write error
		cleanup()
		return "", fmt.Errorf("store: write temp: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close() // #nosec G104 -- close error is secondary to the returned fsync error
		cleanup()
		return "", fmt.Errorf("store: fsync temp: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", fmt.Errorf("store: close temp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return "", fmt.Errorf("store: rename: %w", err)
	}
	if err := syncDirFunc(filepath.Dir(path)); err != nil {
		return fmt.Sprintf("directory fsync failed after renaming %s into place (%v): the update is visible now, "+
			"but its survival across a crash is not guaranteed", filepath.Base(path), err), nil
	}
	return "", nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- dir is the store directory being fsynced, not user input
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
