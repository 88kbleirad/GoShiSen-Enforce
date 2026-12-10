package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/safefile"
)

// ActiveKind classifies the durable active-policy state conservatively.
//
// The caller must never read "nothing usable here" as "use something else":
// only StatusEmpty is initialization, and only there may the configured
// policy file decide. Everything else is corruption, where the only safe
// policy is one that grants nothing (see docs/design/policy-recovery.md).
type ActiveKind int

const (
	// StatusEmpty: the directory holds no active pointer AND no policy
	// version file. A genuinely fresh store — the only state that counts
	// as first initialization.
	StatusEmpty ActiveKind = iota
	// StatusOK: the active pointer is usable and its version file is
	// readable. Version is set.
	StatusOK
	// StatusPointer: the store holds policy state but no usable pointer —
	// the pointer is missing while version files exist, unreadable,
	// malformed, symlinked, names an empty/unsafe version, names a
	// different file than the version maps to, or the directory itself
	// cannot be read.
	StatusPointer
	// StatusRead: the pointer is usable but its version file is missing,
	// unreadable, or a symlink.
	StatusRead
)

func (k ActiveKind) String() string {
	switch k {
	case StatusEmpty:
		return "empty"
	case StatusOK:
		return "ok"
	case StatusRead:
		return "read"
	default:
		return "pointer"
	}
}

// ActiveStatus is the classification plus what a caller needs to report.
type ActiveStatus struct {
	// Kind is the classification.
	Kind ActiveKind
	// Version is the usable active version (StatusOK only).
	Version string
	// Detail explains a non-OK classification; it never contains policy
	// contents.
	Detail string
}

// Status classifies the durable active policy. It deliberately returns no
// error: every failure is a classification, because the caller's reaction
// (deny-first recovery) must not depend on an error's type, and because a
// missing pointer with stored versions is *not* the same state as an empty
// store.
//
// The version file's *content* is not validated here (that is
// policy.Compile's job); Status only proves the bytes are readable.
func (s *Store) Status() ActiveStatus {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return ActiveStatus{Kind: StatusPointer, Detail: fmt.Sprintf("store directory unreadable: %v", err)}
	}
	versions := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
			versions++
		}
	}

	data, err := safefile.ReadBoundedNoFollow(filepath.Join(s.dir, "active.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if versions == 0 {
				return ActiveStatus{Kind: StatusEmpty}
			}
			return ActiveStatus{Kind: StatusPointer,
				Detail: fmt.Sprintf("active pointer missing although %d stored policy version(s) exist", versions)}
		}
		return ActiveStatus{Kind: StatusPointer, Detail: fmt.Sprintf("active pointer unreadable: %v", err)}
	}
	var ptr ActivePointer
	if err := json.Unmarshal(data, &ptr); err != nil {
		return ActiveStatus{Kind: StatusPointer, Detail: fmt.Sprintf("active pointer malformed: %v", err)}
	}
	if ptr.Version == "" {
		return ActiveStatus{Kind: StatusPointer, Detail: "active pointer names no version"}
	}
	if err := ValidateVersion(ptr.Version); err != nil {
		return ActiveStatus{Kind: StatusPointer, Detail: fmt.Sprintf("active pointer: %v", err)}
	}
	if want := filepath.Base(s.VersionPath(ptr.Version)); ptr.Filename != "" && ptr.Filename != want {
		return ActiveStatus{Kind: StatusPointer,
			Detail: fmt.Sprintf("active pointer names %q but version %q maps to %q", ptr.Filename, ptr.Version, want)}
	}
	if _, err := safefile.ReadBoundedNoFollow(s.VersionPath(ptr.Version)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ActiveStatus{Kind: StatusRead,
				Detail: fmt.Sprintf("active policy version %q is missing", ptr.Version), Version: ptr.Version}
		}
		return ActiveStatus{Kind: StatusRead,
			Detail: fmt.Sprintf("active policy version %q is unreadable: %v", ptr.Version, err), Version: ptr.Version}
	}
	return ActiveStatus{Kind: StatusOK, Version: ptr.Version}
}

// ArchiveActivePointer moves the current active pointer aside as
// "active.json.<tag>" so it survives the replacement that ends recovery
// mode; the tag must be a file-name-safe token (it is sanitized like a
// version). It is a no-op when there is no pointer.
//
// Evidence is never overwritten: an existing archive with the same name is
// an error. A directory-fsync failure *after* the rename returns the
// archive path with an error — the pointer is already moved, so the caller
// must stop and report it, not retry blindly.
func (s *Store) ArchiveActivePointer(tag string) (string, error) {
	src := filepath.Join(s.dir, "active.json")
	if _, err := os.Lstat(src); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("store: inspect active pointer: %w", err)
	}
	if tag = sanitizeVersion(tag); tag == "" {
		tag = "corrupt"
	}
	dst := filepath.Join(s.dir, "active.json."+tag)
	if _, err := os.Lstat(dst); err == nil {
		return "", fmt.Errorf("store: archive %s already exists; refusing to overwrite recovery evidence", filepath.Base(dst))
	}
	if err := os.Rename(src, dst); err != nil {
		return "", fmt.Errorf("store: archive active pointer: %w", err)
	}
	if err := syncDirFunc(s.dir); err != nil {
		return dst, fmt.Errorf("store: fsync dir after archiving the active pointer: %w", err)
	}
	return dst, nil
}
