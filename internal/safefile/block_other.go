//go:build !unix

package safefile

import (
	"fmt"
	"os"
)

// openNoBlock falls back to a plain open on platforms without
// O_NONBLOCK semantics for FIFOs (a FIFO open will block there; the
// target platforms are Linux/OpenWrt).
func openNoBlock(path string) (*os.File, error) {
	return os.Open(path)
}

// openNoFollow rejects a symlink before opening on platforms without
// O_NOFOLLOW. The stat-then-open window remains on those platforms (they
// are not release targets); the target platforms use O_NOFOLLOW in
// block_unix.go.
func openNoFollow(path string) (*os.File, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if li.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s: refusing to follow a symbolic link", path)
	}
	return os.Open(path)
}
