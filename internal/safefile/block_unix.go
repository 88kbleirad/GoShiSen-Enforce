//go:build unix

package safefile

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openNoBlock opens path without blocking on a FIFO (O_NONBLOCK). The
// caller validates the descriptor type before reading; for regular files
// O_NONBLOCK is ignored and reads behave normally.
func openNoBlock(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openNoFollow opens path refusing a symlink as the final component.
// O_NOFOLLOW fails the open with ELOOP instead of resolving the link, so
// there is no stat-then-open window to race.
func openNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s: refusing to follow a symbolic link", path)
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
