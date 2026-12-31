//go:build unix

package cli

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/bonjoski/oathgate/internal/engine"
	"github.com/bonjoski/oathgate/internal/ledger"
	"golang.org/x/sys/unix"
)

// chmodDirNoFollow opens dir with O_NOFOLLOW|O_DIRECTORY, verifies user/root ownership,
// and applies mode via fchmod so symlinks can never be traversed.
func chmodDirNoFollow(dir string, mode os.FileMode) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return fmt.Errorf("%w: %s", ledger.ErrSymlinkRefused, dir)
		}
		return err
	}
	f := os.NewFile(uintptr(fd), dir)
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", engine.ErrUnsafeHomeDir, dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid := os.Geteuid()
		if uid >= 0 && int64(st.Uid) != int64(uid) && st.Uid != 0 {
			return fmt.Errorf("%w: %q owned by uid %d (expected %d)", engine.ErrUnsafeHomeDir, dir, st.Uid, uid)
		}
	}
	return f.Chmod(mode)
}

// chmodFileInRoot opens dir via os.OpenRoot and name with O_NOFOLLOW, verifies it is a
// regular file owned by euid/root, and applies mode via the open fd.
func chmodFileInRoot(dir, name string, mode os.FileMode) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	lfi, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ledger.ErrSymlinkRefused, name)
	}
	if !lfi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ledger.ErrUnsafeLedger, name)
	}

	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return fmt.Errorf("%w: %s", ledger.ErrSymlinkRefused, name)
		}
		return err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ledger.ErrUnsafeLedger, name)
	}
	if !os.SameFile(lfi, fi) {
		return fmt.Errorf("%w: %s changed concurrently during inspection", ledger.ErrUnsafeLedger, name)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid := os.Geteuid()
		if uid >= 0 && int64(st.Uid) != int64(uid) && st.Uid != 0 {
			return fmt.Errorf("%w: %q owned by uid %d (expected %d)", ledger.ErrUnsafeLedger, name, st.Uid, uid)
		}
	}
	return f.Chmod(mode)
}
