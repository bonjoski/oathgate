//go:build unix

package ledger

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func verifyFileOwnershipAndModeUnix(path string, fi os.FileInfo) error {
	return verifyFileOwnershipAndModeWithUID(path, fi, os.Geteuid())
}

func verifyFileOwnershipAndModeWithUID(path string, fi os.FileInfo, uid int) error {
	if uid >= 0 {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if int64(st.Uid) != int64(uid) && st.Uid != 0 {
				return fmt.Errorf("%w: %q owned by uid %d (expected %d)", ErrUnsafeLedger, path, st.Uid, uid)
			}
		}
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %q is group/world writable (mode %04o)", ErrUnsafeLedger, path, fi.Mode().Perm())
	}
	return nil
}

// chmodFileNoFollow opens dir via os.OpenRoot and name with O_NOFOLLOW, verifies
// it is a regular file with unchanged inode, and applies mode via f.Chmod.
func chmodFileNoFollow(dir, name string, mode os.FileMode) error {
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
		return fmt.Errorf("%w: ledger file %q", ErrSymlinkRefused, name)
	}
	if !lfi.Mode().IsRegular() {
		return fmt.Errorf("%w: %q is not a regular file", ErrUnsafeLedger, name)
	}

	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return fmt.Errorf("%w: ledger file %q", ErrSymlinkRefused, name)
		}
		return err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %q is not a regular file", ErrUnsafeLedger, name)
	}
	if !os.SameFile(lfi, fi) {
		return fmt.Errorf("%w: %q changed concurrently during chmod", ErrUnsafeLedger, name)
	}
	return f.Chmod(mode)
}
