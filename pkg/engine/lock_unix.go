//go:build unix

package engine

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// VerifySafePathOwnershipAndWritable fails closed if path is owned by a foreign
// non-root UID or has group/world write bits (0o022).
func VerifySafePathOwnershipAndWritable(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	euid := uint32(os.Geteuid())
	if st.Uid != euid && st.Uid != 0 {
		return fmt.Errorf("%w: path %q owned by uid %d (expected %d)", ErrUnsafeHomeDir, path, st.Uid, euid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: path %q is group/world writable (mode %04o)", ErrUnsafeHomeDir, path, fi.Mode().Perm())
	}
	return nil
}

func verifySafeDirUnix(path string, fi os.FileInfo) error {
	return VerifySafePathOwnershipAndWritable(path, fi)
}

func acquireWorktreeLock(lockFile *os.File) error {
	return unix.Flock(int(lockFile.Fd()), unix.LOCK_EX)
}

func releaseWorktreeLock(lockFile *os.File) {
	if lockFile != nil {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
	}
}
