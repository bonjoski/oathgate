//go:build unix

package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/bonjoski/kit/uds"
	"github.com/bonjoski/oathgate/internal/ledger"
)

// VerifySafePathOwnershipAndWritable fails closed if path is owned by a foreign
// non-root UID or has group/world write bits (0o022).
func VerifySafePathOwnershipAndWritable(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	uid := os.Geteuid()
	if uid >= 0 && int64(st.Uid) != int64(uid) && st.Uid != 0 {
		return fmt.Errorf("%w: path %q owned by uid %d (expected %d)", ErrUnsafeHomeDir, path, st.Uid, uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: path %q is group/world writable (mode %04o)", ErrUnsafeHomeDir, path, fi.Mode().Perm())
	}
	return nil
}

func verifySafeDirUnix(path string, fi os.FileInfo) error {
	return VerifySafePathOwnershipAndWritable(path, fi)
}

func lockWorktreeOS(ctx context.Context, lockPath, locksDir string) (func(), error) {
	// Re-verify locksDir fail-closed before calling uds.LockFile (which otherwise auto-chmods 0700).
	if fi, err := os.Lstat(locksDir); err != nil {
		return nil, fmt.Errorf("%w: lstat locks dir %q: %w", ErrUnsafeHomeDir, locksDir, err)
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ledger.ErrSymlinkRefused, locksDir)
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("%w: locks dir %q is not a directory", ErrUnsafeHomeDir, locksDir)
	} else if err := verifySafeDirUnix(locksDir, fi); err != nil {
		return nil, err
	}

	lock, err := uds.LockFile(ctx, lockPath, uds.LockOptions{})
	if err != nil {
		switch {
		case errors.Is(err, uds.ErrSymlink):
			return nil, fmt.Errorf("%w: %w", ledger.ErrSymlinkRefused, err)
		case errors.Is(err, uds.ErrPermTooOpen):
			return nil, fmt.Errorf("%w: %w", ErrUnsafeHomeDir, err)
		default:
			return nil, err
		}
	}
	return func() {
		_ = lock.Unlock()
	}, nil
}
