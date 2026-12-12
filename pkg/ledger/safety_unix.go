//go:build unix

package ledger

import (
	"fmt"
	"os"
	"syscall"
)

func verifyFileOwnershipAndModeUnix(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	euid := uint32(os.Geteuid())
	if st.Uid != euid && st.Uid != 0 {
		return fmt.Errorf("%w: %q owned by uid %d (expected %d)", ErrUnsafeLedger, path, st.Uid, euid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %q is group/world writable (mode %04o)", ErrUnsafeLedger, path, fi.Mode().Perm())
	}
	return nil
}
