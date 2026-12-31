//go:build !unix

package engine

import (
	"context"
	"os"
)

// VerifySafePathOwnershipAndWritable is a no-op on non-Unix platforms.
func VerifySafePathOwnershipAndWritable(_ string, _ os.FileInfo) error { return nil }
func verifySafeDirUnix(_ string, _ os.FileInfo) error                  { return nil }
func lockWorktreeOS(_ context.Context, _, _ string) (func(), error)    { return func() {}, nil }
