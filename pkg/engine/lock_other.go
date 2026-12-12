//go:build !unix

package engine

import "os"

// VerifySafePathOwnershipAndWritable is a no-op on non-Unix platforms.
func VerifySafePathOwnershipAndWritable(_ string, _ os.FileInfo) error { return nil }
func verifySafeDirUnix(_ string, _ os.FileInfo) error                  { return nil }
func acquireWorktreeLock(_ *os.File) error                             { return nil }
func releaseWorktreeLock(_ *os.File)                                   {}
