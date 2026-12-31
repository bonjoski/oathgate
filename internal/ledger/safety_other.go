//go:build !unix

package ledger

import "os"

func verifyFileOwnershipAndModeUnix(_ string, _ os.FileInfo) error { return nil }

func chmodFileNoFollow(_, _ string, _ os.FileMode) error { return nil }
