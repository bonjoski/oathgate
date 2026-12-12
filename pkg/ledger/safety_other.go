//go:build !unix

package ledger

import "os"

func verifyFileOwnershipAndModeUnix(_ string, _ os.FileInfo) error { return nil }
