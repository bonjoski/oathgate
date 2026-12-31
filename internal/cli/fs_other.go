//go:build !unix

package cli

import "os"

func chmodDirNoFollow(_ string, _ os.FileMode) error {
	return nil
}

func chmodFileInRoot(_, _ string, _ os.FileMode) error {
	return nil
}
