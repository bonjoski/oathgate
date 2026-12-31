package ledger

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenContext_SpecialCharsAndHardenedMode(t *testing.T) {
	base := t.TempDir()
	sub := filepath.Join(base, "dir with spaces #?%")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbPath := filepath.Join(sub, "ledger.db")

	store, err := OpenContext(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("OpenContext with special chars in path: %v", err)
	}
	defer func() { _ = store.Close() }()

	if runtime.GOOS != "windows" {
		fi, serr := os.Lstat(dbPath)
		if serr != nil {
			t.Fatalf("lstat db: %v", serr)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected db mode 0600, got %04o", fi.Mode().Perm())
		}
	}
}
