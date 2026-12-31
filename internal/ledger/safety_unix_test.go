//go:build unix

package ledger

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyFileOwnershipAndModeWithUID_NegativeUIDStillEnforcesMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ledger.db")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if err := verifyFileOwnershipAndModeWithUID(p, fi, -1); !errors.Is(err, ErrUnsafeLedger) {
		t.Fatalf("expected ErrUnsafeLedger for 0666 mode even with uid < 0, got %v", err)
	}
}
