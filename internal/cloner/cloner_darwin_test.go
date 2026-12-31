//go:build darwin

package cloner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStripSpecialBitsInRoot_FailsClosedOnMissingPath(t *testing.T) {
	dir := t.TempDir()
	if err := stripSpecialBitsInRoot(dir, []string{"nonexistent-entry"}); err == nil {
		t.Fatal("expected stripSpecialBitsInRoot to fail closed when target entry is missing")
	}

	// Symlink at target path must also fail closed.
	target := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(target, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "link.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := stripSpecialBitsInRoot(dir, []string{"link.txt"}); err == nil {
		t.Fatal("expected stripSpecialBitsInRoot to fail closed on symlink entry")
	}
}
