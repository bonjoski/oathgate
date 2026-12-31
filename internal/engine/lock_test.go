//go:build unix

package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bonjoski/oathgate/internal/ledger"
)

func TestLockWorktree_RespectsContextCancellation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &Engine{locksDir: dir}
	unlock, err := e.lockWorktree(context.Background(), "wt-cancel")
	if err != nil {
		t.Fatalf("initial lockWorktree: %v", err)
	}
	defer unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := e.lockWorktree(ctx, "wt-cancel"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on contended lock, got %v", err)
	}
}

func TestLockWorktree_RejectsSymlinkAndRacedWritableLocksDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.lock")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "wt-sym.lock")); err != nil {
		t.Fatal(err)
	}
	e := &Engine{locksDir: dir}
	if _, err := e.lockWorktree(context.Background(), "wt-sym"); !errors.Is(err, ledger.ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused on symlinked lock file, got %v", err)
	}

	// Simulate locksDir raced to 0777 after engine.Open().
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := e.lockWorktree(context.Background(), "wt-open"); !errors.Is(err, ErrUnsafeHomeDir) {
		t.Fatalf("expected ErrUnsafeHomeDir on group/world-writable locksDir, got %v", err)
	}
}
