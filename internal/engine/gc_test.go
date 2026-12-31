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

func TestGC_PropagatesErrorOnCorruptSnapshotPath(t *testing.T) {
	home := filepath.Join(t.TempDir(), "oathgate-home")
	wt := t.TempDir()
	if err := os.WriteFile(filepath.Join(wt, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	eng, err := OpenContext(context.Background(), home)
	if err != nil {
		t.Fatalf("OpenContext: %v", err)
	}
	defer func() { _ = eng.Close() }()

	res, err := eng.Snap(context.Background(), wt, SnapOptions{Label: "s1", SkipAutoGC: true})
	if err != nil {
		t.Fatalf("Snap: %v", err)
	}

	// Replace snapshot directory with a symlink so safeSnapPath fails closed with ErrSymlinkRefused.
	snapDir := filepath.Join(eng.snapsDir, filepath.FromSlash(res.Snapshot.StoreRel))
	if rerr := os.RemoveAll(snapDir); rerr != nil {
		t.Fatalf("remove snap dir: %v", rerr)
	}
	if serr := os.Symlink(wt, snapDir); serr != nil {
		t.Fatalf("symlink snap dir: %v", serr)
	}

	rep, gcErr := eng.GC(context.Background(), GCOptions{
		MaxSnapsPerWorktree: 1,
		MaxAge:              1 * time.Nanosecond,
	})
	if !errors.Is(gcErr, ledger.ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused from GC, got %v", gcErr)
	}
	if rep != nil && rep.Removed != 0 {
		t.Fatalf("expected 0 removed when GC fails, got %d", rep.Removed)
	}
}
