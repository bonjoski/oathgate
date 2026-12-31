package engine

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/oathgate/internal/cloner"
	"github.com/bonjoski/oathgate/internal/ledger"
	tmredact "github.com/bonjoski/tinmind/pkg/redact"
)

// RewindOptions controls atomic workspace restoration.
type RewindOptions struct {
	Reason        string
	RecordDeadEnd bool
	NoSafetySnap  bool // Default false: ALWAYS takes an automatic pre-rewind safety snapshot!
	DryRun        bool
}

// RewindResult summarizes a completed atomic rewind (or planned --dry-run rewind).
type RewindResult struct {
	RestoredSnapID    string       `json:"restored_snap_id"`
	SafetySnapID      string       `json:"safety_snap_id,omitempty"`
	Worktree          string       `json:"worktree"`
	Backend           string       `json:"backend"`
	DryRun            bool         `json:"dry_run,omitempty"`
	PlannedDiff       *DiffSummary `json:"planned_diff,omitempty"`
	DeadEndRecorded   bool         `json:"dead_end_recorded,omitempty"`
	DeadEndPayload    string       `json:"dead_end_payload,omitempty"`
	TinmindBookmarkID string       `json:"tinmind_trace_id,omitempty"`
}

// Rewind restores worktree atomically to snapID under a per-worktree flock, after verifying
// no active .git/index.lock exists and taking an automatic pre-rewind safety snapshot.
func (e *Engine) Rewind(ctx context.Context, worktree, snapID string, opts RewindOptions) (*RewindResult, error) {
	realWT, repoHash, wtID, err := resolveWorktreeIdentity(worktree)
	if err != nil {
		return nil, err
	}
	snap, err := e.resolveSnapForWorktree(ctx, wtID, snapID)
	if err != nil {
		return nil, err
	}
	snapPath, err := e.safeSnapPath(snap)
	if err != nil {
		return nil, err
	}

	// Refuse fail-closed if git is actively mutating the index.
	if _, lerr := os.Lstat(filepath.Join(realWT, ".git", "index.lock")); lerr == nil {
		return nil, ErrActiveGitLock
	}

	if opts.DryRun {
		planned, derr := e.Diff(ctx, realWT, snap.ID)
		if derr != nil {
			return nil, derr
		}
		return &RewindResult{
			RestoredSnapID:    snap.ID,
			Worktree:          realWT,
			Backend:           e.cloner.BackendName(),
			DryRun:            true,
			PlannedDiff:       planned,
			TinmindBookmarkID: snap.TinmindID,
		}, nil
	}

	unlock, err := e.lockWorktree(ctx, wtID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Re-check .git/index.lock under lock to close TOCTOU window.
	if _, lerr := os.Lstat(filepath.Join(realWT, ".git", "index.lock")); lerr == nil {
		return nil, ErrActiveGitLock
	}

	safetyID, err := e.maybeCreateSafetySnap(ctx, realWT, repoHash, wtID, snap, opts.NoSafetySnap)
	if err != nil {
		return nil, err
	}

	// Stage restored copy in a sibling temp dir on the same filesystem, enforcing CoW & setuid stripping.
	stageDir, err := os.MkdirTemp(filepath.Dir(realWT), ".oathgate-stage-*")
	if err != nil {
		return nil, fmt.Errorf("create sibling staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	cloneStats, err := e.cloner.CloneTree(ctx, snapPath, stageDir, e.cloneOpts)
	if err != nil {
		return nil, fmt.Errorf("stage snapshot %s: %w", snap.ID, err)
	}
	if len(e.cloneOpts.ExcludedPaths) > 0 {
		if perr := preserveExcludedInStage(realWT, stageDir, e.cloneOpts); perr != nil {
			return nil, fmt.Errorf("preserve excluded paths during rewind: %w", perr)
		}
	}

	// Swap staged entries into worktree cleanly (preserving .oathgate & .fabrial).
	if err := swapWorktreeEntries(realWT, stageDir); err != nil {
		return nil, fmt.Errorf("apply staged rewind: %w", err)
	}

	res := &RewindResult{
		RestoredSnapID:    snap.ID,
		SafetySnapID:      safetyID,
		Worktree:          realWT,
		Backend:           cloneStats.Backend,
		TinmindBookmarkID: snap.TinmindID,
	}
	if opts.RecordDeadEnd {
		payload := buildRedactedDeadEndPayload(snap, realWT, opts.Reason, safetyID)
		res.DeadEndPayload = payload
		res.DeadEndRecorded = pushDeadEndToCoppermind(ctx, filepath.Base(realWT), payload)
	}
	return res, nil
}

func (e *Engine) maybeCreateSafetySnap(ctx context.Context, realWT, repoHash, wtID string, snap *ledger.Snapshot, noSafety bool) (string, error) {
	if noSafety {
		return "", nil
	}
	safetyRes, err := e.snapLocked(ctx, realWT, repoHash, wtID, "pre_rewind", SnapOptions{
		Label:      fmt.Sprintf("auto pre-rewind before %s", snap.ID),
		Trigger:    "pre_rewind",
		SkipAutoGC: true,
	}, snap.TinmindID)
	if err != nil {
		return "", fmt.Errorf("create automatic pre-rewind safety snapshot: %w", err)
	}
	return safetyRes.Snapshot.ID, nil
}

// Branch materializes snapID into a brand-new directory targetDir (refusing existing/symlink paths).
func (e *Engine) Branch(ctx context.Context, snapID, targetDir string) (*ledger.Snapshot, error) {
	if err := ledger.ValidateSnapID(snapID); err != nil {
		return nil, err
	}
	snap, err := e.ledger.Get(ctx, snapID)
	if err != nil {
		return nil, err
	}
	snapPath, err := e.safeSnapPath(snap)
	if err != nil {
		return nil, err
	}

	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return nil, err
	}
	if _, lerr := os.Lstat(absTarget); lerr == nil {
		return nil, fmt.Errorf("%w: %s", ErrTargetExists, absTarget)
	}
	if mkErr := os.MkdirAll(filepath.Dir(absTarget), 0o700); mkErr != nil {
		return nil, mkErr
	}
	if _, cerr := e.cloner.CloneTree(ctx, snapPath, absTarget, e.cloneOpts); cerr != nil {
		_ = os.RemoveAll(absTarget)
		return nil, cerr
	}
	return snap, nil
}

func swapWorktreeEntries(realWT, stageDir string) error {
	preserve := map[string]bool{
		".oathgate": true,
		".fabrial":  true,
	}

	// Remove current entries in worktree (except preserved local metadata).
	curEntries, err := os.ReadDir(realWT)
	if err != nil {
		return err
	}
	for _, e := range curEntries {
		if preserve[e.Name()] {
			continue
		}
		if rerr := os.RemoveAll(filepath.Join(realWT, e.Name())); rerr != nil {
			return rerr
		}
	}

	// Atomically move staged entries into place on the same filesystem.
	stagedEntries, err := os.ReadDir(stageDir)
	if err != nil {
		return err
	}
	for _, e := range stagedEntries {
		if preserve[e.Name()] {
			continue
		}
		src := filepath.Join(stageDir, e.Name())
		dst := filepath.Join(realWT, e.Name())
		if rerr := os.Rename(src, dst); rerr != nil {
			return rerr
		}
	}
	return nil
}

func preserveExcludedInStage(realWT, stageDir string, opts cloner.CloneOptions) error {
	sRoot, err := os.OpenRoot(realWT)
	if err != nil {
		return err
	}
	defer func() { _ = sRoot.Close() }()

	dRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return err
	}
	defer func() { _ = dRoot.Close() }()

	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = cloner.DefaultMaxDepth
	}
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = cloner.DefaultMaxEntries
	}
	totalEntries := 0

	var walk func(relDir string, depth int) error
	walk = func(relDir string, depth int) error {
		if depth > maxDepth {
			return fmt.Errorf("%w (depth %d > %d at %q)", cloner.ErrMaxDepthExceeded, depth, maxDepth, relDir)
		}
		openName := "."
		if relDir != "" {
			openName = relDir
		}
		dirFile, derr := sRoot.Open(openName)
		if derr != nil {
			return derr
		}
		entries, rerr := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if rerr != nil {
			return rerr
		}
		for _, entry := range entries {
			name := entry.Name()
			if relDir == "" && (name == ".oathgate" || name == ".oathgate.lock" || name == ".fabrial") {
				continue
			}
			totalEntries++
			if totalEntries > maxEntries {
				return fmt.Errorf("%w (%d > %d)", cloner.ErrMaxEntriesExceeded, totalEntries, maxEntries)
			}
			rel := name
			if relDir != "" {
				rel = relDir + "/" + name
			}
			fi, lerr := sRoot.Lstat(rel)
			if lerr != nil || fi.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if fi.IsDir() {
				if werr := walk(rel, depth+1); werr != nil {
					return werr
				}
				continue
			}
			if !fi.Mode().IsRegular() || !cloner.MatchesExcludedPath(rel, opts.ExcludedPaths) {
				continue
			}
			if cerr := copyExcludedFile(sRoot, dRoot, rel, fi.Mode().Perm()); cerr != nil {
				return cerr
			}
		}
		return nil
	}
	return walk("", 0)
}

func copyExcludedFile(sRoot, dRoot *os.Root, rel string, perm os.FileMode) error {
	if _, serr := dRoot.Lstat(rel); serr == nil {
		return nil
	}
	if dir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rel))); dir != "." && dir != "" {
		if mkErr := dRoot.MkdirAll(dir, 0o700); mkErr != nil {
			return mkErr
		}
	}
	srcFile, err := sRoot.Open(rel)
	if err != nil {
		return err
	}
	dstFile, err := dRoot.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		_ = srcFile.Close()
		return err
	}
	_, copyErr := io.Copy(dstFile, srcFile)
	_ = srcFile.Close()
	if closeErr := dstFile.Close(); copyErr == nil && closeErr != nil {
		return closeErr
	}
	return copyErr
}

func buildRedactedDeadEndPayload(snap *ledger.Snapshot, worktree, reason, safetyID string) string {
	cleanReason := tmredact.ScrubText(strings.TrimSpace(reason))
	if cleanReason == "" {
		cleanReason = "workspace rewound to earlier verified checkpoint"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Oathgate Dead End (%s): rewound workspace %q to snapshot %s (pre-rewind safety snap: %s). Reason: %s",
		time.Now().UTC().Format(time.RFC3339), filepath.Base(worktree), snap.ID, safetyID, cleanReason)
	if snap.TinmindID != "" {
		fmt.Fprintf(&b, " | Tinmind trace: %s", snap.TinmindID)
	}
	return tmredact.ScrubText(b.String())
}

func pushDeadEndToCoppermind(ctx context.Context, repoName, payload string) bool {
	bin, err := exec.LookPath("coppermind")
	if err != nil {
		return false
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	args := []string{"remember", "--category", "dead_end", "--session", "oathgate"}
	if repoName != "" {
		args = append(args, "--tags", "oathgate,"+repoName)
	}
	args = append(args, "--", payload)
	//nolint:gosec // G204: bin is resolved via exec.LookPath("coppermind") with fixed argv slice.
	cmd := exec.CommandContext(cmdCtx, bin, args...)
	return cmd.Run() == nil
}
