package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/oathgate/internal/cloner"
	"github.com/bonjoski/oathgate/internal/ledger"
	tmredact "github.com/bonjoski/tinmind/pkg/redact"
	tmtrace "github.com/bonjoski/tinmind/pkg/trace"
)

const (
	DefaultMaxSnapsPerWorktree = 25
	DefaultMaxAge              = 72 * time.Hour
	DefaultDedupWindow         = 2 * time.Second
	maxDiffFileBytes           = 512 * 1024
)

var (
	ErrUnsafeHomeDir    = errors.New("oathgate security violation: unsafe home/store directory")
	ErrActiveGitLock    = errors.New("oathgate safety guard: active .git/index.lock detected; refusing rewind to avoid git index corruption")
	ErrTargetExists     = errors.New("branch target directory already exists")
	ErrNoSnapshots      = errors.New("no snapshots found for this worktree")
	ErrSnapshotTampered = errors.New("oathgate integrity violation: snapshot SHA-512 digest mismatch")
)

// DefaultHomeDir returns OATHGATE_HOME if set, else ~/.oathgate.
func DefaultHomeDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv("OATHGATE_HOME")); env != "" {
		return filepath.Abs(env)
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("%w: cannot determine home directory", ErrUnsafeHomeDir)
	}
	return filepath.Join(home, ".oathgate"), nil
}

// Engine coordinates CoW snapshots, SQLite WAL DAG metadata, redacted diffs, atomic rewinds,
// branching, GC, and Tinmind/Coppermind integration.
type Engine struct {
	homeDir             string
	snapsDir            string
	locksDir            string
	ledger              *ledger.Store
	cloner              cloner.Cloner
	cloneOpts           cloner.CloneOptions
	maxSnapsPerWorktree int
}

// Open opens or initializes an Oathgate Engine rooted at homeDir (default ~/.oathgate).
func Open(homeDir string) (*Engine, error) {
	return OpenContext(context.Background(), homeDir)
}

// OpenContext opens or initializes an Oathgate Engine rooted at homeDir using ctx for ledger initialization.
func OpenContext(ctx context.Context, homeDir string) (*Engine, error) {
	if strings.TrimSpace(homeDir) == "" {
		var err error
		homeDir, err = DefaultHomeDir()
		if err != nil {
			return nil, err
		}
	}
	absHome, err := filepath.Abs(homeDir)
	if err != nil {
		return nil, err
	}
	if serr := ensureSafeDir(absHome); serr != nil {
		return nil, serr
	}

	snapsDir := filepath.Join(absHome, "snapshots")
	locksDir := filepath.Join(absHome, "locks")
	if serr := ensureSafeDir(snapsDir); serr != nil {
		return nil, serr
	}
	if serr := ensureSafeDir(locksDir); serr != nil {
		return nil, serr
	}

	store, err := ledger.OpenContext(ctx, filepath.Join(absHome, "ledger.db"))
	if err != nil {
		return nil, err
	}
	return &Engine{
		homeDir:   absHome,
		snapsDir:  snapsDir,
		locksDir:  locksDir,
		ledger:    store,
		cloner:    cloner.New(),
		cloneOpts: cloner.DefaultOptions(),
	}, nil
}

// Close closes the underlying SQLite WAL ledger.
func (e *Engine) Close() error {
	if e == nil || e.ledger == nil {
		return nil
	}
	return e.ledger.Close()
}

// HomeDir returns the validated Oathgate home directory.
func (e *Engine) HomeDir() string { return e.homeDir }

// BackendName returns the active OS CoW backend name.
func (e *Engine) BackendName() string { return e.cloner.BackendName() }

// SetCloneOptions overrides cloning limits (e.g. for custom depth/entry bounds in tests).
func (e *Engine) SetCloneOptions(opts cloner.CloneOptions) {
	e.cloneOpts = opts
}

// SetPolicyLimits applies active EPVP policy bounds to snapshot retention, byte caps, and excluded paths.
func (e *Engine) SetPolicyLimits(maxSnaps int, maxBytes int64, excluded []string) {
	if maxSnaps > 0 {
		e.maxSnapsPerWorktree = maxSnaps
	}
	if maxBytes > 0 {
		e.cloneOpts.MaxBytes = maxBytes
	}
	if excluded != nil {
		cp := make([]string, len(excluded))
		copy(cp, excluded)
		e.cloneOpts.ExcludedPaths = cp
	}
}

func (e *Engine) effectiveMaxSnaps() int {
	if e.maxSnapsPerWorktree > 0 {
		return e.maxSnapsPerWorktree
	}
	return DefaultMaxSnapsPerWorktree
}

// SnapOptions configures workspace checkpoint capture.
type SnapOptions struct {
	Label      string
	Trigger    string // "manual" (default), "fabrial_hook", "pre_rewind"
	Pinned     bool
	TinmindID  string
	TinmindSeq uint64
	SkipAutoGC bool
}

// SnapResult wraps the saved Snapshot plus dedup status.
type SnapResult struct {
	Snapshot     ledger.Snapshot `json:"snapshot"`
	Deduplicated bool            `json:"deduplicated,omitempty"`
}

// Snap captures an O(1) CoW snapshot of worktree into ~/.oathgate/snapshots/<repo>/<wt>/<snap_id>.
func (e *Engine) Snap(ctx context.Context, worktree string, opts SnapOptions) (*SnapResult, error) {
	realWT, repoHash, wtID, err := resolveWorktreeIdentity(worktree)
	if err != nil {
		return nil, err
	}
	trigger := strings.TrimSpace(opts.Trigger)
	if trigger == "" {
		trigger = "manual"
	}

	// Capture optional Tinmind trace bookmark from explicit flag or ambient TINMIND_SESSION_ID.
	tmID := strings.TrimSpace(opts.TinmindID)
	if tmID == "" {
		tmID = strings.TrimSpace(os.Getenv("TINMIND_SESSION_ID"))
	}
	if tmID != "" {
		if verr := tmtrace.ValidateTraceID(tmID); verr != nil {
			return nil, fmt.Errorf("invalid tinmind trace ID %q: %w", tmID, verr)
		}
	}

	unlock, err := e.lockWorktree(ctx, wtID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	return e.snapLocked(ctx, realWT, repoHash, wtID, trigger, opts, tmID)
}

func (e *Engine) snapLocked(ctx context.Context, realWT, repoHash, wtID, trigger string, opts SnapOptions, tmID string) (*SnapResult, error) {
	gitHead, gitBranch := readGitHead(realWT)
	fp := computeQuickFingerprint(realWT, gitHead)

	latest, err := e.ledger.LatestForWorktree(ctx, wtID)
	if err != nil {
		return nil, err
	}
	// Rate-limit / dedup automatic hook snapshots if worktree fingerprint is unchanged within 2s.
	if trigger == "fabrial_hook" && latest != nil && latest.Fingerprint == fp && time.Since(latest.CreatedAt) < DefaultDedupWindow {
		return &SnapResult{Snapshot: *latest, Deduplicated: true}, nil
	}

	snapID := ledger.NewSnapID()
	relDir := filepath.ToSlash(filepath.Join(repoHash, wtID, snapID))
	dstDir := filepath.Join(e.snapsDir, repoHash, wtID, snapID)
	if mkErr := os.MkdirAll(filepath.Dir(dstDir), 0o700); mkErr != nil {
		return nil, mkErr
	}

	start := time.Now()
	stats, err := e.cloner.CloneTree(ctx, realWT, dstDir, e.cloneOpts)
	if err != nil {
		_ = os.RemoveAll(dstDir)
		return nil, err
	}
	durMs := time.Since(start).Milliseconds()

	digest, _, err := computeSnapshotDigest(dstDir)
	if err != nil {
		_ = os.RemoveAll(dstDir)
		return nil, fmt.Errorf("compute snapshot digest: %w", err)
	}

	parentID := ""
	if latest != nil {
		parentID = latest.ID
	}

	snap := ledger.Snapshot{
		ID:            snapID,
		ParentID:      parentID,
		RepoHash:      repoHash,
		RepoRoot:      realWT,
		WorktreeID:    wtID,
		Label:         tmredact.ScrubText(opts.Label),
		Trigger:       trigger,
		GitHead:       gitHead,
		GitBranch:     gitBranch,
		CoWBackend:    stats.Backend,
		DurationMs:    durMs,
		EntriesCloned: stats.EntriesCloned,
		BytesLogical:  stats.BytesLogical,
		Pinned:        opts.Pinned,
		TinmindID:     tmID,
		TinmindSeq:    opts.TinmindSeq,
		Fingerprint:   fp,
		ContentDigest: digest,
		StoreRel:      relDir,
		CreatedAt:     time.Now().UTC(),
	}

	// SQLite WAL write occurs outside the filesystem clone to minimize lock hold time.
	if err := e.ledger.Insert(ctx, snap); err != nil {
		_ = os.RemoveAll(dstDir)
		return nil, err
	}

	if !opts.SkipAutoGC {
		_, _ = e.GC(ctx, GCOptions{MaxSnapsPerWorktree: e.effectiveMaxSnaps(), MaxAge: DefaultMaxAge})
	}
	return &SnapResult{Snapshot: snap}, nil
}

// List returns recent snapshots for worktree newest-first.
func (e *Engine) List(ctx context.Context, worktree string, limit int) ([]ledger.Snapshot, error) {
	_, _, wtID, err := resolveWorktreeIdentity(worktree)
	if err != nil {
		return nil, err
	}
	return e.ledger.ListForWorktree(ctx, wtID, limit)
}

// Pin sets or clears the GC pin flag on snapID.
func (e *Engine) Pin(ctx context.Context, snapID string, pinned bool) error {
	return e.ledger.SetPinned(ctx, snapID, pinned)
}

// GCOptions controls snapshot garbage collection bounds.
type GCOptions struct {
	MaxSnapsPerWorktree int
	MaxAge              time.Duration
	DryRun              bool
}

// GCReport summarizes pruned snapshots.
type GCReport struct {
	DryRun      bool     `json:"dry_run,omitempty"`
	Removed     int      `json:"removed"`
	WouldRemove []string `json:"would_remove,omitempty"`
	Kept        int      `json:"kept"`
	Pinned      int      `json:"pinned"`
}

// GC prunes oldest unpinned snapshots exceeding MaxSnapsPerWorktree or MaxAge.
func (e *Engine) GC(ctx context.Context, opts GCOptions) (*GCReport, error) {
	if opts.MaxSnapsPerWorktree <= 0 {
		opts.MaxSnapsPerWorktree = e.effectiveMaxSnaps()
	} else if e.maxSnapsPerWorktree > 0 && opts.MaxSnapsPerWorktree > e.maxSnapsPerWorktree {
		opts.MaxSnapsPerWorktree = e.maxSnapsPerWorktree
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = DefaultMaxAge
	}

	all, err := e.ledger.ListAll(ctx)
	if err != nil {
		return nil, err
	}

	cutoff := time.Now().UTC().Add(-opts.MaxAge)
	countsByWT := make(map[string]int)
	rep := &GCReport{DryRun: opts.DryRun}

	for _, snap := range all {
		if snap.Pinned {
			rep.Pinned++
			rep.Kept++
			continue
		}
		countsByWT[snap.WorktreeID]++
		expired := snap.CreatedAt.Before(cutoff)
		overCap := countsByWT[snap.WorktreeID] > opts.MaxSnapsPerWorktree

		if expired || overCap {
			if opts.DryRun {
				rep.WouldRemove = append(rep.WouldRemove, snap.ID)
				rep.Removed++
			} else {
				p, perr := e.safeSnapPath(&snap)
				if perr != nil {
					if !os.IsNotExist(perr) {
						return rep, fmt.Errorf("resolve snapshot %s for gc: %w", snap.ID, perr)
					}
				} else if rerr := os.RemoveAll(p); rerr != nil {
					return rep, fmt.Errorf("remove snapshot %s directory: %w", snap.ID, rerr)
				}
				if derr := e.ledger.Delete(ctx, snap.ID); derr != nil {
					return rep, fmt.Errorf("delete snapshot %s from ledger: %w", snap.ID, derr)
				}
				rep.Removed++
			}
		} else {
			rep.Kept++
		}
	}
	return rep, nil
}

func (e *Engine) resolveSnapForWorktree(ctx context.Context, wtID, snapID string) (*ledger.Snapshot, error) {
	trimmed := strings.TrimSpace(snapID)
	if trimmed == "" || trimmed == "latest" {
		latest, err := e.ledger.LatestForWorktree(ctx, wtID)
		if err != nil {
			return nil, err
		}
		if latest == nil {
			return nil, ErrNoSnapshots
		}
		return latest, nil
	}
	return e.ledger.Get(ctx, trimmed)
}

func (e *Engine) safeSnapPath(snap *ledger.Snapshot) (string, error) {
	if err := ledger.ValidateSnapID(snap.ID); err != nil {
		return "", err
	}
	rel := filepath.Clean(filepath.FromSlash(snap.StoreRel))
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("invalid snapshot store path %q", snap.StoreRel)
	}
	full := filepath.Join(e.snapsDir, rel)
	// Confine inside snapsDir via os.OpenRoot to block symlinks/traversal.
	root, err := os.OpenRoot(e.snapsDir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	fi, err := root.Lstat(filepath.ToSlash(rel))
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", fmt.Errorf("%w: %s", ledger.ErrSymlinkRefused, full)
	}
	return full, nil
}

func (e *Engine) lockWorktree(ctx context.Context, wtID string) (func(), error) {
	return lockWorktreeOS(ctx, filepath.Join(e.locksDir, wtID+".lock"), e.locksDir)
}
