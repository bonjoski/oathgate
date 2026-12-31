package engine

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/bonjoski/oathgate/internal/cloner"
	"github.com/bonjoski/oathgate/internal/ledger"
	tmredact "github.com/bonjoski/tinmind/pkg/redact"
)

// DiffEntry describes a single changed path between a snapshot and the live worktree.
type DiffEntry struct {
	Path    string `json:"path"`
	Status  string `json:"status"` // "added" | "modified" | "deleted"
	Preview string `json:"preview,omitempty"`
}

// DiffSummary reports secret-redacted differences between snapID and the current worktree.
type DiffSummary struct {
	SnapID   string      `json:"snap_id"`
	Worktree string      `json:"worktree"`
	Added    int         `json:"added"`
	Modified int         `json:"modified"`
	Deleted  int         `json:"deleted"`
	Entries  []DiffEntry `json:"entries"`
}

// Diff compares snapID against worktree, scrubbing all file previews through Tinmind's secret redactor.
func (e *Engine) Diff(ctx context.Context, worktree, snapID string) (*DiffSummary, error) {
	realWT, _, wtID, err := resolveWorktreeIdentity(worktree)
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

	snapFiles, err := indexRegularFiles(snapPath)
	if err != nil {
		return nil, err
	}
	liveFiles, err := indexRegularFiles(realWT)
	if err != nil {
		return nil, err
	}

	sum := &DiffSummary{SnapID: snap.ID, Worktree: realWT}
	sorted := sortedUnionKeys(snapFiles, liveFiles)

	for _, rel := range sorted {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if strings.HasPrefix(rel, ".git/") || strings.HasPrefix(rel, ".oathgate/") || cloner.MatchesExcludedPath(rel, e.cloneOpts.ExcludedPaths) {
			continue
		}
		sHash, inSnap := snapFiles[rel]
		lHash, inLive := liveFiles[rel]

		switch {
		case !inSnap && inLive:
			sum.Added++
			sum.Entries = append(sum.Entries, DiffEntry{
				Path:    rel,
				Status:  "added",
				Preview: redactedPreview(realWT, rel),
			})
		case inSnap && !inLive:
			sum.Deleted++
			sum.Entries = append(sum.Entries, DiffEntry{
				Path:    rel,
				Status:  "deleted",
				Preview: redactedPreview(snapPath, rel),
			})
		case sHash != lHash:
			sum.Modified++
			sum.Entries = append(sum.Entries, DiffEntry{
				Path:    rel,
				Status:  "modified",
				Preview: redactedPreview(realWT, rel),
			})
		}
	}
	return sum, nil
}

func sortedUnionKeys(a, b map[string]string) []string {
	allPaths := make(map[string]struct{}, len(a)+len(b))
	for p := range a {
		allPaths[p] = struct{}{}
	}
	for p := range b {
		allPaths[p] = struct{}{}
	}
	sorted := make([]string, 0, len(allPaths))
	for p := range allPaths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	return sorted
}

// VerifyReport describes CNSA 2.0 SHA-512 integrity verification of a stored snapshot.
type VerifyReport struct {
	SnapID         string `json:"snap_id"`
	Verified       bool   `json:"verified"`
	ExpectedDigest string `json:"expected_digest,omitempty"`
	ActualDigest   string `json:"actual_digest"`
	FileCount      int    `json:"file_count"`
	LegacyNoDigest bool   `json:"legacy_no_digest,omitempty"`
}

// Verify checks the SHA-512 content digest of snapID (or "latest" for worktree) against the ledger.
func (e *Engine) Verify(ctx context.Context, worktree, snapID string) (*VerifyReport, error) {
	var snap *ledger.Snapshot
	trimmed := strings.TrimSpace(snapID)
	if trimmed == "" || trimmed == "latest" {
		_, _, wtID, err := resolveWorktreeIdentity(worktree)
		if err != nil {
			return nil, err
		}
		snap, err = e.resolveSnapForWorktree(ctx, wtID, trimmed)
		if err != nil {
			return nil, err
		}
	} else {
		var err error
		snap, err = e.ledger.Get(ctx, trimmed)
		if err != nil {
			return nil, err
		}
	}

	snapPath, err := e.safeSnapPath(snap)
	if err != nil {
		return nil, err
	}
	actual, count, err := computeSnapshotDigest(snapPath)
	if err != nil {
		return nil, err
	}
	rep := &VerifyReport{
		SnapID:         snap.ID,
		ExpectedDigest: snap.ContentDigest,
		ActualDigest:   actual,
		FileCount:      count,
	}
	if snap.ContentDigest == "" {
		rep.Verified = true
		rep.LegacyNoDigest = true
		return rep, nil
	}
	if actual != snap.ContentDigest {
		return rep, fmt.Errorf("%w: snapshot %s expected %s, got %s", ErrSnapshotTampered, snap.ID, snap.ContentDigest, actual)
	}
	rep.Verified = true
	return rep, nil
}

type entryDigest struct {
	rel  string
	line string
}

type digestWalker struct {
	root         *os.Root
	records      []entryDigest
	fileCount    int
	totalEntries int
}

func computeSnapshotDigest(snapDir string) (string, int, error) {
	root, err := os.OpenRoot(snapDir)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = root.Close() }()

	w := &digestWalker{root: root}
	if err := w.walkDir("", 0); err != nil {
		return "", 0, err
	}
	sort.Slice(w.records, func(i, j int) bool { return w.records[i].rel < w.records[j].rel })

	treeHash := sha512.New()
	for _, r := range w.records {
		_, _ = io.WriteString(treeHash, r.line)
	}
	return "sha512:" + hex.EncodeToString(treeHash.Sum(nil)), w.fileCount, nil
}

func (w *digestWalker) walkDir(relDir string, depth int) error {
	if depth > cloner.DefaultMaxDepth {
		return fmt.Errorf("%w (depth %d > %d at %q)", cloner.ErrMaxDepthExceeded, depth, cloner.DefaultMaxDepth, relDir)
	}
	openName := "."
	if relDir != "" {
		openName = relDir
	}
	dirFile, err := w.root.Open(openName)
	if err != nil {
		return err
	}
	entries, rerr := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if rerr != nil {
		return rerr
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if relDir == "" && (name == ".oathgate" || name == ".oathgate.lock") {
			continue
		}
		w.totalEntries++
		if w.totalEntries > cloner.DefaultMaxEntries {
			return fmt.Errorf("%w (%d > %d)", cloner.ErrMaxEntriesExceeded, w.totalEntries, cloner.DefaultMaxEntries)
		}
		rel := name
		if relDir != "" {
			rel = relDir + "/" + name
		}
		if err := w.hashEntry(rel, depth); err != nil {
			return err
		}
	}
	return nil
}

func (w *digestWalker) hashEntry(rel string, depth int) error {
	fi, err := w.root.Lstat(rel)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		target, lerr := w.root.Readlink(rel)
		if lerr != nil {
			return lerr
		}
		linkSum := sha512.Sum512([]byte("symlink:" + target))
		w.records = append(w.records, entryDigest{
			rel:  rel,
			line: fmt.Sprintf("L\x00%s\x00%s\n", rel, hex.EncodeToString(linkSum[:])),
		})
		w.fileCount++
		return nil
	}
	if fi.IsDir() {
		w.records = append(w.records, entryDigest{
			rel:  rel,
			line: fmt.Sprintf("D\x00%s\n", rel),
		})
		return w.walkDir(rel, depth+1)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: non-regular entry %q", cloner.ErrSpecialFileBlocked, rel)
	}
	f, err := w.root.Open(rel)
	if err != nil {
		return err
	}
	fh := sha512.New()
	n, cerr := io.Copy(fh, f)
	_ = f.Close()
	if cerr != nil {
		return cerr
	}
	w.records = append(w.records, entryDigest{
		rel:  rel,
		line: fmt.Sprintf("F\x00%s\x00%d\x00%s\n", rel, n, hex.EncodeToString(fh.Sum(nil))),
	})
	w.fileCount++
	return nil
}

func indexRegularFiles(rootDir string) (map[string]string, error) {
	out := make(map[string]string)
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	totalEntries := 0
	var walk func(relDir string, depth int) error
	walk = func(relDir string, depth int) error {
		if depth > cloner.DefaultMaxDepth {
			return fmt.Errorf("%w (depth %d > %d at %q)", cloner.ErrMaxDepthExceeded, depth, cloner.DefaultMaxDepth, relDir)
		}
		openName := "."
		if relDir != "" {
			openName = relDir
		}
		dirFile, oerr := root.Open(openName)
		if oerr != nil {
			return oerr
		}
		entries, derr := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if derr != nil {
			return derr
		}
		for _, e := range entries {
			name := e.Name()
			if relDir == "" && (name == ".git" || name == ".oathgate" || name == ".fabrial") {
				continue
			}
			totalEntries++
			if totalEntries > cloner.DefaultMaxEntries {
				return fmt.Errorf("%w (%d > %d)", cloner.ErrMaxEntriesExceeded, totalEntries, cloner.DefaultMaxEntries)
			}
			rel := name
			if relDir != "" {
				rel = relDir + "/" + name
			}
			fi, lerr := root.Lstat(rel)
			if lerr != nil {
				continue
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				target, _ := root.Readlink(rel)
				sum := sha512.Sum512([]byte("symlink:" + target))
				out[rel] = hex.EncodeToString(sum[:8])
				continue
			}
			if fi.IsDir() {
				if werr := walk(rel, depth+1); werr != nil {
					return werr
				}
				continue
			}
			if fi.Mode().IsRegular() {
				f, ferr := root.Open(rel)
				if ferr != nil {
					continue
				}
				h := sha512.New()
				_, _ = io.Copy(h, io.LimitReader(f, 8*1024*1024))
				_ = f.Close()
				out[rel] = hex.EncodeToString(h.Sum(nil)[:16])
			}
		}
		return nil
	}
	if err := walk("", 0); err != nil {
		return nil, err
	}
	return out, nil
}

func redactedPreview(rootDir, rel string) string {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return ""
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(rel)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxDiffFileBytes))
	if err != nil || bytes.IndexByte(raw, 0) >= 0 {
		return "<binary>"
	}
	scrubbed := tmredact.ScrubText(string(raw))
	lines := strings.Split(strings.TrimSpace(scrubbed), "\n")
	if len(lines) > 4 {
		lines = lines[:4]
	}
	preview := strings.Join(lines, " | ")
	if len(preview) > 220 {
		preview = preview[:217] + "..."
	}
	return preview
}
