package cloner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	BackendAPFSClonefile = "apfs_clonefile"
	BackendLinuxFIClone  = "linux_ficlone"
	BackendCopyFallback  = "copy_fallback"

	DefaultMaxDepth   = 64
	DefaultMaxEntries = 250_000
)

var (
	ErrEscapingSymlink    = errors.New("oathgate security violation: escaping symlink refused fail-closed")
	ErrSpecialFileBlocked = errors.New("oathgate security violation: special file (FIFO/socket/device) refused fail-closed")
	ErrMaxDepthExceeded   = errors.New("oathgate security violation: directory depth exceeds max_depth limit")
	ErrMaxEntriesExceeded = errors.New("oathgate security violation: workspace entry count exceeds max_entries limit")
	ErrMaxBytesExceeded   = errors.New("oathgate security violation: workspace snapshot size exceeds max_snapshot_bytes limit")
	ErrInvalidRoot        = errors.New("oathgate security violation: invalid source or destination root")
)

// CloneOptions configures fail-closed workspace cloning boundaries.
type CloneOptions struct {
	MaxDepth      int
	MaxEntries    int
	MaxBytes      int64
	SkipTop       map[string]bool // Top-level names to skip (e.g. ".oathgate")
	SkipRel       map[string]bool // Relative slash paths to skip (e.g. ".git/index.lock")
	ExcludedPaths []string        // Policy-configured glob/relative path exclusions
}

// MatchesExcludedPath reports whether rel (or any ancestor directory of rel) matches any worktree-relative exclusion pattern.
func MatchesExcludedPath(rel string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	normRel := strings.TrimPrefix(path.Clean(filepath.ToSlash(rel)), "./")
	if normRel == "." || normRel == "" {
		return false
	}
	caseFold := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	if caseFold {
		normRel = strings.ToLower(normRel)
	}

	// Build ancestor prefixes ("a", "a/b", "a/b/c.txt") so directory patterns like "secrets" or "secrets/"
	// also exclude all descendants consistently across ValidateTree, Diff, and Rewind preservation.
	prefixes := make([]string, 0, 4)
	for i := 0; i < len(normRel); i++ {
		if normRel[i] == '/' {
			prefixes = append(prefixes, normRel[:i])
		}
	}
	prefixes = append(prefixes, normRel)

	for _, raw := range patterns {
		pat := strings.TrimSpace(filepath.ToSlash(raw))
		if pat == "" {
			continue
		}
		pat = strings.TrimSuffix(pat, "/")
		if pat == "" {
			continue
		}
		pat = strings.TrimPrefix(path.Clean(pat), "./")
		if pat == "" || pat == "." {
			continue
		}
		if caseFold {
			pat = strings.ToLower(pat)
		}
		if strings.HasSuffix(pat, "/*") {
			dir := strings.TrimSuffix(pat, "/*")
			for _, p := range prefixes {
				if p == dir {
					return true
				}
			}
		}
		for _, p := range prefixes {
			if pat == p {
				return true
			}
			if !strings.Contains(pat, "/") {
				if ok, _ := path.Match(pat, path.Base(p)); ok {
					return true
				}
				continue
			}
			if ok, _ := path.Match(pat, p); ok {
				return true
			}
		}
	}
	return false
}

// CloneStats reports cloning telemetry and backend used.
type CloneStats struct {
	Backend        string `json:"backend"`
	EntriesCloned  int    `json:"entries_cloned"`
	BytesLogical   int64  `json:"bytes_logical"`
	SetuidStripped int    `json:"setuid_stripped"`
}

// Cloner abstracts OS Copy-on-Write tree cloning.
type Cloner interface {
	BackendName() string
	CloneTree(ctx context.Context, srcRoot, dstRoot string, opts CloneOptions) (*CloneStats, error)
}

// DefaultOptions returns hardened RFC-2026-11-25-62 cloning bounds.
func DefaultOptions() CloneOptions {
	return CloneOptions{
		MaxDepth:   DefaultMaxDepth,
		MaxEntries: DefaultMaxEntries,
		SkipTop: map[string]bool{
			".oathgate":      true,
			".oathgate.lock": true,
		},
		SkipRel: map[string]bool{
			".git/index.lock": true,
		},
	}
}

func normalizeOpts(opts CloneOptions) CloneOptions {
	def := DefaultOptions()
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = def.MaxDepth
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = def.MaxEntries
	}
	if opts.SkipTop == nil {
		opts.SkipTop = def.SkipTop
	}
	if opts.SkipRel == nil {
		opts.SkipRel = def.SkipRel
	}
	return opts
}

type validationReport struct {
	entries         int
	bytesLogical    int64
	specialBitPaths []string // relative slash paths carrying setuid/setgid/sticky
	skippedRelHits  map[string]bool
}

// ValidateTree inspects srcRoot via os.OpenRoot + Lstat without following symlinks,
// rejecting escaping symlinks, FIFOs/sockets/devices, and excessive depth/entry counts.
func ValidateTree(ctx context.Context, srcRoot string, opts CloneOptions) (*validationReport, error) {
	opts = normalizeOpts(opts)
	absSrc, err := filepath.Abs(srcRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRoot, err)
	}
	// Resolve real path of root itself (e.g. /var -> /private/var on macOS) for accurate containment checks.
	realSrc, err := filepath.EvalSymlinks(absSrc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRoot, err)
	}
	fi, err := os.Stat(realSrc)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("%w: %q is not a directory", ErrInvalidRoot, srcRoot)
	}

	root, err := os.OpenRoot(realSrc)
	if err != nil {
		return nil, fmt.Errorf("open source root: %w", err)
	}
	defer func() { _ = root.Close() }()

	rep := &validationReport{
		skippedRelHits: make(map[string]bool),
	}
	if err := walkValidate(ctx, root, realSrc, "", 0, opts, rep); err != nil {
		return nil, err
	}
	return rep, nil
}

func walkValidate(ctx context.Context, root *os.Root, realSrc, relDir string, depth int, opts CloneOptions, rep *validationReport) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if depth > opts.MaxDepth {
		return fmt.Errorf("%w (depth %d > %d at %q)", ErrMaxDepthExceeded, depth, opts.MaxDepth, relDir)
	}

	readPath := realSrc
	if relDir != "" {
		readPath = filepath.Join(realSrc, filepath.FromSlash(relDir))
	}
	entries, err := os.ReadDir(readPath)
	if err != nil {
		return fmt.Errorf("read dir %q: %w", relDir, err)
	}

	for _, entry := range entries {
		name := entry.Name()
		if depth == 0 && (opts.SkipTop[name] || MatchesExcludedPath(name, opts.ExcludedPaths)) {
			continue
		}
		rel := name
		if relDir != "" {
			rel = relDir + "/" + name
		}
		if opts.SkipRel[rel] || MatchesExcludedPath(rel, opts.ExcludedPaths) {
			rep.skippedRelHits[rel] = true
			continue
		}

		rep.entries++
		if rep.entries > opts.MaxEntries {
			return fmt.Errorf("%w (%d > %d)", ErrMaxEntriesExceeded, rep.entries, opts.MaxEntries)
		}

		fi, err := root.Lstat(rel)
		if err != nil {
			return fmt.Errorf("lstat %q: %w", rel, err)
		}
		mode := fi.Mode()

		// Block FIFOs, sockets, and block/char device nodes fail-closed.
		if mode&(os.ModeNamedPipe|os.ModeSocket|os.ModeDevice|os.ModeCharDevice) != 0 {
			return fmt.Errorf("%w: %s (mode %s)", ErrSpecialFileBlocked, rel, mode.String())
		}

		// Record any setuid/setgid/sticky bits so they are unconditionally stripped.
		if mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			rep.specialBitPaths = append(rep.specialBitPaths, rel)
		}

		if mode&os.ModeSymlink != 0 {
			target, err := root.Readlink(rel)
			if err != nil {
				return fmt.Errorf("readlink %q: %w", rel, err)
			}
			if !symlinkContainedInRoot(realSrc, rel, target) {
				return fmt.Errorf("%w: %s -> %s", ErrEscapingSymlink, rel, target)
			}
			continue
		}

		if mode.IsDir() {
			if err := walkValidate(ctx, root, realSrc, rel, depth+1, opts, rep); err != nil {
				return err
			}
			continue
		}

		if mode.IsRegular() {
			rep.bytesLogical += fi.Size()
			if opts.MaxBytes > 0 && rep.bytesLogical > opts.MaxBytes {
				return fmt.Errorf("%w (%d > %d)", ErrMaxBytesExceeded, rep.bytesLogical, opts.MaxBytes)
			}
		}
	}
	return nil
}

// symlinkContainedInRoot checks whether a symlink at rel inside realSrc resolves strictly within realSrc.
func symlinkContainedInRoot(realSrc, rel, target string) bool {
	if strings.TrimSpace(target) == "" || strings.ContainsRune(target, '\x00') {
		return false
	}
	var resolved string
	if filepath.IsAbs(target) {
		resolved = filepath.Clean(target)
	} else {
		parent := filepath.Dir(filepath.Join(realSrc, filepath.FromSlash(rel)))
		resolved = filepath.Clean(filepath.Join(parent, target))
	}
	// If the target exists on disk, also evaluate intermediate symlinks to defeat chained symlink escapes.
	if eval, err := filepath.EvalSymlinks(resolved); err == nil {
		resolved = eval
	}
	r, err := filepath.Rel(realSrc, resolved)
	if err != nil {
		return false
	}
	if r == ".." || strings.HasPrefix(r, ".."+string(os.PathSeparator)) || filepath.IsAbs(r) {
		return false
	}
	return true
}

// stripSpecialMode clears setuid, setgid, and sticky bits while keeping standard rwx permissions.
func stripSpecialMode(m os.FileMode) os.FileMode {
	perm := m.Perm()
	if perm == 0 {
		perm = 0o600
	}
	return perm &^ (os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
}

// copyTreeSafe performs an os.OpenRoot-confined recursive copy with optional per-file CoW hook.
func copyTreeSafe(
	ctx context.Context,
	srcRoot, dstRoot string,
	opts CloneOptions,
	rep *validationReport,
	fileCloneFn func(dstFile, srcFile *os.File) bool,
	cowBackend string,
) (*CloneStats, error) {
	realSrc, err := filepath.EvalSymlinks(srcRoot)
	if err != nil {
		return nil, err
	}
	if mkErr := os.MkdirAll(dstRoot, 0o700); mkErr != nil {
		return nil, mkErr
	}
	realDst, err := filepath.EvalSymlinks(dstRoot)
	if err != nil {
		return nil, err
	}

	sRoot, err := os.OpenRoot(realSrc)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sRoot.Close() }()

	dRoot, err := os.OpenRoot(realDst)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dRoot.Close() }()

	stats := &CloneStats{
		Backend:        BackendCopyFallback,
		EntriesCloned:  rep.entries,
		BytesLogical:   rep.bytesLogical,
		SetuidStripped: len(rep.specialBitPaths),
	}
	usedCoW := false

	copier := &treeCopier{
		ctx:         ctx,
		realSrc:     realSrc,
		sRoot:       sRoot,
		dRoot:       dRoot,
		opts:        opts,
		fileCloneFn: fileCloneFn,
		usedCoW:     &usedCoW,
	}
	if err := copier.copyDir("", 0); err != nil {
		return nil, err
	}
	if usedCoW && cowBackend != "" {
		stats.Backend = cowBackend
	}
	return stats, nil
}

type treeCopier struct {
	ctx         context.Context
	realSrc     string
	sRoot       *os.Root
	dRoot       *os.Root
	opts        CloneOptions
	fileCloneFn func(dstFile, srcFile *os.File) bool
	usedCoW     *bool
}

func (c *treeCopier) copyDir(relDir string, depth int) error {
	if c.ctx.Err() != nil {
		return c.ctx.Err()
	}
	openName := "."
	if relDir != "" {
		openName = relDir
	}
	dirFile, err := c.sRoot.Open(openName)
	if err != nil {
		return err
	}
	entries, rerr := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if rerr != nil {
		return rerr
	}
	for _, e := range entries {
		name := e.Name()
		if depth == 0 && (c.opts.SkipTop[name] || MatchesExcludedPath(name, c.opts.ExcludedPaths)) {
			continue
		}
		rel := name
		if relDir != "" {
			rel = relDir + "/" + name
		}
		if c.opts.SkipRel[rel] || MatchesExcludedPath(rel, c.opts.ExcludedPaths) {
			continue
		}
		if err := c.copyEntry(rel, depth); err != nil {
			return err
		}
	}
	return nil
}

func (c *treeCopier) copyEntry(rel string, depth int) error {
	fi, err := c.sRoot.Lstat(rel)
	if err != nil {
		return err
	}
	mode := fi.Mode()
	if mode&os.ModeSymlink != 0 {
		target, err := c.sRoot.Readlink(rel)
		if err != nil {
			return err
		}
		return c.dRoot.Symlink(target, rel)
	}
	if mode.IsDir() {
		dirPerm := stripSpecialMode(mode) | 0o700
		if err := c.dRoot.Mkdir(rel, dirPerm); err != nil && !os.IsExist(err) {
			return err
		}
		return c.copyDir(rel, depth+1)
	}
	if mode.IsRegular() {
		return c.copyRegularFile(rel, mode)
	}
	return nil
}

func (c *treeCopier) copyRegularFile(rel string, mode os.FileMode) error {
	sf, err := c.sRoot.Open(rel)
	if err != nil {
		return err
	}
	cleanPerm := stripSpecialMode(mode)
	df, err := c.dRoot.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, cleanPerm)
	if err != nil {
		_ = sf.Close()
		return err
	}
	cloned := false
	if c.fileCloneFn != nil {
		cloned = c.fileCloneFn(df, sf)
		if cloned {
			*c.usedCoW = true
		}
	}
	if !cloned {
		if _, err := io.Copy(df, sf); err != nil {
			_ = df.Close()
			_ = sf.Close()
			return err
		}
	}
	if err := df.Chmod(cleanPerm); err != nil {
		_ = df.Close()
		_ = sf.Close()
		return err
	}
	_ = sf.Close()
	return df.Close()
}
