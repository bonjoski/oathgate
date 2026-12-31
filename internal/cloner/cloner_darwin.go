//go:build darwin

package cloner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type darwinCloner struct{}

// New returns the platform-optimized CoW Cloner (APFS clonefile(2) on macOS).
func New() Cloner {
	return &darwinCloner{}
}

func (c *darwinCloner) BackendName() string {
	return BackendAPFSClonefile
}

func (c *darwinCloner) CloneTree(ctx context.Context, srcRoot, dstRoot string, opts CloneOptions) (*CloneStats, error) {
	opts = normalizeOpts(opts)
	rep, err := ValidateTree(ctx, srcRoot, opts)
	if err != nil {
		return nil, err
	}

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

	topNeedsSelective := selectiveTopDirs(rep.skippedRelHits)
	entries, err := os.ReadDir(realSrc)
	if err != nil {
		return nil, err
	}

	usedAPFS := false
	usedFallback := false
	for _, e := range entries {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		name := e.Name()
		if opts.SkipTop[name] || MatchesExcludedPath(name, opts.ExcludedPaths) {
			continue
		}
		srcEntry := filepath.Join(realSrc, name)
		dstEntry := filepath.Join(realDst, name)

		if topNeedsSelective[name] {
			if cerr := cloneSelectiveSubdir(ctx, name, srcEntry, dstEntry, opts, rep.skippedRelHits); cerr != nil {
				return nil, cerr
			}
			usedFallback = true
			continue
		}

		// O(1) APFS clonefile(2) with CLONE_NOFOLLOW — never dereferences symlinks.
		if cerr := unix.Clonefile(srcEntry, dstEntry, unix.CLONE_NOFOLLOW); cerr == nil {
			usedAPFS = true
			continue
		} else if errors.Is(cerr, syscall.EXDEV) || errors.Is(cerr, syscall.ENOTSUP) || errors.Is(cerr, syscall.EOPNOTSUPP) {
			// Cross-volume or non-APFS filesystem: fall back cleanly to OpenRoot copy.
			return copyTreeSafe(ctx, realSrc, realDst, opts, rep, nil, "")
		} else {
			return nil, fmt.Errorf("clonefile(%q -> %q): %w", name, dstEntry, cerr)
		}
	}

	if err := stripSpecialBitsInRoot(realDst, rep.specialBitPaths); err != nil {
		return nil, err
	}

	backend := BackendAPFSClonefile
	if !usedAPFS && usedFallback {
		backend = BackendCopyFallback
	}
	return &CloneStats{
		Backend:        backend,
		EntriesCloned:  rep.entries,
		BytesLogical:   rep.bytesLogical,
		SetuidStripped: len(rep.specialBitPaths),
	}, nil
}

// selectiveTopDirs returns top-level directory names that contain skipped relative paths
// (such as .git/index.lock) and must be cloned via safe tree copy rather than O(1) clonefile.
func selectiveTopDirs(skipped map[string]bool) map[string]bool {
	out := make(map[string]bool)
	for rel := range skipped {
		top := rel
		if idx := firstSlash(rel); idx > 0 {
			top = rel[:idx]
		}
		out[top] = true
	}
	return out
}

func cloneSelectiveSubdir(ctx context.Context, name, srcEntry, dstEntry string, opts CloneOptions, skippedHits map[string]bool) error {
	subOpts := opts
	subOpts.SkipTop = map[string]bool{}
	subOpts.SkipRel = mergeSkipMaps(rebaseSkipRel(opts.SkipRel, name), rebaseSkipRel(skippedHits, name))
	subOpts.ExcludedPaths = rebaseExcludedPaths(opts.ExcludedPaths, name)
	subRep, err := ValidateTree(ctx, srcEntry, subOpts)
	if err != nil {
		return err
	}
	_, err = copyTreeSafe(ctx, srcEntry, dstEntry, subOpts, subRep, nil, "")
	return err
}

// stripSpecialBitsInRoot unconditionally clears setuid/setgid/sticky bits from cloned entries via os.OpenRoot.
func stripSpecialBitsInRoot(realDst string, specialBitPaths []string) error {
	if len(specialBitPaths) == 0 {
		return nil
	}
	dRoot, err := os.OpenRoot(realDst)
	if err != nil {
		return err
	}
	for _, rel := range specialBitPaths {
		fi, serr := dRoot.Lstat(rel)
		if serr != nil {
			_ = dRoot.Close()
			return fmt.Errorf("lstat %q for special-bit strip: %w", rel, serr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			_ = dRoot.Close()
			return fmt.Errorf("%w: unexpected symlink %q during special-bit strip", ErrEscapingSymlink, rel)
		}
		if cerr := dRoot.Chmod(rel, stripSpecialMode(fi.Mode())); cerr != nil {
			_ = dRoot.Close()
			return fmt.Errorf("chmod %q for special-bit strip: %w", rel, cerr)
		}
	}
	return dRoot.Close()
}

func firstSlash(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return i
		}
	}
	return -1
}

func rebaseSkipRel(m map[string]bool, prefix string) map[string]bool {
	out := make(map[string]bool)
	p := prefix + "/"
	for k, v := range m {
		if v && len(k) > len(p) && k[:len(p)] == p {
			out[k[len(p):]] = true
		}
	}
	return out
}

func mergeSkipMaps(a, b map[string]bool) map[string]bool {
	out := make(map[string]bool, len(a)+len(b))
	for k, v := range a {
		if v {
			out[k] = true
		}
	}
	for k, v := range b {
		if v {
			out[k] = true
		}
	}
	return out
}

func rebaseExcludedPaths(patterns []string, prefix string) []string {
	if len(patterns) == 0 {
		return nil
	}
	var out []string
	p := prefix + "/"
	for _, raw := range patterns {
		pat := strings.TrimPrefix(path.Clean(strings.TrimSuffix(strings.TrimSpace(filepath.ToSlash(raw)), "/")), "./")
		if pat == "" || pat == "." {
			continue
		}
		if !strings.Contains(pat, "/") {
			out = append(out, pat)
			continue
		}
		if strings.HasPrefix(pat, p) {
			out = append(out, strings.TrimPrefix(pat, p))
		}
	}
	return out
}
