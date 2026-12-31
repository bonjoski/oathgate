package engine

import (
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func ensureSafeDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s is a symlink", ErrUnsafeHomeDir, dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: %s is not a directory", ErrUnsafeHomeDir, dir)
		}
		return verifySafeDirUnix(dir, fi)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	return verifySafeDirUnix(dir, fi)
}

func resolveWorktreeIdentity(worktree string) (realPath, repoHash, wtID string, err error) {
	if strings.TrimSpace(worktree) == "" {
		worktree, err = os.Getwd()
		if err != nil {
			return "", "", "", err
		}
	}
	abs, err := filepath.Abs(worktree)
	if err != nil {
		return "", "", "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "", "", err
	}
	fi, err := os.Stat(real)
	if err != nil || !fi.IsDir() {
		return "", "", "", fmt.Errorf("worktree %q is not a directory", worktree)
	}
	wtSum := sha512.Sum512([]byte(real))
	wtID = hex.EncodeToString(wtSum[:8])

	repoKey := filepath.Base(real)
	repoSum := sha512.Sum512([]byte(repoKey + ":" + real))
	repoHash = hex.EncodeToString(repoSum[:8])
	return real, repoHash, wtID, nil
}

func readBoundedFile(root *os.Root, rel string) ([]byte, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, 64*1024))
}

func readGitHead(dir string) (headSHA, branch string) {
	wtRoot, err := os.OpenRoot(dir)
	if err != nil {
		return "", ""
	}
	defer func() { _ = wtRoot.Close() }()

	fi, err := wtRoot.Lstat(".git")
	if err != nil {
		return "", ""
	}
	gitDir := filepath.Join(dir, ".git")
	if !fi.IsDir() && fi.Mode().IsRegular() {
		// Linked git worktree: `.git` file contains `gitdir: <path>`
		if b, rerr := readBoundedFile(wtRoot, ".git"); rerr == nil {
			line := strings.TrimSpace(string(b))
			if strings.HasPrefix(line, "gitdir:") {
				target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
				if !filepath.IsAbs(target) {
					target = filepath.Join(dir, target)
				}
				gitDir = target
			}
		}
	}

	gitRoot, err := os.OpenRoot(gitDir)
	if err != nil {
		return "", ""
	}
	defer func() { _ = gitRoot.Close() }()

	headBytes, err := readBoundedFile(gitRoot, "HEAD")
	if err != nil {
		return "", ""
	}
	headStr := strings.TrimSpace(string(headBytes))
	if strings.HasPrefix(headStr, "ref: ") {
		ref := strings.TrimSpace(strings.TrimPrefix(headStr, "ref: "))
		branch = strings.TrimPrefix(ref, "refs/heads/")
		if refBytes, rerr := readBoundedFile(gitRoot, ref); rerr == nil {
			headSHA = strings.TrimSpace(string(refBytes))
		}
		return headSHA, branch
	}
	return headStr, "detached"
}

func computeQuickFingerprint(dir, gitHead string) string {
	h := sha512.New()
	_, _ = io.WriteString(h, gitHead)
	entries, err := os.ReadDir(dir)
	if err == nil {
		for _, e := range entries {
			name := e.Name()
			if name == ".oathgate" || name == ".git" {
				continue
			}
			if info, ierr := e.Info(); ierr == nil {
				_, _ = fmt.Fprintf(h, "|%s:%d:%d", name, info.Size(), info.ModTime().UnixNano())
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}
