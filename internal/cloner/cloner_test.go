package cloner

import (
	"runtime"
	"testing"
)

func TestMatchesExcludedPath_CanonicalAndDirectories(t *testing.T) {
	patterns := []string{".git/config", "././.env", "secrets/", "a//b", "*.pem"}

	for _, rel := range []string{".git/config", ".env", "secrets/prod.env", "secrets/nested/key.txt", "a/b", "a/b/c.txt", "certs/server.pem"} {
		if !MatchesExcludedPath(rel, patterns) {
			t.Fatalf("expected %q to match excluded patterns %v", rel, patterns)
		}
	}

	for _, rel := range []string{"main.go", "secrets_backup/ok.txt", "a/c.txt", ".gitignore"} {
		if MatchesExcludedPath(rel, patterns) {
			t.Fatalf("did not expect %q to match excluded patterns %v", rel, patterns)
		}
	}

	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		if !MatchesExcludedPath("SECRET.PEM", patterns) {
			t.Fatalf("expected case-insensitive match for SECRET.PEM on %s", runtime.GOOS)
		}
	}
}
