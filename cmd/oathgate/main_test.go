package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/oathgate/pkg/engine"
	"github.com/bonjoski/tinmind/pkg/ux"
)

func TestCLI_FullLifecycleWithTinmindBookmark(t *testing.T) {
	home := filepath.Join(t.TempDir(), "oathgate-home")
	wt := t.TempDir()
	_ = os.WriteFile(filepath.Join(wt, "hello.txt"), []byte("version-1\n"), 0o600)

	t.Setenv("TINMIND_SESSION_ID", "tm-20261127-a1b2c3d4")

	var stdout, stderr bytes.Buffer

	// 1. Snap with JSON output & auto-captured TINMIND_SESSION_ID.
	code := run([]string{"snap", "-m", "baseline", "--dir", wt, "--home", home, "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("snap exit=%d err=%q", code, stderr.String())
	}
	var snapRes engine.SnapResult
	if err := json.Unmarshal(stdout.Bytes(), &snapRes); err != nil {
		t.Fatalf("unmarshal snap json: %v (%s)", err, stdout.String())
	}
	if snapRes.Snapshot.TinmindID != "tm-20261127-a1b2c3d4" {
		t.Fatalf("expected auto-captured tinmind bookmark, got %q", snapRes.Snapshot.TinmindID)
	}

	// 2. List.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"list", "--dir", wt, "--home", home}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), snapRes.Snapshot.ID) {
		t.Fatalf("list exit=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// 3. Mutate & Diff.
	_ = os.WriteFile(filepath.Join(wt, "hello.txt"), []byte("version-2\n"), 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"diff", "latest", "--dir", wt, "--home", home}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "~1 modified") {
		t.Fatalf("diff exit=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// 4. Branch into parallel directory.
	brDir := filepath.Join(t.TempDir(), "try-b")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"branch", snapRes.Snapshot.ID, brDir, "--home", home}, &stdout, &stderr); code != 0 {
		t.Fatalf("branch exit=%d err=%q", code, stderr.String())
	}
	brBody, _ := os.ReadFile(filepath.Join(brDir, "hello.txt"))
	if string(brBody) != "version-1\n" {
		t.Fatalf("branch content = %q, want version-1", string(brBody))
	}

	// 5. Rewind latest.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"rewind", "latest", "--dir", wt, "--home", home}, &stdout, &stderr); code != 0 {
		t.Fatalf("rewind exit=%d err=%q", code, stderr.String())
	}
	restored, _ := os.ReadFile(filepath.Join(wt, "hello.txt"))
	if string(restored) != "version-1\n" {
		t.Fatalf("rewound content = %q, want version-1", string(restored))
	}

	// 6. Pin, GC, Doctor, Version.
	for _, cmd := range [][]string{
		{"pin", snapRes.Snapshot.ID, "--home", home},
		{"gc", "--home", home, "--json"},
		{"doctor", "--home", home, "--json"},
		{"version"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := run(cmd, &stdout, &stderr); code != 0 {
			t.Fatalf("cmd %v exit=%d err=%q", cmd, code, stderr.String())
		}
	}
}

func TestCLI_HelpStdoutUnknownFlagsAndEnvJSON(t *testing.T) {
	subcommands := []string{"snap", "list", "diff", "rewind", "branch", "pin", "gc", "doctor", "version"}
	for _, sub := range subcommands {
		var stdout, stderr bytes.Buffer
		code := run([]string{sub, "--help"}, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("%s --help exit=%d stderr=%q", sub, code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("%s --help wrote to stderr: %q", sub, stderr.String())
		}
		if !strings.Contains(stdout.String(), "Usage: oathgate "+sub) {
			t.Fatalf("%s --help missing usage header on stdout: %q", sub, stdout.String())
		}
	}

	t.Run("root unknown flag honors OATHGATE_OUTPUT=json", func(t *testing.T) {
		t.Setenv("OATHGATE_OUTPUT", "json")
		var stdout, stderr bytes.Buffer
		code := run([]string{"--bogus-flag"}, &stdout, &stderr)
		if code != ux.ExitUsageErr || stdout.Len() != 0 {
			t.Fatalf("expected ExitUsageErr with empty stdout, got code=%d out=%q err=%q", code, stdout.String(), stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil {
			t.Fatalf("expected JSON FixForwardError, got err=%v body=%q", err, stderr.String())
		}
		if ff.Code != "OATHGATE_UNKNOWN_FLAG" {
			t.Fatalf("code = %q, want OATHGATE_UNKNOWN_FLAG", ff.Code)
		}
	})

	t.Run("last-wins --json=false overrides OATHGATE_OUTPUT=json", func(t *testing.T) {
		t.Setenv("OATHGATE_OUTPUT", "json")
		var stdout, stderr bytes.Buffer
		code := run([]string{"--bogus-flag", "--json=false"}, &stdout, &stderr)
		if code != ux.ExitUsageErr || strings.HasPrefix(strings.TrimSpace(stderr.String()), "{") {
			t.Fatalf("expected plain text error with --json=false, got code=%d err=%q", code, stderr.String())
		}
	})

	t.Run("version --json includes provenance", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"version", "--json"}, &stdout, &stderr); code != ux.ExitOK {
			t.Fatalf("version --json exit=%d err=%q", code, stderr.String())
		}
		var out map[string]string
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("version json: %v", err)
		}
		for _, k := range []string{"tool", "version", "commit", "go_version", "os_arch"} {
			if strings.TrimSpace(out[k]) == "" {
				t.Fatalf("version --json missing %q: %v", k, out)
			}
		}
	})

	t.Run("stray positional args fail closed", func(t *testing.T) {
		cases := [][]string{
			{"snap", "stray"},
			{"list", "stray"},
			{"gc", "stray"},
			{"doctor", "stray"},
			{"version", "stray"},
			{"diff", "id1", "id2"},
			{"rewind", "id1", "id2"},
			{"pin", "id1", "id2"},
			{"branch", "id1", "dir1", "extra"},
		}
		for _, args := range cases {
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr); code != ux.ExitUsageErr {
				t.Fatalf("args %v exit=%d, want ExitUsageErr (err=%q)", args, code, stderr.String())
			}
		}
	})
}

func TestCLI_DoctorReadOnlyAndFailClosed(t *testing.T) {
	// 1. Pristine home: must NOT create directory, reports uninitialized, fails under --strict.
	uninitHome := filepath.Join(t.TempDir(), "not-created-yet")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"doctor", "--home", uninitHome, "--json"}, &stdout, &stderr); code != ux.ExitOK {
		t.Fatalf("doctor uninit exit=%d err=%q", code, stderr.String())
	}
	if _, err := os.Lstat(uninitHome); !os.IsNotExist(err) {
		t.Fatalf("doctor must stay read-only and not create %s", uninitHome)
	}
	var doc map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("doctor uninit json: %v", err)
	}
	if doc["status"] != "uninitialized" {
		t.Fatalf("status = %v, want uninitialized", doc["status"])
	}
	if _, ok := doc["checks"].([]any); !ok {
		t.Fatalf("expected checks[] in doctor json, got %v", doc)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--home", uninitHome, "--strict", "--json"}, &stdout, &stderr); code == ux.ExitOK {
		t.Fatalf("expected non-zero exit for doctor --strict on uninitialized home")
	}

	// 2. Group/world writable store fails closed with ExitSecurityErr (126).
	badHome := t.TempDir()
	if err := os.Chmod(badHome, 0o777); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--home", badHome, "--json"}, &stdout, &stderr); code != ux.ExitSecurityErr {
		t.Fatalf("expected ExitSecurityErr on 0777 store dir, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}

	// 3. Symlinked ledger.db fails closed with ExitSecurityErr (126).
	symHome := t.TempDir()
	target := filepath.Join(t.TempDir(), "real.db")
	_ = os.WriteFile(target, []byte("x"), 0o600)
	_ = os.Symlink(target, filepath.Join(symHome, "ledger.db"))
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--home", symHome, "--json"}, &stdout, &stderr); code != ux.ExitSecurityErr {
		t.Fatalf("expected ExitSecurityErr on symlinked ledger.db, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}

	// 4. Symlinked ledger.db-shm sidecar fails closed with ExitSecurityErr (126) without touching victim.
	walSymHome := t.TempDir()
	wt := t.TempDir()
	_ = os.WriteFile(filepath.Join(wt, "f.txt"), []byte("ok\n"), 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"snap", "-m", "init", "--dir", wt, "--home", walSymHome}, &stdout, &stderr); code != 0 {
		t.Fatalf("snap setup failed: %d %q", code, stderr.String())
	}
	victim := filepath.Join(t.TempDir(), "victim.txt")
	_ = os.WriteFile(victim, []byte("KEEP-ME"), 0o600)
	_ = os.Remove(filepath.Join(walSymHome, "ledger.db-shm"))
	_ = os.Symlink(victim, filepath.Join(walSymHome, "ledger.db-shm"))
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--home", walSymHome, "--json"}, &stdout, &stderr); code != ux.ExitSecurityErr {
		t.Fatalf("expected ExitSecurityErr on symlinked ledger.db-shm, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}
	if raw, _ := os.ReadFile(victim); string(raw) != "KEEP-ME" {
		t.Fatalf("victim modified through ledger.db-shm symlink: %q", string(raw))
	}

	// 5. Group/world-writable 0666 ledger.db fails closed with ExitSecurityErr and is NOT silently chmodded.
	writableDBHome := t.TempDir()
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"snap", "-m", "init", "--dir", wt, "--home", writableDBHome}, &stdout, &stderr); code != 0 {
		t.Fatalf("snap setup failed: %d %q", code, stderr.String())
	}
	dbFile := filepath.Join(writableDBHome, "ledger.db")
	if err := os.Chmod(dbFile, 0o666); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--home", writableDBHome, "--json"}, &stdout, &stderr); code != ux.ExitSecurityErr {
		t.Fatalf("expected ExitSecurityErr on 0666 ledger.db, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}
	if fi, err := os.Lstat(dbFile); err != nil || fi.Mode().Perm() != 0o666 {
		t.Fatalf("read-only doctor must not chmod ledger.db, got mode=%v err=%v", fi.Mode().Perm(), err)
	}

	// 6. 0-byte truncated ledger.db fails closed (must NOT be silently initialized by read-only doctor).
	zeroHome := t.TempDir()
	zeroDB := filepath.Join(zeroHome, "ledger.db")
	_ = os.WriteFile(zeroDB, nil, 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--home", zeroHome, "--json"}, &stdout, &stderr); code == ux.ExitOK {
		t.Fatalf("expected non-zero exit on 0-byte ledger.db, got 0 (out=%q)", stdout.String())
	}
	if fi, err := os.Lstat(zeroDB); err != nil || fi.Size() != 0 {
		t.Fatalf("read-only doctor mutated 0-byte ledger.db: size=%d err=%v", fi.Size(), err)
	}

	// 7. Existing 0755 store dir fails non-zero (degraded) even without --strict.
	looseHome := t.TempDir()
	_ = os.Chmod(looseHome, 0o755)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--home", looseHome, "--json"}, &stdout, &stderr); code == ux.ExitOK {
		t.Fatalf("expected non-zero exit for existing 0755 store dir, got 0 (out=%q)", stdout.String())
	}

	// 8. Bare '-' positional argument in `oathgate branch - <snap-id>` must NOT swap positional order.
	branchHome := filepath.Join(t.TempDir(), "branch-home")
	stdout.Reset()
	stderr.Reset()
	code := run([]string{"branch", "-", "og-20261211-12345678", "--home", branchHome}, &stdout, &stderr)
	if code != ux.ExitPolicyDeny {
		t.Fatalf("expected ExitPolicyDeny for invalid snap ID '-', got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}
}
