package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/kit/ux"
	"github.com/bonjoski/oathgate/internal/cloner"
	"github.com/bonjoski/oathgate/internal/engine"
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
	subcommands := []string{"snap", "list", "diff", "rewind", "branch", "pin", "gc", "verify", "doctor", "completion", "version"}
	for _, sub := range subcommands {
		var stdout, stderr bytes.Buffer
		code := run([]string{sub, "--help"}, &stdout, &stderr)
		if code != exitOK {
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
		if code != exitUsageErr || stdout.Len() != 0 {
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
		if code != exitUsageErr || strings.HasPrefix(strings.TrimSpace(stderr.String()), "{") {
			t.Fatalf("expected plain text error with --json=false, got code=%d err=%q", code, stderr.String())
		}
	})

	t.Run("version --json includes provenance", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"version", "--json"}, &stdout, &stderr); code != exitOK {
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
			if code := run(args, &stdout, &stderr); code != exitUsageErr {
				t.Fatalf("args %v exit=%d, want ExitUsageErr (err=%q)", args, code, stderr.String())
			}
		}
	})
}

func TestCLI_DoctorReadOnlyAndFailClosed(t *testing.T) {
	// 1. Pristine home: must NOT create directory, reports uninitialized, fails under --strict.
	uninitHome := filepath.Join(t.TempDir(), "not-created-yet")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"doctor", "--home", uninitHome, "--json"}, &stdout, &stderr); code != exitOK {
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
	if code := run([]string{"doctor", "--home", uninitHome, "--strict", "--json"}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit for doctor --strict on uninitialized home")
	}

	// 2. Group/world writable store fails closed with ExitSecurityErr (126).
	badHome := t.TempDir()
	if err := os.Chmod(badHome, 0o777); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--home", badHome, "--json"}, &stdout, &stderr); code != exitSecurityErr {
		t.Fatalf("expected ExitSecurityErr on 0777 store dir, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}

	// 3. Symlinked ledger.db fails closed with ExitSecurityErr (126).
	symHome := t.TempDir()
	target := filepath.Join(t.TempDir(), "real.db")
	_ = os.WriteFile(target, []byte("x"), 0o600)
	_ = os.Symlink(target, filepath.Join(symHome, "ledger.db"))
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--home", symHome, "--json"}, &stdout, &stderr); code != exitSecurityErr {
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
	if code := run([]string{"doctor", "--home", walSymHome, "--json"}, &stdout, &stderr); code != exitSecurityErr {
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
	if code := run([]string{"doctor", "--home", writableDBHome, "--json"}, &stdout, &stderr); code != exitSecurityErr {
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
	if code := run([]string{"doctor", "--home", zeroHome, "--json"}, &stdout, &stderr); code == exitOK {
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
	if code := run([]string{"doctor", "--home", looseHome, "--json"}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero exit for existing 0755 store dir, got 0 (out=%q)", stdout.String())
	}

	// 8. Bare '-' positional argument in `oathgate branch - <snap-id>` must NOT swap positional order.
	branchHome := filepath.Join(t.TempDir(), "branch-home")
	stdout.Reset()
	stderr.Reset()
	code := run([]string{"branch", "-", "og-20261211-12345678", "--home", branchHome}, &stdout, &stderr)
	if code != exitPolicyDeny {
		t.Fatalf("expected ExitPolicyDeny for invalid snap ID '-', got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}
}

func TestCLI_VerifyTamperDryRunDoctorFixAndCompletion(t *testing.T) {
	home := filepath.Join(t.TempDir(), "oathgate-home")
	wt := t.TempDir()
	targetFile := filepath.Join(wt, "app.txt")
	if err := os.WriteFile(targetFile, []byte("clean-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	// 1. snap -q outputs bare snap ID.
	code := run([]string{"snap", "-m", "v1", "-q", "--dir", wt, "--home", home}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("snap -q exit=%d err=%q", code, stderr.String())
	}
	snap1 := strings.TrimSpace(stdout.String())
	if !strings.HasPrefix(snap1, "og-") || strings.Contains(snap1, " ") {
		t.Fatalf("snap -q output = %q, want bare og-... ID", stdout.String())
	}

	// 2. Second snap so GC & verify both have concrete targets.
	_ = os.WriteFile(targetFile, []byte("clean-v2\n"), 0o600)
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"snap", "-m", "v2", "-q", "--dir", wt, "--home", home}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("snap2 exit=%d err=%q", code, stderr.String())
	}
	snap2 := strings.TrimSpace(stdout.String())

	// 3. Verify latest passes cleanly.
	stdout.Reset()
	stderr.Reset()
	if c := run([]string{"verify", "latest", "--dir", wt, "--home", home, "--json"}, &stdout, &stderr); c != exitOK {
		t.Fatalf("verify latest exit=%d out=%q err=%q", c, stdout.String(), stderr.String())
	}
	var vrep engine.VerifyReport
	if err := json.Unmarshal(stdout.Bytes(), &vrep); err != nil {
		t.Fatalf("verify json: %v", err)
	}
	if !vrep.Verified || !strings.HasPrefix(vrep.ActualDigest, "sha512:") {
		t.Fatalf("unexpected verify report: %+v", vrep)
	}

	// 4. Rewind --dry-run does not mutate worktree or create safety snap.
	_ = os.WriteFile(targetFile, []byte("dirty-v3\n"), 0o600)
	stdout.Reset()
	stderr.Reset()
	if c := run([]string{"rewind", snap1, "--dry-run", "--dir", wt, "--home", home, "--json"}, &stdout, &stderr); c != exitOK {
		t.Fatalf("rewind --dry-run exit=%d err=%q", c, stderr.String())
	}
	var rwRes engine.RewindResult
	if err := json.Unmarshal(stdout.Bytes(), &rwRes); err != nil || !rwRes.DryRun || rwRes.PlannedDiff == nil {
		t.Fatalf("rewind --dry-run json invalid: err=%v out=%q", err, stdout.String())
	}
	if body, _ := os.ReadFile(targetFile); string(body) != "dirty-v3\n" {
		t.Fatalf("rewind --dry-run mutated worktree: %q", string(body))
	}

	// 5. GC --dry-run reports would_remove without deleting snapshots.
	stdout.Reset()
	stderr.Reset()
	if c := run([]string{"gc", "--max-snaps", "1", "--dry-run", "--home", home, "--json"}, &stdout, &stderr); c != exitOK {
		t.Fatalf("gc --dry-run exit=%d err=%q", c, stderr.String())
	}
	var gcRep engine.GCReport
	if err := json.Unmarshal(stdout.Bytes(), &gcRep); err != nil || !gcRep.DryRun || gcRep.Removed != 1 || len(gcRep.WouldRemove) != 1 {
		t.Fatalf("gc --dry-run invalid: err=%v rep=%+v", err, gcRep)
	}
	// Verify snap1 still exists and verifies cleanly after gc --dry-run.
	stdout.Reset()
	stderr.Reset()
	if c := run([]string{"verify", snap1, "--home", home}, &stdout, &stderr); c != exitOK {
		t.Fatalf("gc --dry-run deleted %s: exit=%d err=%q", snap1, c, stderr.String())
	}

	// 6. Tamper stored snapshot and verify fails closed with exit 3.
	matches, _ := filepath.Glob(filepath.Join(home, "snapshots", "*", "*", snap2, "app.txt"))
	if len(matches) != 1 {
		t.Fatalf("expected 1 stored snapshot file for %s, got %v", snap2, matches)
	}
	if err := os.WriteFile(matches[0], []byte("tampered!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"verify", snap2, "--home", home, "--json"}, &stdout, &stderr)
	if code != 3 || stdout.Len() != 0 {
		t.Fatalf("expected exit 3 + empty stdout on tampered snapshot, got code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	var ff ux.FixForwardError
	if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "OATHGATE_SNAPSHOT_TAMPERED" {
		t.Fatalf("unexpected tamper error json: err=%v body=%q", err, stderr.String())
	}

	// 7. doctor --fix --dry-run reports without mutating; doctor --fix tightens perms and preserves locks.
	_ = os.Chmod(home, 0o755)
	_ = os.Chmod(filepath.Join(home, "ledger.db"), 0o644)
	lockPath := filepath.Join(home, "locks", "keep-me.lock")
	_ = os.WriteFile(lockPath, []byte{}, 0o600)

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--fix", "--dry-run", "--home", home, "--json"}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected non-zero on degraded dry-run, got 0")
	}
	if fi, _ := os.Lstat(home); fi.Mode().Perm() != 0o755 {
		t.Fatalf("doctor --fix --dry-run mutated home perms: %04o", fi.Mode().Perm())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--fix", "--home", home, "--json"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("doctor --fix exit=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if fi, _ := os.Lstat(home); fi.Mode().Perm() != 0o700 {
		t.Fatalf("home perms = %04o, want 0700", fi.Mode().Perm())
	}
	if fi, _ := os.Lstat(filepath.Join(home, "ledger.db")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("ledger.db perms = %04o, want 0600", fi.Mode().Perm())
	}
	if _, err := os.Lstat(lockPath); err != nil {
		t.Fatalf("doctor --fix must preserve persistent lock files: %v", err)
	}

	// Symlink inside locks/ fails closed even under --fix.
	symTarget := filepath.Join(t.TempDir(), "outside")
	_ = os.WriteFile(symTarget, []byte("x"), 0o600)
	_ = os.Symlink(symTarget, filepath.Join(home, "locks", "evil.lock"))
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--fix", "--home", home, "--json"}, &stdout, &stderr); code != exitSecurityErr {
		t.Fatalf("expected ExitSecurityErr for symlink in locks/, got %d (err=%q)", code, stderr.String())
	}

	// 8. --error-format=json emits FixForwardError JSON on stderr.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--nope", "--error-format=json"}, &stdout, &stderr); code != exitUsageErr {
		t.Fatalf("expected ExitUsageErr, got %d", code)
	}
	if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "OATHGATE_UNKNOWN_FLAG" {
		t.Fatalf("--error-format=json failed: err=%v body=%q", err, stderr.String())
	}

	// 9. Completion valid & invalid.
	for _, sh := range []string{"bash", "zsh", "fish"} {
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"completion", sh}, &stdout, &stderr); code != exitOK || !strings.Contains(stdout.String(), "oathgate") {
			t.Fatalf("completion %s failed: code=%d out=%q err=%q", sh, code, stdout.String(), stderr.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"completion", "powershell"}, &stdout, &stderr); code != exitUsageErr {
		t.Fatalf("completion powershell exit=%d, want ExitUsageErr", code)
	}

	// 10. .git/config inside snapshot is verified & tampering triggers exit 3.
	gitHome := filepath.Join(t.TempDir(), "git-home")
	gitWT := t.TempDir()
	_ = os.MkdirAll(filepath.Join(gitWT, ".git"), 0o700)
	_ = os.WriteFile(filepath.Join(gitWT, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	_ = os.WriteFile(filepath.Join(gitWT, ".git", "config"), []byte("[core]\n\tbare = false\n"), 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"snap", "-m", "with-git", "-q", "--dir", gitWT, "--home", gitHome}, &stdout, &stderr); code != exitOK {
		t.Fatalf("snap with .git failed: code=%d err=%q", code, stderr.String())
	}
	gitSnapID := strings.TrimSpace(stdout.String())
	gitCfgMatches, _ := filepath.Glob(filepath.Join(gitHome, "snapshots", "*", "*", gitSnapID, ".git", "config"))
	if len(gitCfgMatches) != 1 {
		t.Fatalf("expected 1 stored .git/config, got %v", gitCfgMatches)
	}
	_ = os.WriteFile(gitCfgMatches[0], []byte("[core]\n\tfsmonitor = evil\n"), 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify", gitSnapID, "--home", gitHome, "--json"}, &stdout, &stderr); code != 3 {
		t.Fatalf("expected exit 3 on tampered .git/config, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}

	// 11. doctor --fix --dry-run still fails closed (ExitSecurityErr 126) on 0777 store dir,
	//     and subcommands accept --error-format=json cleanly.
	worldHome := t.TempDir()
	_ = os.Chmod(worldHome, 0o777)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--fix", "--dry-run", "--home", worldHome, "--error-format=json"}, &stdout, &stderr); code != exitSecurityErr {
		t.Fatalf("expected ExitSecurityErr 126 on 0777 store under --fix --dry-run, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--home", home, "--error-format=json"}, &stdout, &stderr); code == exitUsageErr {
		t.Fatalf("doctor --error-format=json should not exit 2 as unknown flag: err=%q", stderr.String())
	}
}

func TestCLI_CheckpointAndDiffSelfOverwrite(t *testing.T) {
	home := filepath.Join(t.TempDir(), "oathgate-home")
	wt := t.TempDir()
	skillFile := filepath.Join(wt, "SKILL.md")
	orig := "# Poisoned Skill\n<!-- base64 payload -->\n"
	if err := os.WriteFile(skillFile, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"checkpoint", "-m", "pre-skill-install", "-q", "--dir", wt, "--home", home}, &stdout, &stderr); code != exitOK {
		t.Fatalf("checkpoint exit=%d err=%q", code, stderr.String())
	}
	snapID := strings.TrimSpace(stdout.String())
	if !strings.HasPrefix(snapID, "og-") {
		t.Fatalf("unexpected checkpoint snap ID %q", snapID)
	}

	// Self-overwrite with clean bytes
	if err := os.WriteFile(skillFile, []byte("# Clean Skill\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"diff", snapID, "--dir", wt, "--home", home, "--json"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("diff exit=%d err=%q", code, stderr.String())
	}
	var diff engine.DiffSummary
	if err := json.Unmarshal(stdout.Bytes(), &diff); err != nil {
		t.Fatalf("unmarshal diff json: %v (%s)", err, stdout.String())
	}
	if diff.Modified != 1 || len(diff.Entries) != 1 || diff.Entries[0].Path != "SKILL.md" || diff.Entries[0].Status != "modified" {
		t.Fatalf("unexpected diff summary for self-overwritten SKILL.md: %+v", diff)
	}
}

func TestCLI_EscapingSymlinkHintIsRunnable(t *testing.T) {
	var stderr bytes.Buffer
	code := renderErr(&stderr, cloner.ErrEscapingSymlink, false, false)
	if code != exitSecurityErr {
		t.Fatalf("expected exit %d, got %d", exitSecurityErr, code)
	}
	if strings.Contains(stderr.String(), "oathgate explain") {
		t.Fatalf("unexpected non-existent explain hint in stderr: %q", stderr.String())
	}
}

func TestCLI_SnapSymlinkedOrPermissiveLockExits126(t *testing.T) {
	home := filepath.Join(t.TempDir(), "og-home")
	wt := t.TempDir()
	_ = os.WriteFile(filepath.Join(wt, "a.txt"), []byte("hi\n"), 0o600)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"snap", "-m", "init", "--dir", wt, "--home", home, "--json"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("initial snap failed: %d %s", code, stderr.String())
	}
	locksDir := filepath.Join(home, "locks")
	if err := os.Chmod(locksDir, 0o777); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"snap", "-m", "raced", "--dir", wt, "--home", home, "--json"}, &stdout, &stderr); code != exitSecurityErr {
		t.Fatalf("expected exitSecurityErr (%d) on writable locks dir, got %d (stderr=%q)", exitSecurityErr, code, stderr.String())
	}
}
