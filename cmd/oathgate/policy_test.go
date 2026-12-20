package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bonjoski/oathgate/pkg/engine"
	"github.com/bonjoski/oathgate/pkg/epvp"
	"github.com/bonjoski/tinmind/pkg/ux"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithIO([]string{"policy", "manifest", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "oathgate" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" || doc["category"] != "isolation_runtime" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"oathgate","policy":{"require_open_root":true,"deny_symlink_escape":true,"max_snapshots":12}}`)
		code := runWithIO([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"oathgate","policy":{"require_open_root":true,"deny_symlink_escape":true,"max_snapshots":99999}}`)
		code := runWithIO([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != ux.ExitGeneralErr {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithIO([]string{"policy", "validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != ux.ExitUsageErr {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedAndEnforcement(t *testing.T) {
	t.Run("malformed BONJOSKI_POLICY_OATHGATE fails closed at startup", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_OATHGATE", `{"require_open_root":true,"deny_symlink_escape":true,"evil":1}`)
		var stdout, stderr bytes.Buffer
		code := runWithIO([]string{"list", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected ExitPolicyDeny (%d), got %d (stderr=%q)", ux.ExitPolicyDeny, code, stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "OATHGATE_POLICY_INVALID" {
			t.Fatalf("expected OATHGATE_POLICY_INVALID FixForwardError, got err=%v body=%q", err, stderr.String())
		}
	})

	t.Run("oversized BONJOSKI_POLICY_OATHGATE fails closed at startup", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_OATHGATE", strings.Repeat("a", epvp.MaxEnvPolicyBytes+16))
		var stdout, stderr bytes.Buffer
		code := runWithIO([]string{"version", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected ExitPolicyDeny (%d), got %d (stderr=%q)", ux.ExitPolicyDeny, code, stderr.String())
		}
	})

	t.Run("enforces auto_bookmark_on_destructive, max_snapshot_bytes, max_snapshots, and excluded_paths", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "oathgate-home")
		wt := t.TempDir()
		_ = os.MkdirAll(filepath.Join(wt, ".git"), 0o700)
		_ = os.WriteFile(filepath.Join(wt, ".git", "config"), []byte("[core]\n\tbare = false\n"), 0o600)
		_ = os.WriteFile(filepath.Join(wt, "app.go"), []byte("package app\n"), 0o600)
		_ = os.WriteFile(filepath.Join(wt, "secret.pem"), []byte("PRIVATE KEY DATA"), 0o600)

		// Excluded paths (.git/config, *.pem, and directory patterns like "secrets") must NOT be copied into snapshot store.
		_ = os.MkdirAll(filepath.Join(wt, "secrets"), 0o700)
		_ = os.WriteFile(filepath.Join(wt, "secrets", "prod.env"), []byte("TOKEN=supersecret123"), 0o600)
		_ = os.WriteFile(filepath.Join(wt, "SECRET.PEM"), []byte("UPPERCASE PEM"), 0o600)

		t.Setenv("BONJOSKI_POLICY_OATHGATE", `{"require_open_root":true,"deny_symlink_escape":true,"auto_bookmark_on_destructive":true,"max_snapshots":2,"max_snapshot_bytes":1048576,"excluded_paths":[".git/config","*.pem","secrets/"]}`)

		var stdout, stderr bytes.Buffer
		code := runWithIO([]string{"snap", "-m", "snap-1", "--dir", wt, "--home", home, "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("snap-1 exit=%d stderr=%q", code, stderr.String())
		}
		var snap1 engine.SnapResult
		if err := json.Unmarshal(stdout.Bytes(), &snap1); err != nil {
			t.Fatalf("decode snap1: %v", err)
		}

		// Excluded paths (.git/config, *.pem, and secrets/) must NOT be copied into snapshot store.
		snapStoreDir := filepath.Join(home, "snapshots", filepath.FromSlash(snap1.Snapshot.StoreRel))
		if _, err := os.Stat(filepath.Join(snapStoreDir, "secret.pem")); !os.IsNotExist(err) {
			t.Fatalf("secret.pem should be excluded from snapshot store, stat err=%v", err)
		}
		if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
			if _, err := os.Stat(filepath.Join(snapStoreDir, "SECRET.PEM")); !os.IsNotExist(err) {
				t.Fatalf("SECRET.PEM should be excluded from snapshot store on macOS/Windows, stat err=%v", err)
			}
		}
		if _, err := os.Stat(filepath.Join(snapStoreDir, "secrets", "prod.env")); !os.IsNotExist(err) {
			t.Fatalf("secrets/prod.env should be excluded from snapshot store, stat err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(snapStoreDir, ".git", "config")); !os.IsNotExist(err) {
			t.Fatalf(".git/config should be excluded from snapshot store, stat err=%v", err)
		}

		// Diff must also ignore excluded paths (including files inside excluded directories).
		_ = os.WriteFile(filepath.Join(wt, "secret.pem"), []byte("ROTATED KEY DATA"), 0o600)
		_ = os.WriteFile(filepath.Join(wt, "secrets", "prod.env"), []byte("TOKEN=rotated456"), 0o600)
		_ = os.WriteFile(filepath.Join(wt, "app.go"), []byte("package app // v2\n"), 0o600)
		stdout.Reset()
		stderr.Reset()
		code = runWithIO([]string{"diff", snap1.Snapshot.ID, "--dir", wt, "--home", home, "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("diff exit=%d stderr=%q", code, stderr.String())
		}
		if strings.Contains(stdout.String(), "secret.pem") || strings.Contains(stdout.String(), "prod.env") {
			t.Fatalf("excluded path appeared in diff output: %s", stdout.String())
		}

		// auto_bookmark_on_destructive=true must block rewind --no-safety-snap fail-closed.
		stdout.Reset()
		stderr.Reset()
		code = runWithIO([]string{"rewind", snap1.Snapshot.ID, "--no-safety-snap", "--dir", wt, "--home", home, "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected ExitPolicyDeny for --no-safety-snap, got %d (stderr=%q)", code, stderr.String())
		}

		// Regular rewind must restore app.go AND preserve excluded .git/config, secret.pem, and secrets/prod.env in worktree.
		stdout.Reset()
		stderr.Reset()
		code = runWithIO([]string{"rewind", snap1.Snapshot.ID, "--dir", wt, "--home", home, "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("rewind exit=%d stderr=%q", code, stderr.String())
		}
		if _, err := os.Stat(filepath.Join(wt, ".git", "config")); err != nil {
			t.Fatalf(".git/config should be preserved across rewind: %v", err)
		}
		if _, err := os.Stat(filepath.Join(wt, "secret.pem")); err != nil {
			t.Fatalf("secret.pem should be preserved across rewind: %v", err)
		}
		if body, err := os.ReadFile(filepath.Join(wt, "secrets", "prod.env")); err != nil || string(body) != "TOKEN=rotated456" {
			t.Fatalf("secrets/prod.env should be preserved across rewind: body=%q err=%v", string(body), err)
		}

		// max_snapshots=2 must cap retained unpinned snapshots on snap / gc.
		for _, lbl := range []string{"snap-2", "snap-3"} {
			_ = os.WriteFile(filepath.Join(wt, "app.go"), []byte("package app // "+lbl+"\n"), 0o600)
			stdout.Reset()
			stderr.Reset()
			if code := runWithIO([]string{"snap", "-m", lbl, "--dir", wt, "--home", home, "--json"}, nil, &stdout, &stderr); code != ux.ExitOK {
				t.Fatalf("%s exit=%d stderr=%q", lbl, code, stderr.String())
			}
		}
		stdout.Reset()
		stderr.Reset()
		if code := runWithIO([]string{"list", "--dir", wt, "--home", home, "--json"}, nil, &stdout, &stderr); code != ux.ExitOK {
			t.Fatalf("list exit=%d stderr=%q", code, stderr.String())
		}
		var listed []map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &listed); err != nil {
			t.Fatalf("decode list: %v", err)
		}
		if len(listed) > 2 {
			t.Fatalf("expected max_snapshots=2 to cap snapshots, got %d", len(listed))
		}

		// max_snapshot_bytes=1048576 must block >1 MiB worktree snapshot fail-closed.
		_ = os.WriteFile(filepath.Join(wt, "big.bin"), bytes.Repeat([]byte("X"), 1048576+512), 0o600)
		stdout.Reset()
		stderr.Reset()
		code = runWithIO([]string{"snap", "-m", "too-big", "--dir", wt, "--home", home, "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected ExitPolicyDeny for max_snapshot_bytes overflow, got %d (stderr=%q)", code, stderr.String())
		}
	})
}
