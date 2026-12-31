package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bonjoski/kit/ux"
	"github.com/bonjoski/oathgate/internal/cloner"
	"github.com/bonjoski/oathgate/internal/engine"
	"github.com/bonjoski/oathgate/internal/ledger"
	"github.com/bonjoski/oathgate/pkg/version"
)

type doctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

type doctorState struct {
	overallStatus string
	exitCode      int
	checks        []doctorCheck
}

func cmdDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	home := fs.String("home", "", "override oathgate store directory")
	strict := fs.Bool("strict", false, "fail non-zero on uninitialized, warn, or fail checks")
	fix := fs.Bool("fix", false, "safely tighten store and ledger permissions (0700 dirs, 0600 files)")
	dryRun := fs.Bool("dry-run", false, "preview --fix permission changes without modifying disk")
	dryRunShort := fs.Bool("n", false, "alias for --dry-run")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseOathgateFlags(fs, args, stdout, stderr, "Usage: oathgate doctor [--home <dir>] [--strict] [--fix [--dry-run|-n]] [--json]", "OATHGATE_DOCTOR_FLAGS", "oathgate doctor"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_DOCTOR_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "oathgate doctor [--strict] [--json]", *asJSON, *showWhy)
	}

	absHome, err := resolveDoctorHome(*home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}

	backendName := cloner.New().BackendName()
	st := &doctorState{
		overallStatus: "ok",
		exitCode:      exitOK,
		checks: []doctorCheck{{
			Name:   "cow-backend",
			Status: "pass",
			Detail: fmt.Sprintf("active CoW backend: %s", backendName),
		}},
	}

	if err := inspectStoreAndLedger(ctx, absHome, *fix, *dryRun || *dryRunShort, *strict, st); err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	return renderDoctorOutput(stdout, absHome, backendName, st, *asJSON)
}

func resolveDoctorHome(home string) (string, error) {
	homePath := strings.TrimSpace(home)
	if homePath == "" {
		var err error
		homePath, err = engine.DefaultHomeDir()
		if err != nil {
			return "", err
		}
	}
	return filepath.Abs(homePath)
}

func inspectStoreAndLedger(ctx context.Context, absHome string, fix, isDryRun, strict bool, st *doctorState) error {
	homeFI, statErr := os.Lstat(absHome)
	if os.IsNotExist(statErr) {
		if parentFI, perr := os.Lstat(filepath.Dir(absHome)); perr == nil && parentFI.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ledger.ErrSymlinkRefused, filepath.Dir(absHome))
		}
		st.overallStatus = "uninitialized"
		st.checks = append(st.checks,
			doctorCheck{
				Name:        "store-dir",
				Status:      "skipped",
				Detail:      fmt.Sprintf("%s does not exist yet (will be created 0700 on first snap)", absHome),
				Remediation: "oathgate snap -m \"baseline\"",
			},
			doctorCheck{
				Name:        "ledger-db",
				Status:      "skipped",
				Detail:      "ledger.db not initialized yet",
				Remediation: "oathgate snap -m \"baseline\"",
			},
		)
		if strict {
			st.exitCode = exitGeneralErr
		}
		return nil
	}
	if statErr != nil {
		return fmt.Errorf("%w: %w", engine.ErrUnsafeHomeDir, statErr)
	}
	if err := inspectHomeDir(absHome, homeFI, fix, isDryRun, st); err != nil {
		return err
	}
	if err := inspectLocksDirSafety(filepath.Join(absHome, "locks")); err != nil {
		return err
	}
	return inspectDoctorLedger(ctx, absHome, fix, isDryRun, strict, st)
}

func inspectHomeDir(absHome string, homeFI os.FileInfo, fix, isDryRun bool, st *doctorState) error {
	if homeFI.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ledger.ErrSymlinkRefused, absHome)
	}
	if !homeFI.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", engine.ErrUnsafeHomeDir, absHome)
	}

	perm := homeFI.Mode().Perm()
	remediatedHome := false
	if fix && !isDryRun && runtime.GOOS != "windows" && perm&0o077 != 0 {
		if ferr := chmodDirNoFollow(absHome, 0o700); ferr != nil {
			return ferr
		}
		refreshed, err := os.Lstat(absHome)
		if err != nil {
			return fmt.Errorf("%w: %w", engine.ErrUnsafeHomeDir, err)
		}
		homeFI = refreshed
		perm = homeFI.Mode().Perm()
		remediatedHome = true
	}

	if err := engine.VerifySafePathOwnershipAndWritable(absHome, homeFI); err != nil {
		return err
	}
	if runtime.GOOS != "windows" && perm&0o077 != 0 {
		detail := fmt.Sprintf("%s has mode %04o (recommend 0700)", ux.SanitizeSingleLine(absHome), perm)
		if fix && isDryRun {
			detail = fmt.Sprintf("dry-run: would tighten %s from %04o to 0700", ux.SanitizeSingleLine(absHome), perm)
		}
		st.checks = append(st.checks, doctorCheck{
			Name:        "store-dir",
			Status:      "warn",
			Detail:      detail,
			Remediation: "oathgate doctor --fix",
		})
		st.overallStatus = "degraded"
		st.exitCode = exitGeneralErr
		return nil
	}
	detail := fmt.Sprintf("%s verified non-symlink mode %04o", ux.SanitizeSingleLine(absHome), perm)
	if remediatedHome {
		detail = fmt.Sprintf("%s tightened via O_NOFOLLOW to mode %04o", ux.SanitizeSingleLine(absHome), perm)
	}
	st.checks = append(st.checks, doctorCheck{
		Name:   "store-dir",
		Status: "pass",
		Detail: detail,
	})
	return nil
}

func inspectDoctorLedger(ctx context.Context, absHome string, fix, isDryRun, strict bool, st *doctorState) error {
	dbPath := filepath.Join(absHome, "ledger.db")
	if fix && !isDryRun {
		if ferr := fixLedgerFilesInRoot(absHome); ferr != nil {
			return ferr
		}
	}

	_, dbErr := os.Lstat(dbPath)
	if os.IsNotExist(dbErr) {
		if err := ledger.VerifyFilesSafe(dbPath); err != nil {
			return err
		}
		if st.overallStatus == "ok" {
			st.overallStatus = "uninitialized"
		}
		st.checks = append(st.checks, doctorCheck{
			Name:        "ledger-db",
			Status:      "skipped",
			Detail:      "ledger.db not initialized yet (read-only doctor did not create it)",
			Remediation: "oathgate snap -m \"baseline\"",
		})
		if strict {
			st.exitCode = exitGeneralErr
		}
		return nil
	}
	if dbErr != nil {
		return fmt.Errorf("%w: %w", engine.ErrUnsafeHomeDir, dbErr)
	}
	if fix && isDryRun {
		return checkLedgerDryRun(ctx, absHome, st)
	}
	if err := ledger.VerifyFilesSafe(dbPath); err != nil {
		return err
	}
	health, err := ledger.InspectReadOnly(ctx, dbPath)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" && health.FileMode&0o077 != 0 {
		st.checks = append(st.checks, doctorCheck{
			Name:        "ledger-db",
			Status:      "warn",
			Detail:      fmt.Sprintf("%s verified read-only (journal=%s), but mode %04o is wider than 0600", ux.SanitizeSingleLine(dbPath), health.JournalMode, health.FileMode),
			Remediation: "oathgate doctor --fix",
		})
		st.overallStatus = "degraded"
		st.exitCode = exitGeneralErr
	} else {
		st.checks = append(st.checks, doctorCheck{
			Name:   "ledger-db",
			Status: "pass",
			Detail: fmt.Sprintf("%s verified regular file mode %04o (journal=%s, read-only quick_check ok)", ux.SanitizeSingleLine(dbPath), health.FileMode, health.JournalMode),
		})
	}
	appendSchemaCheck(st, health)
	return nil
}

func appendSchemaCheck(st *doctorState, health *ledger.HealthReport) {
	schemaDetail := fmt.Sprintf("ledger schema %s (CNSA 2.0 SHA-512 worktree_id ready", health.SchemaVersion)
	if health.HasContentDigestCol {
		schemaDetail += ", content_digest column present)"
	} else {
		schemaDetail += "; content_digest migrates automatically on next open)"
	}
	st.checks = append(st.checks, doctorCheck{
		Name:   "schema-version",
		Status: "pass",
		Detail: schemaDetail,
	})
}

func renderDoctorOutput(stdout io.Writer, absHome, backendName string, st *doctorState, asJSON bool) int {
	status := map[string]any{
		"tool":            "oathgate",
		"version":         version.Version,
		"status":          st.overallStatus,
		"home_dir":        absHome,
		"cow_backend":     backendName,
		"max_depth":       cloner.DefaultMaxDepth,
		"max_entries":     cloner.DefaultMaxEntries,
		"network_sockets": 0,
		"checks":          st.checks,
	}
	if asJSON {
		_ = json.NewEncoder(stdout).Encode(status)
		return st.exitCode
	}
	icon := "✓"
	if st.overallStatus != "ok" {
		icon = "⚠"
	}
	_, _ = fmt.Fprintf(stdout, "%s oathgate v%s %s | backend=%s | home=%s\n", icon, version.Version, st.overallStatus, backendName, absHome)
	for _, c := range st.checks {
		_, _ = fmt.Fprintf(stdout, "  [%s] %s: %s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
	}
	return st.exitCode
}

func inspectLocksDirSafety(locksDir string) error {
	fi, err := os.Lstat(locksDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", engine.ErrUnsafeHomeDir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ledger.ErrSymlinkRefused, locksDir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", engine.ErrUnsafeHomeDir, locksDir)
	}
	if verr := engine.VerifySafePathOwnershipAndWritable(locksDir, fi); verr != nil {
		return verr
	}
	entries, err := os.ReadDir(locksDir)
	if err != nil {
		return err
	}
	// Inspect without unlinking persistent flock files (prevents flock-unlink inode races).
	for _, e := range entries {
		p := filepath.Join(locksDir, e.Name())
		efi, lerr := os.Lstat(p)
		if lerr != nil {
			continue
		}
		if efi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s is a symlink", ledger.ErrSymlinkRefused, p)
		}
		if !efi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular lock file", ledger.ErrUnsafeLedger, p)
		}
	}
	return nil
}

func fixLedgerFilesInRoot(absHome string) error {
	for _, name := range []string{"ledger.db", "ledger.db-wal", "ledger.db-shm"} {
		p := filepath.Join(absHome, name)
		fi, err := os.Lstat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ledger.ErrUnsafeLedger, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ledger.ErrSymlinkRefused, p)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ledger.ErrUnsafeLedger, p)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			if cerr := chmodFileInRoot(absHome, name, 0o600); cerr != nil {
				return cerr
			}
		}
	}
	return nil
}

func checkLedgerDryRun(ctx context.Context, absHome string, st *doctorState) error {
	dbPath := filepath.Join(absHome, "ledger.db")
	if err := ledger.VerifyFilesSafe(dbPath); err != nil {
		return err
	}
	health, err := ledger.InspectReadOnly(ctx, dbPath)
	if err != nil {
		return err
	}

	planned := false
	for _, name := range []string{"ledger.db", "ledger.db-wal", "ledger.db-shm"} {
		p := filepath.Join(absHome, name)
		fi, lerr := os.Lstat(p)
		if os.IsNotExist(lerr) {
			continue
		}
		if lerr != nil {
			return fmt.Errorf("%w: %w", ledger.ErrUnsafeLedger, lerr)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			planned = true
			st.checks = append(st.checks, doctorCheck{
				Name:        "ledger-db",
				Status:      "warn",
				Detail:      fmt.Sprintf("dry-run: would tighten %s from %04o to 0600 (journal=%s)", ux.SanitizeSingleLine(p), fi.Mode().Perm(), health.JournalMode),
				Remediation: "oathgate doctor --fix",
			})
			st.overallStatus = "degraded"
			st.exitCode = exitGeneralErr
		}
	}
	if !planned {
		st.checks = append(st.checks, doctorCheck{
			Name:   "ledger-db",
			Status: "pass",
			Detail: fmt.Sprintf("%s verified regular file mode %04o (journal=%s, read-only quick_check ok)", ux.SanitizeSingleLine(dbPath), health.FileMode, health.JournalMode),
		})
	}
	appendSchemaCheck(st, health)
	return nil
}
