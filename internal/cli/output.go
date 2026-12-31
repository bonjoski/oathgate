package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/bonjoski/kit/ux"
	"github.com/bonjoski/oathgate/internal/cloner"
	"github.com/bonjoski/oathgate/internal/engine"
	"github.com/bonjoski/oathgate/internal/ledger"
)

func extractPositional(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func defaultJSONOutput() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("OATHGATE_OUTPUT")), "json")
}

func resolveJSONFlag(args []string, fallback bool) bool {
	val := fallback
	for _, a := range args {
		if a == "--" {
			break
		}
		switch {
		case a == "--json" || a == "-json" || a == "--error-format=json" || a == "-error-format=json":
			val = true
		case strings.HasPrefix(a, "--json="):
			if parsed, err := strconv.ParseBool(strings.TrimPrefix(a, "--json=")); err == nil {
				val = parsed
			}
		case strings.HasPrefix(a, "-json="):
			if parsed, err := strconv.ParseBool(strings.TrimPrefix(a, "-json=")); err == nil {
				val = parsed
			}
		}
	}
	return val
}

func resolveBoolFlag(args []string, name string) bool {
	return resolveBoolFlagDefault(args, name, false)
}

func resolveBoolFlagDefault(args []string, name string, fallback bool) bool {
	val := fallback
	longFlag := "--" + name
	shortFlag := "-" + name
	for _, a := range args {
		if a == "--" {
			break
		}
		switch {
		case a == longFlag || a == shortFlag:
			val = true
		case strings.HasPrefix(a, longFlag+"="):
			if parsed, err := strconv.ParseBool(strings.TrimPrefix(a, longFlag+"=")); err == nil {
				val = parsed
			}
		case strings.HasPrefix(a, shortFlag+"="):
			if parsed, err := strconv.ParseBool(strings.TrimPrefix(a, shortFlag+"=")); err == nil {
				val = parsed
			}
		}
	}
	return val
}

func parseOathgateFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer, usageHeader, errCode, remediationCmd string) (int, bool) {
	var errFmt *string
	if fs.Lookup("error-format") == nil {
		errFmt = fs.String("error-format", "", "output/error format (text or json)")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printSubcommandHelp(stdout, usageHeader, fs)
			return exitOK, false
		}
		asJSON := resolveJSONFlag(args, defaultJSONOutput())
		showWhy := resolveBoolFlag(args, "why")
		return renderUsage(stderr, errCode, err.Error(), remediationCmd, asJSON, showWhy), false
	}
	if errFmt != nil && strings.TrimSpace(*errFmt) != "" {
		v := strings.ToLower(strings.TrimSpace(*errFmt))
		switch v {
		case "json":
			if f := fs.Lookup("json"); f != nil {
				_ = f.Value.Set("true")
			}
		case "text":
		default:
			asJSON := resolveJSONFlag(args, defaultJSONOutput())
			showWhy := resolveBoolFlag(args, "why")
			return renderUsage(stderr, errCode, fmt.Sprintf("unsupported --error-format %q (want text or json)", *errFmt), remediationCmd, asJSON, showWhy), false
		}
	}
	return exitOK, true
}

func printSubcommandHelp(w io.Writer, usageHeader string, fs *flag.FlagSet) {
	_, _ = fmt.Fprintf(w, "%s\n\nFlags:\n", usageHeader)
	fs.VisitAll(func(f *flag.Flag) {
		prefix := "--"
		if len(f.Name) == 1 {
			prefix = "-"
		}
		def := ""
		if f.DefValue != "" && f.DefValue != "false" {
			def = fmt.Sprintf(" (default %s)", f.DefValue)
		}
		_, _ = fmt.Fprintf(w, "  %s%-18s %s%s\n", prefix, f.Name, f.Usage, def)
	})
}

func renderUsage(w io.Writer, code, msg, fix string, asJSON, showWhy bool) int {
	return renderFF(w, &ux.FixForwardError{
		Tool:           "oathgate",
		Code:           code,
		Summary:        msg,
		RemediationCmd: fix,
		WhyOneLiner:    "Run `oathgate --help` to see all supported checkpoint commands.",
		ExitCode:       exitUsageErr,
	}, asJSON, showWhy)
}

func renderErr(w io.Writer, err error, asJSON, showWhy bool) int {
	ff := &ux.FixForwardError{
		Tool:           "oathgate",
		Code:           "OATHGATE_ERROR",
		Summary:        err.Error(),
		RemediationCmd: "oathgate doctor",
		WhyOneLiner:    "Inspect store permissions and snapshot IDs with `oathgate doctor` and `oathgate list`.",
		ExitCode:       exitGeneralErr,
	}
	switch {
	case errors.Is(err, cloner.ErrEscapingSymlink):
		ff.Code = "OATHGATE_ESCAPING_SYMLINK"
		ff.RemediationCmd = "find . -type l -ls"
		ff.WhyOneLiner = "Symlinks pointing outside the worktree are refused fail-closed before invoking APFS clonefile/FICLONE so untrusted agent trees cannot smuggle host files into checkpoints."
		ff.ExitCode = exitSecurityErr
	case errors.Is(err, cloner.ErrSpecialFileBlocked):
		ff.Code = "OATHGATE_SPECIAL_FILE_BLOCKED"
		ff.RemediationCmd = "find . \\( -type p -o -type s \\)"
		ff.WhyOneLiner = "FIFOs, Unix sockets, and device nodes are refused fail-closed during snapshot capture."
		ff.ExitCode = exitSecurityErr
	case errors.Is(err, cloner.ErrMaxDepthExceeded), errors.Is(err, cloner.ErrMaxEntriesExceeded), errors.Is(err, cloner.ErrMaxBytesExceeded):
		ff.Code = "OATHGATE_TREE_BOUNDS_EXCEEDED"
		ff.RemediationCmd = "oathgate doctor"
		ff.WhyOneLiner = "Workspace exceeded safety limits (max_depth, max_entries, or max_snapshot_bytes)."
		ff.ExitCode = exitPolicyDeny
	case errors.Is(err, ledger.ErrInvalidSnapID):
		ff.Code = "OATHGATE_INVALID_SNAP_ID"
		ff.RemediationCmd = "oathgate list"
		ff.WhyOneLiner = "Snapshot IDs must match og-YYYYMMDD-<8-hex> with zero path traversal characters."
		ff.ExitCode = exitPolicyDeny
	case errors.Is(err, ledger.ErrSnapNotFound), errors.Is(err, engine.ErrNoSnapshots):
		ff.Code = "OATHGATE_SNAP_NOT_FOUND"
		ff.RemediationCmd = "oathgate list"
		ff.WhyOneLiner = "No matching checkpoint exists for this worktree."
		ff.ExitCode = exitNotFound
	case errors.Is(err, engine.ErrActiveGitLock):
		ff.Code = "OATHGATE_ACTIVE_GIT_LOCK"
		ff.RemediationCmd = "ls -la .git/index.lock"
		ff.WhyOneLiner = "Rewind paused because .git/index.lock is active; wait for git to finish before rewinding."
		ff.ExitCode = exitPolicyDeny
	case errors.Is(err, engine.ErrUnsafeHomeDir), errors.Is(err, ledger.ErrSymlinkRefused), errors.Is(err, ledger.ErrUnsafeLedger):
		ff.Code = "OATHGATE_UNSAFE_STORE"
		ff.RemediationCmd = "chmod 0700 ~/.oathgate && chmod 0600 ~/.oathgate/ledger.db && oathgate doctor"
		ff.WhyOneLiner = "Oathgate store directories and ledger files (including -wal/-shm sidecars) must be regular, user-owned, non-symlink paths."
		ff.ExitCode = exitSecurityErr
	case errors.Is(err, ledger.ErrCorruptLedger):
		ff.Code = "OATHGATE_CORRUPT_LEDGER"
		ff.RemediationCmd = "oathgate doctor --json"
		ff.WhyOneLiner = "Oathgate ledger.db failed read-only SQLite integrity or schema verification."
		ff.ExitCode = exitGeneralErr
	case errors.Is(err, engine.ErrSnapshotTampered):
		ff.Code = "OATHGATE_SNAPSHOT_TAMPERED"
		ff.RemediationCmd = "oathgate list && oathgate doctor --json"
		ff.WhyOneLiner = "Snapshot tree content differs from the SHA-512 digest recorded at capture time."
		ff.ExitCode = 3
	}
	return renderFF(w, ff, asJSON, showWhy)
}

func renderFF(w io.Writer, ff *ux.FixForwardError, asJSON, showWhy bool) int {
	_ = ff.Render(w, asJSON, showWhy)
	return ff.ExitCode
}
