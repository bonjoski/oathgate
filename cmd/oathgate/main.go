package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/oathgate/pkg/cloner"
	"github.com/bonjoski/oathgate/pkg/engine"
	"github.com/bonjoski/oathgate/pkg/ledger"
	"github.com/bonjoski/oathgate/pkg/version"
	"github.com/bonjoski/tinmind/pkg/ux"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stdout)
		return ux.ExitOK
	}

	sub := args[0]
	rest := args[1:]
	switch sub {
	case "-h", "--help", "help":
		printHelp(stdout)
		return ux.ExitOK
	case "-v", "--version", "version":
		return cmdVersion(rest, stdout, stderr)
	case "snap", "checkpoint":
		return cmdSnap(rest, stdout, stderr)
	case "list", "ls", "log":
		return cmdList(rest, stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr)
	case "rewind", "restore":
		return cmdRewind(rest, stdout, stderr)
	case "branch", "fork":
		return cmdBranch(rest, stdout, stderr)
	case "pin":
		return cmdPin(rest, stdout, stderr)
	case "gc", "prune":
		return cmdGC(rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	default:
		asJSON := resolveJSONFlag(args, defaultJSONOutput())
		showWhy := resolveBoolFlag(args, "why")
		if strings.HasPrefix(sub, "-") {
			return renderFF(stderr, &ux.FixForwardError{
				Tool:           "oathgate",
				Code:           "OATHGATE_UNKNOWN_FLAG",
				Summary:        fmt.Sprintf("unknown flag %q", sub),
				RemediationCmd: "oathgate --help",
				WhyOneLiner:    "Place subcommand flags after the command name (e.g. `oathgate doctor --json`).",
				ExitCode:       ux.ExitUsageErr,
			}, asJSON, showWhy)
		}
		return renderFF(stderr, &ux.FixForwardError{
			Tool:           "oathgate",
			Code:           "OATHGATE_UNKNOWN_COMMAND",
			Summary:        fmt.Sprintf("unknown command %q", sub),
			RemediationCmd: "oathgate --help",
			WhyOneLiner:    "Supported commands: snap, list, diff, rewind, branch, pin, gc, doctor, version.",
			ExitCode:       ux.ExitUsageErr,
		}, asJSON, showWhy)
	}
}

func printHelp(w io.Writer) {
	_, _ = fmt.Fprintf(w, `oathgate v%s — Instant Copy-on-Write time-travel checkpoints for coding agents

Quickstart:
  oathgate snap -m "before refactor"   # Capture O(1) CoW snapshot
  oathgate diff latest                 # Inspect secret-redacted changes
  oathgate rewind latest               # Atomically roll back (auto-takes safety snap)

Core:
  oathgate snap [-m <label>] [--pin] [--trace-id <id>]  Take an O(1) CoW snapshot of the current worktree
  oathgate list [--limit 25] [--json]                   List checkpoints for this worktree
  oathgate diff [<snap-id|latest>] [--json]             Show secret-redacted diff vs a checkpoint
  oathgate rewind [<snap-id|latest>] [--record-dead-end] Atomically rewind (auto-takes safety snap first)
  oathgate branch <snap-id> <target-dir>                Materialize a checkpoint into a parallel directory

Retention:
  oathgate pin <snap-id> [--unpin]                      Exempt/unexempt a snapshot from FIFO GC
  oathgate gc [--max-snaps 25] [--max-hours 72]         Prune old unpinned checkpoints

Diagnostics:
  oathgate doctor [--strict] [--json]                   Verify CoW backend, store permissions, and WAL DB
  oathgate version [--json]                             Print version and build provenance

Environment:
  OATHGATE_HOME         Override checkpoint store directory (default ~/.oathgate)
  OATHGATE_OUTPUT=json  Default all commands and errors to structured JSON output

Run `+"`oathgate <command> --help`"+` for subcommand flags.
`, version.Version)
}

func cmdVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", defaultJSONOutput(), "output version provenance as JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseOathgateFlags(fs, args, stdout, stderr, "Usage: oathgate version [--json]", "OATHGATE_VERSION_FLAGS", "oathgate version --json"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_VERSION_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "oathgate version [--json]", *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]string{
			"tool":       "oathgate",
			"version":    version.Version,
			"commit":     buildCommit(),
			"go_version": runtime.Version(),
			"os_arch":    runtime.GOOS + "/" + runtime.GOARCH,
		})
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "oathgate v%s\n", version.Version)
	return ux.ExitOK
}

func cmdSnap(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("snap", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	label := fs.String("m", "", "snapshot label / message")
	pin := fs.Bool("pin", false, "pin snapshot to exempt from automatic GC")
	trigger := fs.String("trigger", "manual", "trigger source: manual or fabrial_hook")
	traceID := fs.String("trace-id", "", "optional Tinmind trace ID bookmark (auto-reads TINMIND_SESSION_ID)")
	worktree := fs.String("dir", "", "target worktree directory (default cwd)")
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseOathgateFlags(fs, args, stdout, stderr, "Usage: oathgate snap [-m <label>] [--pin] [--trace-id <id>] [--dir <path>] [--home <dir>] [--json]", "OATHGATE_SNAP_FLAGS", "oathgate snap -m \"before refactor\""); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_SNAP_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "oathgate snap -m \"before refactor\"", *asJSON, *showWhy)
	}

	eng, err := engine.Open(*home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	res, err := eng.Snap(context.Background(), *worktree, engine.SnapOptions{
		Label:     *label,
		Trigger:   *trigger,
		Pinned:    *pin,
		TinmindID: *traceID,
	})
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(res)
		return ux.ExitOK
	}
	s := res.Snapshot
	tag := ""
	if res.Deduplicated {
		tag = " (deduplicated)"
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate: snapshot %s%s (%s, %dms, %d entries)\n", s.ID, tag, s.CoWBackend, s.DurationMs, s.EntriesCloned)
	if s.TinmindID != "" {
		_, _ = fmt.Fprintf(stdout, "  Trace:  tinmind replay %s\n", s.TinmindID)
	}
	return ux.ExitOK
}

func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	limit := fs.Int("limit", 25, "maximum snapshots to display")
	worktree := fs.String("dir", "", "target worktree directory")
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseOathgateFlags(fs, args, stdout, stderr, "Usage: oathgate list [--limit 25] [--dir <path>] [--home <dir>] [--json]", "OATHGATE_LIST_FLAGS", "oathgate list"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_LIST_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "oathgate list [--limit 25] [--json]", *asJSON, *showWhy)
	}

	eng, err := engine.Open(*home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	snaps, err := eng.List(context.Background(), *worktree, *limit)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		if snaps == nil {
			snaps = []ledger.Snapshot{}
		}
		_ = json.NewEncoder(stdout).Encode(snaps)
		return ux.ExitOK
	}
	if len(snaps) == 0 {
		_, _ = fmt.Fprintln(stdout, "No checkpoints recorded for this worktree. Run `oathgate snap -m \"baseline\"` to create one.")
		return ux.ExitOK
	}
	for _, s := range snaps {
		pinTag := " "
		if s.Pinned {
			pinTag = "*"
		}
		_, _ = fmt.Fprintf(stdout, "%s %-20s  %-14s  %4dms  %-11s  %s  %s\n",
			pinTag, s.ID, s.CoWBackend, s.DurationMs, s.Trigger, s.CreatedAt.Format(time.RFC3339), ux.SanitizeSingleLine(s.Label))
	}
	return ux.ExitOK
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	worktree := fs.String("dir", "", "target worktree directory")
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	snapArg, flagArgs := extractPositional(args)
	if code, ok := parseOathgateFlags(fs, flagArgs, stdout, stderr, "Usage: oathgate diff [<snap-id|latest>] [--dir <path>] [--home <dir>] [--json]", "OATHGATE_DIFF_FLAGS", "oathgate diff latest"); !ok {
		return code
	}
	if snapArg != "" && fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_DIFF_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "oathgate diff [<snap-id|latest>]", *asJSON, *showWhy)
	}
	if snapArg == "" {
		if fs.NArg() > 1 {
			return renderUsage(stderr, "OATHGATE_DIFF_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "oathgate diff [<snap-id|latest>]", *asJSON, *showWhy)
		}
		if fs.NArg() == 1 {
			snapArg = fs.Arg(0)
		}
	}

	eng, err := engine.Open(*home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	diff, err := eng.Diff(context.Background(), *worktree, snapArg)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(diff)
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "Diff vs %s: +%d added, ~%d modified, -%d deleted\n", diff.SnapID, diff.Added, diff.Modified, diff.Deleted)
	for _, e := range diff.Entries {
		sym := "~"
		switch e.Status {
		case "added":
			sym = "+"
		case "deleted":
			sym = "-"
		}
		_, _ = fmt.Fprintf(stdout, "  %s %s\n", sym, ux.SanitizeSingleLine(e.Path))
		if e.Preview != "" {
			_, _ = fmt.Fprintf(stdout, "      %s\n", ux.SanitizeSingleLine(e.Preview))
		}
	}
	return ux.ExitOK
}

func cmdRewind(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rewind", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	reason := fs.String("reason", "", "why this path is being rewound")
	recordDeadEnd := fs.Bool("record-dead-end", false, "record sanitized dead_end lesson in coppermind")
	noSafety := fs.Bool("no-safety-snap", false, "skip automatic pre-rewind safety snapshot")
	worktree := fs.String("dir", "", "target worktree directory")
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	snapArg, flagArgs := extractPositional(args)
	if code, ok := parseOathgateFlags(fs, flagArgs, stdout, stderr, "Usage: oathgate rewind [<snap-id|latest>] [--reason <text>] [--record-dead-end] [--no-safety-snap] [--dir <path>] [--home <dir>] [--json]", "OATHGATE_REWIND_FLAGS", "oathgate rewind latest"); !ok {
		return code
	}
	if snapArg != "" && fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_REWIND_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "oathgate rewind [<snap-id|latest>]", *asJSON, *showWhy)
	}
	if snapArg == "" {
		if fs.NArg() > 1 {
			return renderUsage(stderr, "OATHGATE_REWIND_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "oathgate rewind [<snap-id|latest>]", *asJSON, *showWhy)
		}
		if fs.NArg() == 1 {
			snapArg = fs.Arg(0)
		}
	}

	eng, err := engine.Open(*home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	res, err := eng.Rewind(context.Background(), *worktree, snapArg, engine.RewindOptions{
		Reason:        *reason,
		RecordDeadEnd: *recordDeadEnd,
		NoSafetySnap:  *noSafety,
	})
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(res)
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate: rewound worktree to %s (%s)\n", res.RestoredSnapID, res.Backend)
	if res.SafetySnapID != "" {
		_, _ = fmt.Fprintf(stdout, "  Undo:   oathgate rewind %s\n", res.SafetySnapID)
	}
	if res.DeadEndRecorded {
		_, _ = fmt.Fprintln(stdout, "  Memory: recorded sanitized dead_end in coppermind")
	}
	return ux.ExitOK
}

func cmdBranch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("branch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	var pos []string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if len(args[i]) > 1 && strings.HasPrefix(args[i], "-") {
			flagArgs = append(flagArgs, args[i])
			if (args[i] == "--home" || args[i] == "-home") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			pos = append(pos, args[i])
		}
	}
	if code, ok := parseOathgateFlags(fs, flagArgs, stdout, stderr, "Usage: oathgate branch <snap-id> <target-dir> [--home <dir>] [--json]", "OATHGATE_BRANCH_FLAGS", "oathgate branch <snap-id> ../repo-try-b"); !ok {
		return code
	}
	pos = append(pos, fs.Args()...)
	if len(pos) < 2 {
		return renderUsage(stderr, "OATHGATE_BRANCH_ARGS", "snapshot ID and target directory are required", "oathgate branch <snap-id> ../repo-try-b", *asJSON, *showWhy)
	}
	if len(pos) > 2 {
		return renderUsage(stderr, "OATHGATE_BRANCH_ARGS", fmt.Sprintf("unexpected extra argument %q", pos[2]), "oathgate branch <snap-id> ../repo-try-b", *asJSON, *showWhy)
	}

	eng, err := engine.Open(*home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	snap, err := eng.Branch(context.Background(), pos[0], pos[1])
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"snapshot_id": snap.ID,
			"target_dir":  pos[1],
		})
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate: branched %s -> %s\n", snap.ID, pos[1])
	return ux.ExitOK
}

func cmdPin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	unpin := fs.Bool("unpin", false, "remove GC pin")
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	snapArg, flagArgs := extractPositional(args)
	if code, ok := parseOathgateFlags(fs, flagArgs, stdout, stderr, "Usage: oathgate pin <snap-id> [--unpin] [--home <dir>] [--json]", "OATHGATE_PIN_FLAGS", "oathgate pin <snap-id>"); !ok {
		return code
	}
	if snapArg != "" && fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_PIN_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "oathgate pin <snap-id> [--unpin]", *asJSON, *showWhy)
	}
	if snapArg == "" {
		if fs.NArg() > 1 {
			return renderUsage(stderr, "OATHGATE_PIN_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "oathgate pin <snap-id> [--unpin]", *asJSON, *showWhy)
		}
		if fs.NArg() == 1 {
			snapArg = fs.Arg(0)
		}
	}
	if snapArg == "" {
		return renderUsage(stderr, "OATHGATE_PIN_ARGS", "snapshot ID is required", "oathgate list", *asJSON, *showWhy)
	}

	eng, err := engine.Open(*home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	if err := eng.Pin(context.Background(), snapArg, !*unpin); err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"snap_id": snapArg, "pinned": !*unpin})
		return ux.ExitOK
	}
	action := "pinned"
	if *unpin {
		action = "unpinned"
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate: %s %s\n", action, snapArg)
	return ux.ExitOK
}

func cmdGC(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	maxSnaps := fs.Int("max-snaps", engine.DefaultMaxSnapsPerWorktree, "max unpinned snapshots per worktree")
	maxHours := fs.Int("max-hours", 72, "max unpinned snapshot age in hours")
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseOathgateFlags(fs, args, stdout, stderr, "Usage: oathgate gc [--max-snaps 25] [--max-hours 72] [--home <dir>] [--json]", "OATHGATE_GC_FLAGS", "oathgate gc --max-snaps 25 --max-hours 72"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_GC_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "oathgate gc [--max-snaps 25] [--max-hours 72]", *asJSON, *showWhy)
	}
	eng, err := engine.Open(*home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	rep, err := eng.GC(context.Background(), engine.GCOptions{
		MaxSnapsPerWorktree: *maxSnaps,
		MaxAge:              time.Duration(*maxHours) * time.Hour,
	})
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate gc: removed %d, kept %d (%d pinned)\n", rep.Removed, rep.Kept, rep.Pinned)
	return ux.ExitOK
}

type doctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	home := fs.String("home", "", "override oathgate store directory")
	strict := fs.Bool("strict", false, "fail non-zero on uninitialized, warn, or fail checks")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseOathgateFlags(fs, args, stdout, stderr, "Usage: oathgate doctor [--home <dir>] [--strict] [--json]", "OATHGATE_DOCTOR_FLAGS", "oathgate doctor"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_DOCTOR_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "oathgate doctor [--strict] [--json]", *asJSON, *showWhy)
	}

	homePath := strings.TrimSpace(*home)
	var err error
	if homePath == "" {
		homePath, err = engine.DefaultHomeDir()
		if err != nil {
			return renderErr(stderr, err, *asJSON, *showWhy)
		}
	}
	absHome, err := filepath.Abs(homePath)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}

	backendName := cloner.New().BackendName()
	checks := make([]doctorCheck, 0, 3)
	overallStatus := "ok"
	exitCode := ux.ExitOK

	checks = append(checks, doctorCheck{
		Name:   "cow-backend",
		Status: "pass",
		Detail: fmt.Sprintf("active CoW backend: %s", backendName),
	})

	homeFI, statErr := os.Lstat(absHome)
	if os.IsNotExist(statErr) {
		if parentFI, perr := os.Lstat(filepath.Dir(absHome)); perr == nil && parentFI.Mode()&os.ModeSymlink != 0 {
			return renderErr(stderr, fmt.Errorf("%w: %s", ledger.ErrSymlinkRefused, filepath.Dir(absHome)), *asJSON, *showWhy)
		}
		overallStatus = "uninitialized"
		checks = append(checks,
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
		if *strict {
			exitCode = ux.ExitGeneralErr
		}
	} else if statErr != nil {
		return renderErr(stderr, fmt.Errorf("%w: %v", engine.ErrUnsafeHomeDir, statErr), *asJSON, *showWhy)
	} else {
		if homeFI.Mode()&os.ModeSymlink != 0 {
			return renderErr(stderr, fmt.Errorf("%w: %s is a symlink", ledger.ErrSymlinkRefused, absHome), *asJSON, *showWhy)
		}
		if !homeFI.IsDir() {
			return renderErr(stderr, fmt.Errorf("%w: %s is not a directory", engine.ErrUnsafeHomeDir, absHome), *asJSON, *showWhy)
		}
		if err := engine.VerifySafePathOwnershipAndWritable(absHome, homeFI); err != nil {
			return renderErr(stderr, err, *asJSON, *showWhy)
		}
		perm := homeFI.Mode().Perm()
		if runtime.GOOS != "windows" && perm&0o077 != 0 {
			checks = append(checks, doctorCheck{
				Name:        "store-dir",
				Status:      "warn",
				Detail:      fmt.Sprintf("%s has mode %04o (recommend 0700)", ux.SanitizeSingleLine(absHome), perm),
				Remediation: fmt.Sprintf("chmod 0700 %q", ux.SanitizeSingleLine(absHome)),
			})
			overallStatus = "degraded"
			exitCode = ux.ExitGeneralErr
		} else {
			checks = append(checks, doctorCheck{
				Name:   "store-dir",
				Status: "pass",
				Detail: fmt.Sprintf("%s verified non-symlink mode %04o", ux.SanitizeSingleLine(absHome), perm),
			})
		}

		dbPath := filepath.Join(absHome, "ledger.db")
		if err := ledger.VerifyFilesSafe(dbPath); err != nil {
			return renderErr(stderr, err, *asJSON, *showWhy)
		}
		_, dbErr := os.Lstat(dbPath)
		if os.IsNotExist(dbErr) {
			if overallStatus == "ok" {
				overallStatus = "uninitialized"
			}
			checks = append(checks, doctorCheck{
				Name:        "ledger-db",
				Status:      "skipped",
				Detail:      "ledger.db not initialized yet (read-only doctor did not create it)",
				Remediation: "oathgate snap -m \"baseline\"",
			})
			if *strict {
				exitCode = ux.ExitGeneralErr
			}
		} else if dbErr != nil {
			return renderErr(stderr, fmt.Errorf("%w: %v", engine.ErrUnsafeHomeDir, dbErr), *asJSON, *showWhy)
		} else {
			health, err := ledger.InspectReadOnly(dbPath)
			if err != nil {
				return renderErr(stderr, err, *asJSON, *showWhy)
			}
			if runtime.GOOS != "windows" && health.FileMode&0o077 != 0 {
				checks = append(checks, doctorCheck{
					Name:        "ledger-db",
					Status:      "warn",
					Detail:      fmt.Sprintf("%s verified read-only (journal=%s), but mode %04o is wider than 0600", ux.SanitizeSingleLine(dbPath), health.JournalMode, health.FileMode),
					Remediation: fmt.Sprintf("chmod 0600 %q", ux.SanitizeSingleLine(dbPath)),
				})
				overallStatus = "degraded"
				exitCode = ux.ExitGeneralErr
			} else {
				checks = append(checks, doctorCheck{
					Name:   "ledger-db",
					Status: "pass",
					Detail: fmt.Sprintf("%s verified regular file mode %04o (journal=%s, read-only quick_check ok)", ux.SanitizeSingleLine(dbPath), health.FileMode, health.JournalMode),
				})
			}
		}
	}

	status := map[string]any{
		"tool":            "oathgate",
		"version":         version.Version,
		"status":          overallStatus,
		"home_dir":        absHome,
		"cow_backend":     backendName,
		"max_depth":       cloner.DefaultMaxDepth,
		"max_entries":     cloner.DefaultMaxEntries,
		"network_sockets": 0,
		"checks":          checks,
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(status)
		return exitCode
	}
	icon := "✓"
	if overallStatus != "ok" {
		icon = "⚠"
	}
	_, _ = fmt.Fprintf(stdout, "%s oathgate v%s %s | backend=%s | home=%s\n", icon, version.Version, overallStatus, backendName, absHome)
	for _, c := range checks {
		_, _ = fmt.Fprintf(stdout, "  [%s] %s: %s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
	}
	return exitCode
}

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
	return resolveBoolFlagDefault(args, "json", fallback)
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
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printSubcommandHelp(stdout, usageHeader, fs)
			return ux.ExitOK, false
		}
		asJSON := resolveJSONFlag(args, defaultJSONOutput())
		showWhy := resolveBoolFlag(args, "why")
		return renderUsage(stderr, errCode, err.Error(), remediationCmd, asJSON, showWhy), false
	}
	return ux.ExitOK, true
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

func buildCommit() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && strings.TrimSpace(s.Value) != "" {
				if len(s.Value) > 12 {
					return s.Value[:12]
				}
				return s.Value
			}
		}
	}
	return "dev"
}

func renderUsage(w io.Writer, code, msg, fix string, asJSON, showWhy bool) int {
	return renderFF(w, &ux.FixForwardError{
		Tool:           "oathgate",
		Code:           code,
		Summary:        msg,
		RemediationCmd: fix,
		WhyOneLiner:    "Run `oathgate --help` to see all supported checkpoint commands.",
		ExitCode:       ux.ExitUsageErr,
	}, asJSON, showWhy)
}

func renderErr(w io.Writer, err error, asJSON, showWhy bool) int {
	ff := &ux.FixForwardError{
		Tool:           "oathgate",
		Code:           "OATHGATE_ERROR",
		Summary:        err.Error(),
		RemediationCmd: "oathgate doctor",
		WhyOneLiner:    "Inspect store permissions and snapshot IDs with `oathgate doctor` and `oathgate list`.",
		ExitCode:       ux.ExitGeneralErr,
	}
	switch {
	case errors.Is(err, cloner.ErrEscapingSymlink):
		ff.Code = "OATHGATE_ESCAPING_SYMLINK"
		ff.RemediationCmd = "find . -type l -ls"
		ff.WhyOneLiner = "Symlinks pointing outside the worktree are refused fail-closed to prevent host file exfiltration."
		ff.DeepWhy = "Oathgate validates every symlink with Lstat + containment checks before invoking APFS clonefile/FICLONE so untrusted agent trees cannot smuggle ~/.ssh or /etc into checkpoints."
		ff.ExitCode = ux.ExitSecurityErr
	case errors.Is(err, cloner.ErrSpecialFileBlocked):
		ff.Code = "OATHGATE_SPECIAL_FILE_BLOCKED"
		ff.RemediationCmd = "find . \\( -type p -o -type s \\)"
		ff.WhyOneLiner = "FIFOs, Unix sockets, and device nodes are refused fail-closed during snapshot capture."
		ff.ExitCode = ux.ExitSecurityErr
	case errors.Is(err, cloner.ErrMaxDepthExceeded), errors.Is(err, cloner.ErrMaxEntriesExceeded):
		ff.Code = "OATHGATE_TREE_BOUNDS_EXCEEDED"
		ff.RemediationCmd = "oathgate doctor"
		ff.WhyOneLiner = "Workspace exceeded safety limits (max_depth=64 or max_entries=250,000)."
		ff.ExitCode = ux.ExitPolicyDeny
	case errors.Is(err, ledger.ErrInvalidSnapID):
		ff.Code = "OATHGATE_INVALID_SNAP_ID"
		ff.RemediationCmd = "oathgate list"
		ff.WhyOneLiner = "Snapshot IDs must match og-YYYYMMDD-<8-hex> with zero path traversal characters."
		ff.ExitCode = ux.ExitPolicyDeny
	case errors.Is(err, ledger.ErrSnapNotFound), errors.Is(err, engine.ErrNoSnapshots):
		ff.Code = "OATHGATE_SNAP_NOT_FOUND"
		ff.RemediationCmd = "oathgate list"
		ff.WhyOneLiner = "No matching checkpoint exists for this worktree."
		ff.ExitCode = ux.ExitNotFound
	case errors.Is(err, engine.ErrActiveGitLock):
		ff.Code = "OATHGATE_ACTIVE_GIT_LOCK"
		ff.RemediationCmd = "ls -la .git/index.lock"
		ff.WhyOneLiner = "Rewind paused because .git/index.lock is active; wait for git to finish before rewinding."
		ff.ExitCode = ux.ExitPolicyDeny
	case errors.Is(err, engine.ErrUnsafeHomeDir), errors.Is(err, ledger.ErrSymlinkRefused), errors.Is(err, ledger.ErrUnsafeLedger):
		ff.Code = "OATHGATE_UNSAFE_STORE"
		ff.RemediationCmd = "chmod 0700 ~/.oathgate && chmod 0600 ~/.oathgate/ledger.db && oathgate doctor"
		ff.WhyOneLiner = "Oathgate store directories and ledger files (including -wal/-shm sidecars) must be regular, user-owned, non-symlink paths."
		ff.ExitCode = ux.ExitSecurityErr
	case errors.Is(err, ledger.ErrCorruptLedger):
		ff.Code = "OATHGATE_CORRUPT_LEDGER"
		ff.RemediationCmd = "oathgate doctor --json"
		ff.WhyOneLiner = "Oathgate ledger.db failed read-only SQLite integrity or schema verification."
		ff.ExitCode = ux.ExitGeneralErr
	}
	return renderFF(w, ff, asJSON, showWhy)
}

func renderFF(w io.Writer, ff *ux.FixForwardError, asJSON, showWhy bool) int {
	_ = ff.Render(w, asJSON, showWhy)
	return ff.ExitCode
}
