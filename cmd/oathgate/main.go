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
	"github.com/bonjoski/oathgate/pkg/epvp"
	"github.com/bonjoski/oathgate/pkg/ledger"
	"github.com/bonjoski/oathgate/pkg/version"
	"github.com/bonjoski/tinmind/pkg/ux"
)

func main() {
	os.Exit(runWithIO(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithIO(args, os.Stdin, stdout, stderr)
}

func runWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stdout)
		return ux.ExitOK
	}

	sub := args[0]
	rest := args[1:]

	var activePolicy epvp.Policy
	var policyActive bool
	if sub != "policy" && sub != "-h" && sub != "--help" && sub != "help" {
		var pErr error
		activePolicy, policyActive, pErr = epvp.LoadFromEnv()
		if pErr != nil {
			asJSON := resolveJSONFlag(args, defaultJSONOutput())
			showWhy := resolveBoolFlag(args, "why")
			return renderFF(stderr, &ux.FixForwardError{
				Tool:           "oathgate",
				Code:           "OATHGATE_POLICY_INVALID",
				Summary:        pErr.Error(),
				RemediationCmd: "oathgate policy validate --stdin",
				WhyOneLiner:    "BONJOSKI_POLICY_OATHGATE failed fail-closed PPMS v1 schema validation at startup.",
				ExitCode:       ux.ExitPolicyDeny,
			}, asJSON, showWhy)
		}
	}

	switch sub {
	case "-h", "--help", "help":
		printHelp(stdout)
		return ux.ExitOK
	case "-v", "--version", "version":
		return cmdVersion(rest, stdout, stderr)
	case "snap", "checkpoint":
		return cmdSnap(rest, stdout, stderr, activePolicy, policyActive)
	case "list", "ls", "log":
		return cmdList(rest, stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr, activePolicy, policyActive)
	case "rewind", "restore":
		return cmdRewind(rest, stdout, stderr, activePolicy, policyActive)
	case "branch", "fork":
		return cmdBranch(rest, stdout, stderr, activePolicy, policyActive)
	case "pin":
		return cmdPin(rest, stdout, stderr)
	case "gc", "prune":
		return cmdGC(rest, stdout, stderr, activePolicy, policyActive)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	case "policy":
		return cmdPolicy(rest, stdin, stdout, stderr)
	case "completion":
		return cmdCompletion(rest, stdout, stderr)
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
			WhyOneLiner:    "Supported commands: snap, list, diff, rewind, branch, pin, gc, verify, doctor, policy, completion, version.",
			ExitCode:       ux.ExitUsageErr,
		}, asJSON, showWhy)
	}
}

func openEngineWithPolicy(homeDir string, activePolicy epvp.Policy, policyActive bool) (*engine.Engine, error) {
	eng, err := engine.Open(homeDir)
	if err != nil {
		return nil, err
	}
	if policyActive {
		eng.SetPolicyLimits(activePolicy.MaxSnapshots, activePolicy.MaxSnapshotBytes, activePolicy.ExcludedPaths)
	}
	return eng, nil
}

func printHelp(w io.Writer) {
	_, _ = fmt.Fprintf(w, `oathgate v%s — Instant Copy-on-Write time-travel checkpoints for coding agents

Quickstart:
  oathgate snap -m "before refactor"   # Capture O(1) CoW snapshot (SHA-512 verified)
  oathgate diff latest                 # Inspect secret-redacted changes
  oathgate rewind latest               # Atomically roll back (auto-takes safety snap)

Core:
  oathgate snap [-m <label>] [--pin] [--trace-id <id>] [-q]  Take an O(1) CoW snapshot (alias: checkpoint)
  oathgate list [--limit 25] [--json]                        List checkpoints for this worktree
  oathgate diff [<snap-id|latest>] [--json]                  Show secret-redacted diff vs a checkpoint
  oathgate rewind [<snap-id|latest>] [--dry-run|-n]          Atomically rewind (auto-takes safety snap first)
  oathgate branch <snap-id> <target-dir>                     Materialize a checkpoint into a parallel directory

Retention & Integrity:
  oathgate pin <snap-id> [--unpin]                           Exempt/unexempt a snapshot from FIFO GC
  oathgate gc [--max-snaps 25] [--max-hours 72] [--dry-run]  Prune old unpinned checkpoints
  oathgate verify [<snap-id|latest>] [--json]                Verify CNSA 2.0 SHA-512 integrity (exit 3 on tamper)

Diagnostics:
  oathgate doctor [--fix [--dry-run]] [--strict] [--json]    Verify CoW backend, 0700/0600 perms, and WAL DB
  oathgate policy <manifest|validate --stdin>                Inspect PPMS v1 manifest or validate EPVP 1.0 policy
  oathgate completion <bash|zsh|fish>                        Generate shell completions
  oathgate version [--json]                                  Print version and build provenance

Environment & Exit Codes:
  OATHGATE_HOME             Override checkpoint store directory (default ~/.oathgate)
  OATHGATE_OUTPUT=json      Default output and errors to JSON (also --error-format=json)
  BONJOSKI_POLICY_OATHGATE  Optional PPMS v1 JSON policy enforced fail-closed at startup
  Exit Codes:               0 ok | 1 runtime | 2 usage | 3 tamper detected | 10 policy deny | 11 not found | 126 unsafe store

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

func cmdSnap(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("snap", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	label := fs.String("m", "", "snapshot label / message")
	pin := fs.Bool("pin", false, "pin snapshot to exempt from automatic GC")
	trigger := fs.String("trigger", "manual", "trigger source: manual or fabrial_hook")
	traceID := fs.String("trace-id", "", "optional Tinmind trace ID bookmark (auto-reads TINMIND_SESSION_ID)")
	worktree := fs.String("dir", "", "target worktree directory (default cwd)")
	home := fs.String("home", "", "override oathgate store directory")
	quiet := fs.Bool("quiet", false, "print only the snapshot ID on success")
	quietShort := fs.Bool("q", false, "alias for --quiet")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseOathgateFlags(fs, args, stdout, stderr, "Usage: oathgate snap [-m <label>] [--pin] [--trace-id <id>] [--dir <path>] [--home <dir>] [-q|--quiet] [--json]", "OATHGATE_SNAP_FLAGS", "oathgate snap -m \"before refactor\""); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_SNAP_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "oathgate snap -m \"before refactor\"", *asJSON, *showWhy)
	}

	eng, err := openEngineWithPolicy(*home, activePolicy, policyActive)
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
	if *quiet || *quietShort {
		_, _ = fmt.Fprintln(stdout, s.ID)
		return ux.ExitOK
	}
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

func cmdDiff(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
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

	eng, err := openEngineWithPolicy(*home, activePolicy, policyActive)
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

func cmdRewind(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("rewind", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	reason := fs.String("reason", "", "why this path is being rewound")
	recordDeadEnd := fs.Bool("record-dead-end", false, "record sanitized dead_end lesson in coppermind")
	noSafety := fs.Bool("no-safety-snap", false, "skip automatic pre-rewind safety snapshot")
	dryRun := fs.Bool("dry-run", false, "preview changes that rewind would restore without modifying files")
	dryRunShort := fs.Bool("n", false, "alias for --dry-run")
	worktree := fs.String("dir", "", "target worktree directory")
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	snapArg, flagArgs := extractPositional(args)
	if code, ok := parseOathgateFlags(fs, flagArgs, stdout, stderr, "Usage: oathgate rewind [<snap-id|latest>] [--reason <text>] [--record-dead-end] [--no-safety-snap] [--dry-run|-n] [--dir <path>] [--home <dir>] [--json]", "OATHGATE_REWIND_FLAGS", "oathgate rewind latest"); !ok {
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

	if policyActive && activePolicy.AutoBookmarkOnDestructive && *noSafety {
		return renderFF(stderr, &ux.FixForwardError{
			Tool:           "oathgate",
			Code:           "OATHGATE_POLICY_DENIED",
			Summary:        "--no-safety-snap is prohibited by BONJOSKI_POLICY_OATHGATE (auto_bookmark_on_destructive=true)",
			RemediationCmd: "oathgate rewind latest",
			WhyOneLiner:    "Policy requires an automatic pre-rewind safety checkpoint before destructive rewind operations.",
			ExitCode:       ux.ExitPolicyDeny,
		}, *asJSON, *showWhy)
	}

	eng, err := openEngineWithPolicy(*home, activePolicy, policyActive)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	res, err := eng.Rewind(context.Background(), *worktree, snapArg, engine.RewindOptions{
		Reason:        *reason,
		RecordDeadEnd: *recordDeadEnd,
		NoSafetySnap:  *noSafety,
		DryRun:        *dryRun || *dryRunShort,
	})
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(res)
		return ux.ExitOK
	}
	if res.DryRun {
		added, mod, del := 0, 0, 0
		if res.PlannedDiff != nil {
			added, mod, del = res.PlannedDiff.Added, res.PlannedDiff.Modified, res.PlannedDiff.Deleted
		}
		_, _ = fmt.Fprintf(stdout, "dry-run: would rewind worktree to %s (%s): +%d, ~%d, -%d vs current\n",
			res.RestoredSnapID, res.Backend, added, mod, del)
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

func cmdBranch(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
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

	eng, err := openEngineWithPolicy(*home, activePolicy, policyActive)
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

func cmdGC(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	maxSnaps := fs.Int("max-snaps", engine.DefaultMaxSnapsPerWorktree, "max unpinned snapshots per worktree")
	maxHours := fs.Int("max-hours", 72, "max unpinned snapshot age in hours")
	dryRun := fs.Bool("dry-run", false, "report snapshots that would be removed without deleting")
	dryRunShort := fs.Bool("n", false, "alias for --dry-run")
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseOathgateFlags(fs, args, stdout, stderr, "Usage: oathgate gc [--max-snaps 25] [--max-hours 72] [--dry-run|-n] [--home <dir>] [--json]", "OATHGATE_GC_FLAGS", "oathgate gc --max-snaps 25 --max-hours 72"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_GC_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "oathgate gc [--max-snaps 25] [--max-hours 72]", *asJSON, *showWhy)
	}
	eng, err := openEngineWithPolicy(*home, activePolicy, policyActive)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	effectiveMaxSnaps := *maxSnaps
	if policyActive && activePolicy.MaxSnapshots > 0 && (effectiveMaxSnaps <= 0 || effectiveMaxSnaps > activePolicy.MaxSnapshots) {
		effectiveMaxSnaps = activePolicy.MaxSnapshots
	}

	rep, err := eng.GC(context.Background(), engine.GCOptions{
		MaxSnapsPerWorktree: effectiveMaxSnaps,
		MaxAge:              time.Duration(*maxHours) * time.Hour,
		DryRun:              *dryRun || *dryRunShort,
	})
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
		return ux.ExitOK
	}
	if rep.DryRun {
		_, _ = fmt.Fprintf(stdout, "dry-run: oathgate gc would remove %d, keep %d (%d pinned)\n", rep.Removed, rep.Kept, rep.Pinned)
		for _, id := range rep.WouldRemove {
			_, _ = fmt.Fprintf(stdout, "  would remove %s\n", id)
		}
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate gc: removed %d, kept %d (%d pinned)\n", rep.Removed, rep.Kept, rep.Pinned)
	return ux.ExitOK
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	worktree := fs.String("dir", "", "target worktree directory")
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	snapArg, flagArgs := extractPositional(args)
	if code, ok := parseOathgateFlags(fs, flagArgs, stdout, stderr, "Usage: oathgate verify [<snap-id|latest>] [--dir <path>] [--home <dir>] [--json]", "OATHGATE_VERIFY_FLAGS", "oathgate verify latest"); !ok {
		return code
	}
	if snapArg != "" && fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_VERIFY_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "oathgate verify [<snap-id|latest>]", *asJSON, *showWhy)
	}
	if snapArg == "" {
		if fs.NArg() > 1 {
			return renderUsage(stderr, "OATHGATE_VERIFY_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "oathgate verify [<snap-id|latest>]", *asJSON, *showWhy)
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

	rep, err := eng.Verify(context.Background(), *worktree, snapArg)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
		return ux.ExitOK
	}
	if rep.LegacyNoDigest {
		_, _ = fmt.Fprintf(stdout, "⚠ oathgate: snapshot %s has no legacy content_digest recorded (actual %s, %d entries)\n",
			rep.SnapID, rep.ActualDigest[:23]+"...", rep.FileCount)
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate: snapshot %s verified (%s, %d entries)\n",
		rep.SnapID, rep.ActualDigest[:23]+"...", rep.FileCount)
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
	isDryRun := *dryRun || *dryRunShort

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
	checks := make([]doctorCheck, 0, 5)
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

		perm := homeFI.Mode().Perm()
		remediatedHome := false
		if *fix && !isDryRun && runtime.GOOS != "windows" && perm&0o077 != 0 {
			if ferr := chmodDirNoFollow(absHome, 0o700); ferr != nil {
				return renderErr(stderr, ferr, *asJSON, *showWhy)
			}
			homeFI, err = os.Lstat(absHome)
			if err != nil {
				return renderErr(stderr, fmt.Errorf("%w: %v", engine.ErrUnsafeHomeDir, err), *asJSON, *showWhy)
			}
			perm = homeFI.Mode().Perm()
			remediatedHome = true
		}

		if err := engine.VerifySafePathOwnershipAndWritable(absHome, homeFI); err != nil {
			return renderErr(stderr, err, *asJSON, *showWhy)
		}
		if runtime.GOOS != "windows" && perm&0o077 != 0 {
			detail := fmt.Sprintf("%s has mode %04o (recommend 0700)", ux.SanitizeSingleLine(absHome), perm)
			rem := "oathgate doctor --fix"
			if *fix && isDryRun {
				detail = fmt.Sprintf("dry-run: would tighten %s from %04o to 0700", ux.SanitizeSingleLine(absHome), perm)
			}
			checks = append(checks, doctorCheck{
				Name:        "store-dir",
				Status:      "warn",
				Detail:      detail,
				Remediation: rem,
			})
			overallStatus = "degraded"
			exitCode = ux.ExitGeneralErr
		} else {
			detail := fmt.Sprintf("%s verified non-symlink mode %04o", ux.SanitizeSingleLine(absHome), perm)
			if remediatedHome {
				detail = fmt.Sprintf("%s tightened via O_NOFOLLOW to mode %04o", ux.SanitizeSingleLine(absHome), perm)
			}
			checks = append(checks, doctorCheck{
				Name:   "store-dir",
				Status: "pass",
				Detail: detail,
			})
		}

		if lerr := inspectLocksDirSafety(filepath.Join(absHome, "locks")); lerr != nil {
			return renderErr(stderr, lerr, *asJSON, *showWhy)
		}

		dbPath := filepath.Join(absHome, "ledger.db")
		if *fix && !isDryRun {
			if ferr := fixLedgerFilesInRoot(absHome); ferr != nil {
				return renderErr(stderr, ferr, *asJSON, *showWhy)
			}
		}

		_, dbErr := os.Lstat(dbPath)
		if os.IsNotExist(dbErr) {
			if err := ledger.VerifyFilesSafe(dbPath); err != nil {
				return renderErr(stderr, err, *asJSON, *showWhy)
			}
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
		} else if *fix && isDryRun {
			if lerr := checkLedgerDryRun(absHome, &checks, &overallStatus, &exitCode); lerr != nil {
				return renderErr(stderr, lerr, *asJSON, *showWhy)
			}
		} else {
			if err := ledger.VerifyFilesSafe(dbPath); err != nil {
				return renderErr(stderr, err, *asJSON, *showWhy)
			}
			health, err := ledger.InspectReadOnly(dbPath)
			if err != nil {
				return renderErr(stderr, err, *asJSON, *showWhy)
			}
			if runtime.GOOS != "windows" && health.FileMode&0o077 != 0 {
				checks = append(checks, doctorCheck{
					Name:        "ledger-db",
					Status:      "warn",
					Detail:      fmt.Sprintf("%s verified read-only (journal=%s), but mode %04o is wider than 0600", ux.SanitizeSingleLine(dbPath), health.JournalMode, health.FileMode),
					Remediation: "oathgate doctor --fix",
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
			schemaDetail := fmt.Sprintf("ledger schema %s (CNSA 2.0 SHA-512 worktree_id ready", health.SchemaVersion)
			if health.HasContentDigestCol {
				schemaDetail += ", content_digest column present)"
			} else {
				schemaDetail += "; content_digest migrates automatically on next open)"
			}
			checks = append(checks, doctorCheck{
				Name:   "schema-version",
				Status: "pass",
				Detail: schemaDetail,
			})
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

func inspectLocksDirSafety(locksDir string) error {
	fi, err := os.Lstat(locksDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %v", engine.ErrUnsafeHomeDir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ledger.ErrSymlinkRefused, locksDir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", engine.ErrUnsafeHomeDir, locksDir)
	}
	if err := engine.VerifySafePathOwnershipAndWritable(locksDir, fi); err != nil {
		return err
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
			return fmt.Errorf("%w: %v", ledger.ErrUnsafeLedger, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ledger.ErrSymlinkRefused, p)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ledger.ErrUnsafeLedger, p)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			if err := chmodFileInRoot(absHome, name, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkLedgerDryRun(absHome string, checks *[]doctorCheck, overallStatus *string, exitCode *int) error {
	dbPath := filepath.Join(absHome, "ledger.db")
	if err := ledger.VerifyFilesSafe(dbPath); err != nil {
		return err
	}
	health, err := ledger.InspectReadOnly(dbPath)
	if err != nil {
		return err
	}

	planned := false
	for _, name := range []string{"ledger.db", "ledger.db-wal", "ledger.db-shm"} {
		p := filepath.Join(absHome, name)
		fi, err := os.Lstat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ledger.ErrUnsafeLedger, err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			planned = true
			*checks = append(*checks, doctorCheck{
				Name:        "ledger-db",
				Status:      "warn",
				Detail:      fmt.Sprintf("dry-run: would tighten %s from %04o to 0600 (journal=%s)", ux.SanitizeSingleLine(p), fi.Mode().Perm(), health.JournalMode),
				Remediation: "oathgate doctor --fix",
			})
			*overallStatus = "degraded"
			*exitCode = ux.ExitGeneralErr
		}
	}
	if !planned {
		*checks = append(*checks, doctorCheck{
			Name:   "ledger-db",
			Status: "pass",
			Detail: fmt.Sprintf("%s verified regular file mode %04o (journal=%s, read-only quick_check ok)", ux.SanitizeSingleLine(dbPath), health.FileMode, health.JournalMode),
		})
	}
	schemaDetail := fmt.Sprintf("ledger schema %s (CNSA 2.0 SHA-512 worktree_id ready", health.SchemaVersion)
	if health.HasContentDigestCol {
		schemaDetail += ", content_digest column present)"
	} else {
		schemaDetail += "; content_digest migrates automatically on next open)"
	}
	*checks = append(*checks, doctorCheck{
		Name:   "schema-version",
		Status: "pass",
		Detail: schemaDetail,
	})
	return nil
}

func cmdCompletion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("completion", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON errors")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	shellArg, flagArgs := extractPositional(args)
	if code, ok := parseOathgateFlags(fs, flagArgs, stdout, stderr, "Usage: oathgate completion <bash|zsh|fish>", "OATHGATE_COMPLETION_FLAGS", "oathgate completion zsh"); !ok {
		return code
	}
	if shellArg != "" && fs.NArg() > 0 {
		return renderUsage(stderr, "OATHGATE_COMPLETION_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "oathgate completion <bash|zsh|fish>", *asJSON, *showWhy)
	}
	if shellArg == "" {
		if fs.NArg() > 1 {
			return renderUsage(stderr, "OATHGATE_COMPLETION_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "oathgate completion <bash|zsh|fish>", *asJSON, *showWhy)
		}
		if fs.NArg() == 1 {
			shellArg = fs.Arg(0)
		}
	}
	switch strings.ToLower(strings.TrimSpace(shellArg)) {
	case "bash":
		_, _ = fmt.Fprint(stdout, `# bash completion for oathgate
_oathgate() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "snap list diff rewind branch pin gc verify doctor policy completion version help" -- "${cur}") )
        return 0
    fi
    case "${COMP_WORDS[1]}" in
        completion)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
            ;;
        *)
            COMPREPLY=( $(compgen -W "--home --dir --json --why --help" -- "${cur}") )
            ;;
    esac
}
complete -F _oathgate oathgate
`)
		return ux.ExitOK
	case "zsh":
		_, _ = fmt.Fprint(stdout, `#compdef oathgate
_oathgate() {
  local -a commands
  commands=(
    'snap:Take an O(1) CoW snapshot'
    'list:List checkpoints for this worktree'
    'diff:Show secret-redacted diff vs a checkpoint'
    'rewind:Atomically roll back worktree'
    'branch:Materialize a checkpoint into a parallel directory'
    'pin:Exempt/unexempt a snapshot from FIFO GC'
    'gc:Prune old unpinned checkpoints'
    'verify:Verify CNSA 2.0 SHA-512 snapshot integrity'
    'doctor:Verify CoW backend, store perms, and WAL DB'
    'policy:Inspect PPMS v1 manifest or validate EPVP 1.0 policy'
    'completion:Generate shell completions'
    'version:Print version and build provenance'
  )
  _arguments '1:command:->cmds' '*::arg:->args'
  case "$state" in
    cmds) _describe 'command' commands ;;
    args)
      if [[ "${line[1]}" == "completion" ]]; then
        compadd bash zsh fish
      fi
      ;;
  esac
}
_oathgate "$@"
`)
		return ux.ExitOK
	case "fish":
		_, _ = fmt.Fprint(stdout, `# fish completion for oathgate
complete -c oathgate -f
complete -c oathgate -n "__fish_use_subcommand" -a "snap list diff rewind branch pin gc verify doctor policy completion version help"
complete -c oathgate -n "__fish_seen_subcommand_from completion" -a "bash zsh fish"
`)
		return ux.ExitOK
	default:
		return renderUsage(stderr, "OATHGATE_COMPLETION_SHELL", fmt.Sprintf("unsupported or missing shell %q (expected bash, zsh, or fish)", shellArg), "oathgate completion zsh", *asJSON, *showWhy)
	}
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
			return ux.ExitOK, false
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
	case errors.Is(err, cloner.ErrMaxDepthExceeded), errors.Is(err, cloner.ErrMaxEntriesExceeded), errors.Is(err, cloner.ErrMaxBytesExceeded):
		ff.Code = "OATHGATE_TREE_BOUNDS_EXCEEDED"
		ff.RemediationCmd = "oathgate doctor"
		ff.WhyOneLiner = "Workspace exceeded safety limits (max_depth, max_entries, or max_snapshot_bytes)."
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
