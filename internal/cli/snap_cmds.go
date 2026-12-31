package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bonjoski/kit/ux"
	"github.com/bonjoski/oathgate/internal/engine"
	"github.com/bonjoski/oathgate/internal/epvp"
	"github.com/bonjoski/oathgate/internal/ledger"
)

func cmdSnap(ctx context.Context, args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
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

	eng, err := openEngineWithPolicy(ctx, *home, activePolicy, policyActive)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	res, err := eng.Snap(ctx, *worktree, engine.SnapOptions{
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
		return exitOK
	}
	s := res.Snapshot
	if *quiet || *quietShort {
		_, _ = fmt.Fprintln(stdout, s.ID)
		return exitOK
	}
	tag := ""
	if res.Deduplicated {
		tag = " (deduplicated)"
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate: snapshot %s%s (%s, %dms, %d entries)\n", s.ID, tag, s.CoWBackend, s.DurationMs, s.EntriesCloned)
	if s.TinmindID != "" {
		_, _ = fmt.Fprintf(stdout, "  Trace:  tinmind replay %s\n", s.TinmindID)
	}
	return exitOK
}

func cmdList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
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

	eng, err := engine.OpenContext(ctx, *home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	snaps, err := eng.List(ctx, *worktree, *limit)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		if snaps == nil {
			snaps = []ledger.Snapshot{}
		}
		_ = json.NewEncoder(stdout).Encode(snaps)
		return exitOK
	}
	if len(snaps) == 0 {
		_, _ = fmt.Fprintln(stdout, "No checkpoints recorded for this worktree. Run `oathgate snap -m \"baseline\"` to create one.")
		return exitOK
	}
	for _, s := range snaps {
		pinTag := " "
		if s.Pinned {
			pinTag = "*"
		}
		_, _ = fmt.Fprintf(stdout, "%s %-20s  %-14s  %4dms  %-11s  %s  %s\n",
			pinTag, s.ID, s.CoWBackend, s.DurationMs, s.Trigger, s.CreatedAt.Format(time.RFC3339), ux.SanitizeSingleLine(s.Label))
	}
	return exitOK
}

func cmdDiff(ctx context.Context, args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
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
	snapArg, errCode, ok := resolveSingleSnapArg(fs, snapArg, stderr, "OATHGATE_DIFF_ARGS", "oathgate diff [<snap-id|latest>]", *asJSON, *showWhy)
	if !ok {
		return errCode
	}

	eng, err := openEngineWithPolicy(ctx, *home, activePolicy, policyActive)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	diff, err := eng.Diff(ctx, *worktree, snapArg)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(diff)
		return exitOK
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
	return exitOK
}

func cmdRewind(ctx context.Context, args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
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
	snapArg, errCode, ok := resolveSingleSnapArg(fs, snapArg, stderr, "OATHGATE_REWIND_ARGS", "oathgate rewind [<snap-id|latest>]", *asJSON, *showWhy)
	if !ok {
		return errCode
	}

	if policyActive && activePolicy.AutoBookmarkOnDestructive && *noSafety {
		return renderFF(stderr, &ux.FixForwardError{
			Tool:           "oathgate",
			Code:           "OATHGATE_POLICY_DENIED",
			Summary:        "--no-safety-snap is prohibited by BONJOSKI_POLICY_OATHGATE (auto_bookmark_on_destructive=true)",
			RemediationCmd: "oathgate rewind latest",
			WhyOneLiner:    "Policy requires an automatic pre-rewind safety checkpoint before destructive rewind operations.",
			ExitCode:       exitPolicyDeny,
		}, *asJSON, *showWhy)
	}

	eng, err := openEngineWithPolicy(ctx, *home, activePolicy, policyActive)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	res, err := eng.Rewind(ctx, *worktree, snapArg, engine.RewindOptions{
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
		return exitOK
	}
	if res.DryRun {
		added, mod, del := 0, 0, 0
		if res.PlannedDiff != nil {
			added, mod, del = res.PlannedDiff.Added, res.PlannedDiff.Modified, res.PlannedDiff.Deleted
		}
		_, _ = fmt.Fprintf(stdout, "dry-run: would rewind worktree to %s (%s): +%d, ~%d, -%d vs current\n",
			res.RestoredSnapID, res.Backend, added, mod, del)
		return exitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate: rewound worktree to %s (%s)\n", res.RestoredSnapID, res.Backend)
	if res.SafetySnapID != "" {
		_, _ = fmt.Fprintf(stdout, "  Undo:   oathgate rewind %s\n", res.SafetySnapID)
	}
	if res.DeadEndRecorded {
		_, _ = fmt.Fprintln(stdout, "  Memory: recorded sanitized dead_end in coppermind")
	}
	return exitOK
}

func cmdBranch(ctx context.Context, args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("branch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	home := fs.String("home", "", "override oathgate store directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	var pos, flagArgs []string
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

	eng, err := openEngineWithPolicy(ctx, *home, activePolicy, policyActive)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	snap, err := eng.Branch(ctx, pos[0], pos[1])
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"snapshot_id": snap.ID,
			"target_dir":  pos[1],
		})
		return exitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate: branched %s -> %s\n", snap.ID, pos[1])
	return exitOK
}

func resolveSingleSnapArg(fs *flag.FlagSet, snapArg string, stderr io.Writer, errCode, fix string, asJSON, showWhy bool) (string, int, bool) {
	if snapArg != "" && fs.NArg() > 0 {
		return "", renderUsage(stderr, errCode, fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), fix, asJSON, showWhy), false
	}
	if snapArg == "" {
		if fs.NArg() > 1 {
			return "", renderUsage(stderr, errCode, fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), fix, asJSON, showWhy), false
		}
		if fs.NArg() == 1 {
			snapArg = fs.Arg(0)
		}
	}
	return snapArg, exitOK, true
}
