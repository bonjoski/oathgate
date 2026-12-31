package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/bonjoski/oathgate/internal/engine"
	"github.com/bonjoski/oathgate/internal/epvp"
)

func cmdPin(ctx context.Context, args []string, stdout, stderr io.Writer) int {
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
	snapArg, errCode, ok := resolveSingleSnapArg(fs, snapArg, stderr, "OATHGATE_PIN_ARGS", "oathgate pin <snap-id> [--unpin]", *asJSON, *showWhy)
	if !ok {
		return errCode
	}
	if snapArg == "" {
		return renderUsage(stderr, "OATHGATE_PIN_ARGS", "snapshot ID is required", "oathgate list", *asJSON, *showWhy)
	}

	eng, err := engine.OpenContext(ctx, *home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	if err := eng.Pin(ctx, snapArg, !*unpin); err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"snap_id": snapArg, "pinned": !*unpin})
		return exitOK
	}
	action := "pinned"
	if *unpin {
		action = "unpinned"
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate: %s %s\n", action, snapArg)
	return exitOK
}

func cmdGC(ctx context.Context, args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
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
	eng, err := openEngineWithPolicy(ctx, *home, activePolicy, policyActive)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	effectiveMaxSnaps := *maxSnaps
	if policyActive && activePolicy.MaxSnapshots > 0 && (effectiveMaxSnaps <= 0 || effectiveMaxSnaps > activePolicy.MaxSnapshots) {
		effectiveMaxSnaps = activePolicy.MaxSnapshots
	}

	rep, err := eng.GC(ctx, engine.GCOptions{
		MaxSnapsPerWorktree: effectiveMaxSnaps,
		MaxAge:              time.Duration(*maxHours) * time.Hour,
		DryRun:              *dryRun || *dryRunShort,
	})
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
		return exitOK
	}
	if rep.DryRun {
		_, _ = fmt.Fprintf(stdout, "dry-run: oathgate gc would remove %d, keep %d (%d pinned)\n", rep.Removed, rep.Kept, rep.Pinned)
		for _, id := range rep.WouldRemove {
			_, _ = fmt.Fprintf(stdout, "  would remove %s\n", id)
		}
		return exitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate gc: removed %d, kept %d (%d pinned)\n", rep.Removed, rep.Kept, rep.Pinned)
	return exitOK
}

func cmdVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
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
	snapArg, errCode, ok := resolveSingleSnapArg(fs, snapArg, stderr, "OATHGATE_VERIFY_ARGS", "oathgate verify [<snap-id|latest>]", *asJSON, *showWhy)
	if !ok {
		return errCode
	}

	eng, err := engine.OpenContext(ctx, *home)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = eng.Close() }()

	rep, err := eng.Verify(ctx, *worktree, snapArg)
	if err != nil {
		return renderErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
		return exitOK
	}
	if rep.LegacyNoDigest {
		_, _ = fmt.Fprintf(stdout, "⚠ oathgate: snapshot %s has no legacy content_digest recorded (actual %s, %d entries)\n",
			rep.SnapID, rep.ActualDigest[:23]+"...", rep.FileCount)
		return exitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ oathgate: snapshot %s verified (%s, %d entries)\n",
		rep.SnapID, rep.ActualDigest[:23]+"...", rep.FileCount)
	return exitOK
}
