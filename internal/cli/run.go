package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/bonjoski/kit/ux"
	"github.com/bonjoski/oathgate/internal/engine"
	"github.com/bonjoski/oathgate/internal/epvp"
	"github.com/bonjoski/oathgate/pkg/version"
)

const (
	exitOK          = 0
	exitGeneralErr  = 1
	exitUsageErr    = 2
	exitPolicyDeny  = 10
	exitNotFound    = 11
	exitSecurityErr = 126
)

// Run executes the oathgate CLI with the provided context, arguments, and I/O streams.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithCtx(ctx, args, stdin, stdout, stderr)
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithCtx(context.Background(), args, os.Stdin, stdout, stderr)
}

func runWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithCtx(context.Background(), args, stdin, stdout, stderr)
}

func runWithCtx(argsCtx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stdout)
		return exitOK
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
				ExitCode:       exitPolicyDeny,
			}, asJSON, showWhy)
		}
	}

	switch sub {
	case "-h", "--help", "help":
		printHelp(stdout)
		return exitOK
	case "-v", "--version", "version":
		return cmdVersion(rest, stdout, stderr)
	case "snap", "checkpoint":
		return cmdSnap(argsCtx, rest, stdout, stderr, activePolicy, policyActive)
	case "list", "ls", "log":
		return cmdList(argsCtx, rest, stdout, stderr)
	case "diff":
		return cmdDiff(argsCtx, rest, stdout, stderr, activePolicy, policyActive)
	case "rewind", "restore":
		return cmdRewind(argsCtx, rest, stdout, stderr, activePolicy, policyActive)
	case "branch", "fork":
		return cmdBranch(argsCtx, rest, stdout, stderr, activePolicy, policyActive)
	case "pin":
		return cmdPin(argsCtx, rest, stdout, stderr)
	case "gc", "prune":
		return cmdGC(argsCtx, rest, stdout, stderr, activePolicy, policyActive)
	case "verify":
		return cmdVerify(argsCtx, rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(argsCtx, rest, stdout, stderr)
	case "policy":
		return cmdPolicy(rest, stdin, stdout, stderr)
	case "completion":
		return cmdCompletion(rest, stdout, stderr)
	default:
		return renderUnknownSubcommand(args, sub, stderr)
	}
}

func renderUnknownSubcommand(args []string, sub string, stderr io.Writer) int {
	asJSON := resolveJSONFlag(args, defaultJSONOutput())
	showWhy := resolveBoolFlag(args, "why")
	if strings.HasPrefix(sub, "-") {
		return renderFF(stderr, &ux.FixForwardError{
			Tool:           "oathgate",
			Code:           "OATHGATE_UNKNOWN_FLAG",
			Summary:        fmt.Sprintf("unknown flag %q", sub),
			RemediationCmd: "oathgate --help",
			WhyOneLiner:    "Place subcommand flags after the command name (e.g. `oathgate doctor --json`).",
			ExitCode:       exitUsageErr,
		}, asJSON, showWhy)
	}
	return renderFF(stderr, &ux.FixForwardError{
		Tool:           "oathgate",
		Code:           "OATHGATE_UNKNOWN_COMMAND",
		Summary:        fmt.Sprintf("unknown command %q", sub),
		RemediationCmd: "oathgate --help",
		WhyOneLiner:    "Supported commands: snap, list, diff, rewind, branch, pin, gc, verify, doctor, policy, completion, version.",
		ExitCode:       exitUsageErr,
	}, asJSON, showWhy)
}

func openEngineWithPolicy(ctx context.Context, homeDir string, activePolicy epvp.Policy, policyActive bool) (*engine.Engine, error) {
	eng, err := engine.OpenContext(ctx, homeDir)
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
		return exitOK
	}
	_, _ = fmt.Fprintf(stdout, "oathgate v%s\n", version.Version)
	return exitOK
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
