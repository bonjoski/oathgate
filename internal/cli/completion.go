package cli

import (
	"flag"
	"fmt"
	"io"
	"strings"
)

func cmdCompletion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("completion", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON errors")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	shellArg, flagArgs := extractPositional(args)
	if code, ok := parseOathgateFlags(fs, flagArgs, stdout, stderr, "Usage: oathgate completion <bash|zsh|fish>", "OATHGATE_COMPLETION_FLAGS", "oathgate completion zsh"); !ok {
		return code
	}
	shellArg, errCode, ok := resolveSingleSnapArg(fs, shellArg, stderr, "OATHGATE_COMPLETION_ARGS", "oathgate completion <bash|zsh|fish>", *asJSON, *showWhy)
	if !ok {
		return errCode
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
		return exitOK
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
		return exitOK
	case "fish":
		_, _ = fmt.Fprint(stdout, `# fish completion for oathgate
complete -c oathgate -f
complete -c oathgate -n "__fish_use_subcommand" -a "snap list diff rewind branch pin gc verify doctor policy completion version help"
complete -c oathgate -n "__fish_seen_subcommand_from completion" -a "bash zsh fish"
`)
		return exitOK
	default:
		return renderUsage(stderr, "OATHGATE_COMPLETION_SHELL", fmt.Sprintf("unsupported or missing shell %q (expected bash, zsh, or fish)", shellArg), "oathgate completion zsh", *asJSON, *showWhy)
	}
}
