# `oathgate` AI Agent Guidelines

> **Repository:** `bonjoski/oathgate` (🟢 `PUBLIC_OSS` Safe Harbor)  
> **Scope:** `bonjoski/oathgate` (`.coppermind.yaml`)

## Architectural Invariants

1. **Zero Cloud / Zero Network:** Strictly local filesystem + SQLite WAL utility with zero network sockets.
2. **CoW Speed & Safe Fallback (`pkg/cloner`):** macOS `unix.Clonefile(..., unix.CLONE_NOFOLLOW)`, Linux `unix.IoctlFileClone`, verified `os.OpenRoot` copy fallback.
3. **Fail-Closed Confinement:** Reject escaping symlinks, FIFOs/sockets/devices, invalid snap IDs (`^og-[0-9]{8}-[0-9a-f]{8}$`), active `.git/index.lock` on rewind, and strip `setuid`/`setgid`/`sticky` bits.
4. **Portfolio Integration:** Reuse `github.com/bonjoski/kit/{ux,epvp,buildinfo}`, `github.com/bonjoski/kit/uds`, and `github.com/bonjoski/tinmind/pkg/{redact,trace}`; never duplicate secret redaction, EPVP parsing, or `UB-CLI-v2` formatting.
5. **Concurrency ($N=8$):** Per-worktree `flock` inside `~/.oathgate/locks/`, SQLite WAL (`busy_timeout=5000`) metadata writes strictly outside filesystem cloning, zero Touch ID stalls.
6. **Commit & Release Discipline:** Bump `VERSION` + `pkg/version/version.go` and sync `bonjoski/homebrew-tap` on release; follow universal pre-commit audit, commit-approval, and GPG signing rules in `~/.gemini/GEMINI.md`.
