# `oathgate` (`bonjoski/oathgate`)

[![CI](https://github.com/bonjoski/oathgate/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/oathgate/actions/workflows/ci.yml)
[![Paved-Road](https://github.com/bonjoski/oathgate/actions/workflows/paved-road.yml/badge.svg)](https://github.com/bonjoski/oathgate/actions/workflows/paved-road.yml)
[![CodeQL](https://github.com/bonjoski/oathgate/actions/workflows/codeql.yml/badge.svg)](https://github.com/bonjoski/oathgate/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/bonjoski/oathgate?color=blue)](https://github.com/bonjoski/oathgate/releases)
[![Go Version](https://img.shields.io/badge/go-1.27%2B-00ADD8.svg?logo=go)](https://golang.org)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![Sigstore Cosign](https://img.shields.io/badge/Signed_with-Sigstore_Cosign-blueviolet.svg)](https://docs.sigstore.dev)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Zero-SaaS](https://img.shields.io/badge/SaaS-Zero_(100%25_Local)-blueviolet.svg)](#security--operational-guarantees)

> [!NOTE]
> **Developer Tooling & Safe Harbor Scope:** `oathgate` is a 100% local, single-developer workstation utility built on standard OS Copy-on-Write filesystem primitives (`clonefile(2)`, `FICLONE`, `os.OpenRoot`, SQLite WAL) with zero cloud backends, zero network sockets, and zero fleet telemetry.

> **Instant Copy-on-Write Time-Travel Checkpoints for Coding Agents**  
> *Sub-10ms workspace checkpoints, reversible rewind, and parallel A/B branching — without polluting git history.*

```mermaid
flowchart LR
    WT["Active Worktree<br/>(APFS / Btrfs / XFS)"] --> Guard["os.OpenRoot Guard<br/>(Block escaping symlinks, FIFOs, setuid)"]
    Guard --> CoW["OS CoW Cloner<br/>(clonefile / FICLONE)"]
    CoW --> Store[("~/.oathgate/snapshots/<br/>(0700, FIFO GC)")]
    CoW --> DAG[("~/.oathgate/ledger.db<br/>SQLite WAL DAG")]
    DAG -.-> TM["tinmind<br/>(Auto trace bookmark)"]
    DAG -.-> CM["coppermind<br/>(Redacted dead_end log)"]
```

- **Native OS Copy-on-Write:** Uses macOS APFS `clonefile(2)` (`CLONE_NOFOLLOW`) and Linux `FICLONE` ioctl (with verified `os.OpenRoot` fallback) to snapshot entire worktrees — including untracked files & build artifacts — in milliseconds with near-zero extra disk blocks.
- **Reversible Rewind:** `oathgate rewind` always takes an automatic `pre-rewind` safety snapshot under a per-worktree `flock` and refuses to run while `.git/index.lock` is active.
- **Portfolio Native:** Auto-bookmarks active [`tinmind`](https://github.com/bonjoski/tinmind) traces (`TINMIND_SESSION_ID`), scrubs diff/memory secrets with `tinmind/pkg/redact`, and logs sanitized `dead_end` lessons straight into [`coppermind`](https://github.com/bonjoski/coppermind).
- **Hardened Fail-Closed:** Rejects escaping symlinks, FIFOs/sockets/devices, and `../` snap IDs; strips `setuid`/`setgid`/`sticky` bits; enforces depth (`64`) & entry (`250,000`) caps; zero network sockets and zero Touch ID stalls across $N=8$ parallel worktrees.

---

## Install

```bash
brew install bonjoski/tap/oathgate
```

Or build from source (Go 1.27+):

```bash
go install github.com/bonjoski/oathgate/cmd/oathgate@latest
```

---

## 💡 Core Use Cases & Recipes

### 1. Pre-Refactor Checkpoint, Secret-Safe Diff & Instant Rewind

```bash
# Take an O(1) CoW checkpoint before letting an agent refactor or installing a skill (`checkpoint` aliases `snap`)
oathgate checkpoint -m "before auth refactor"
# ✓ oathgate: snapshot og-20261214-a1b2c3d4 (apfs_clonefile, 6ms, 412 entries)

# Capture bare snapshot ID for scripts (-q/--quiet)
SNAP_ID=$(oathgate checkpoint -m "baseline" -q)

# Inspect what changed or detect self-overwritten skill files (secrets in .env / logs are scrubbed automatically)
oathgate diff latest

# Preview rewind without modifying files, then roll back cleanly
oathgate rewind latest --dry-run
oathgate rewind latest

# Verify stored snapshot SHA-512 integrity (exits 3 on tampering)
oathgate verify latest --json
```

### 2. Rewind a Failed Agent Approach & Teach `coppermind`

```bash
oathgate rewind og-20261127-a1b2c3d4 \
  --reason "circular import introduced in pkg/auth" \
  --record-dead-end
```

### 3. Branch a Checkpoint to A/B Test Two Agent Strategies

```bash
oathgate branch og-20261127-a1b2c3d4 ../repo-try-b
```

### 4. Pin Milestones, Dry-Run GC & Harden Store Permissions

```bash
oathgate pin og-20261127-a1b2c3d4
oathgate gc --max-snaps 25 --max-hours 72 --dry-run
oathgate gc --max-snaps 25 --max-hours 72
oathgate doctor --fix --dry-run
oathgate doctor --fix
oathgate policy manifest --json
oathgate completion zsh > "${fpath[1]}/_oathgate"
```

See [docs/use-cases/01-agent-time-travel-and-rewind.md](docs/use-cases/01-agent-time-travel-and-rewind.md) for the complete `tinmind` + `oathgate` + `coppermind` workflow.

---

## Security & Operational Guarantees

| Invariant | Guarantee |
| :--- | :--- |
| **Hop Tax** | `0ms` on read-only commands; `~11ms` end-to-end on a 500-file APFS repo (with full `os.OpenRoot` pre-walk + WAL commit) |
| **Concurrency ($N=8$)** | Per-worktree `flock` inside `~/.oathgate/locks/`, SQLite WAL (`busy_timeout=5000`) outside clone I/O, 0 Touch ID stalls |
| **Path & Privilege Safety** | `CLONE_NOFOLLOW`, escaping-symlink & FIFO/socket/device refusal, strict `og-YYYYMMDD-<8-hex>` IDs, `setuid`/`setgid`/`sticky` stripped |
| **Rewind Safety** | Automatic `pre_rewind` safety snapshot before every rewind + fail-closed `.git/index.lock` guard |
| **Secret Redaction** | All `diff` previews and `--record-dead-end` Coppermind payloads scrubbed via `tinmind/pkg/redact` |
| **Policy Enforcement (`EPVP 1.0`)** | Embeds [`policy.manifest.json`](policy.manifest.json) (`oathgate policy manifest`), validates `oathgate policy validate --stdin`, and enforces `BONJOSKI_POLICY_OATHGATE` fail-closed at startup |

---

## Threat Model & Non-Goals

- **Threat Model Covered:** Local agent accidents (`rm -rf`, bad refactors), untrusted worktree symlink/FIFO/setuid traps inside agent-edited trees (`CLONE_NOFOLLOW`, `os.OpenRoot`, escaping-symlink refusal, `setuid`/`setgid`/`sticky` stripping), offline store tampering (`verify` CNSA 2.0 `SHA-512` tree digest check exiting `3`), and accidental store exposure (`0700` dir / `0600` WAL DB enforced by `O_NOFOLLOW` `doctor --fix`).
- **Explicit Non-Goals:** `oathgate` is **not** a distributed backup service, remote artifact server, kernel sandbox, or replacement for `git` commits/signing. Always commit reviewed work via `git commit -S`.
- **Canonical Exit Codes:** `0` ok / `--help` | `1` runtime / degraded `doctor` | `2` invalid CLI usage | `3` snapshot integrity tamper (`verify`) | `10` policy refusal (`.git/index.lock` active, invalid snap ID, tree bounds exceeded) | `11` snapshot not found | `126` unsafe store / symlink refused.

---

## License

Apache 2.0 — see [LICENSE](LICENSE).
