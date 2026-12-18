# sluice

microVM sandboxes for AI agents, built on [ext4kit] and [libkrun].

An AI agent (Claude Code, opencode, …) works inside a microVM on an ext4
disk built from your git repositories. You never enter the VM. Sluice
starts it, drives the snapshot loop, and hands the agent's work back to
git for review. The only path from the sandbox to the host is the reviewed
`refs/ext4kit/<label>` chain in your own repositories.

```sh
sluice new demo --agent claude-code --folder C:/src
sluice start demo
# ... the agent works ...
sluice snapshot demo
sluice diff demo
# ... review and apply the work on the host, committed or not ...
sluice sync demo
```

## Status

This repository contains the workspace, configuration, sandbox state,
secret store, the `new`/`list`/`inspect`/`rm` commands, the image cache,
`preflight`, the egress policy, the guest-side binary (`sluice-guest`)
with its protocol, the per-sandbox supervisor with
`start`/`stop`/`logs`, and the snapshot loop with `snapshot`, `diff`, and
`rm`'s final snapshot and recovery boot. `start` boots the microVM with
libkrun, the supervisor runs the guest channel that starts the agent on a
pseudo-terminal and streams its output, `attach` bridges your terminal to
that PTY, and `snapshot` freezes the guest, publishes the work
to `refs/ext4kit/<label>/head` and scans it for injected secrets. `sync`
puts the host's current branch — uncommitted changes included — back into
the running guest and restarts the review chain. `rm`
snapshots a stopped sandbox one last time (booting it once to replay a
crashed journal when needed) before deleting it. The running sandbox's
egress allowlist can be inspected and changed with `sluice egress`.

| Area | State |
|---|---|
| Workspace, config, state layout, labels | implemented |
| DPAPI secret store | implemented on Windows; Unix keychain is pending |
| `new`, `list`, `inspect` | implemented |
| `rm` | implemented: final snapshot, recovery boot, surviving-refs report |
| `images list`, `images pull`, `preflight` | implemented |
| egress allowlist policy + gvproxy config | implemented; runtime `egress add|rm|ls` via the #687 REST API |
| ext4kit work-disk creation and OCI import | implemented via the `ext4kit` CLI |
| `sluice-guest` (PID 1, channel, freeze lease/watchdog, recover boot) | implemented; runs inside the VM |
| supervisor, socket RPC, `start`/`stop`/`logs`, gvproxy child | implemented |
| libkrun 2.0 VMM child (raw disks, vsock, virtio-net, console) | implemented |
| guest channel (handshake, credentials, agent start, log streaming) | implemented |
| interactive console (`attach`, PTY in the guest) | implemented; Ctrl-] detaches |
| snapshot loop (freeze, ext4kit, thaw, retries, secret scan) and `diff` | implemented; `--watch` is pending |
| `sync` (host working tree → running guest, tracking rebase) | implemented for repository-root mappings |

The architecture and the current boundaries are in
[docs/architecture.md](docs/architecture.md); the guest protocol and the
freeze lease are described in [docs/guest-channel.md](docs/guest-channel.md),
the egress rules in [docs/egress.md](docs/egress.md), and the supervisor
lifecycle in [docs/supervisor.md](docs/supervisor.md).

## Requirements

- Rust 1.100 (pinned in `rust-toolchain.toml`)
- [`ext4kit`](https://github.com/redhat-developer/ext4kit), linked as a
  library, pinned to a git revision (Cargo.lock records the exact commit).
  `sluice new`, `snapshot`, `sync` and `rm` all run in-process: the freeze
  guard has to sit between the last image read and the ref update, and the
  capture/rebase operations have no CLI. The `ext4kit` binary is still
  needed only by `sluice images pull`, from `PATH` or
  `SLUICE_EXT4KIT=/path/to/ext4kit`, because the OCI import entry point is
  not part of the library yet.
- **libkrun 2.0**, linked as the Rust crate, pinned to a git revision
  (Cargo.lock records the exact commit) until libkrun v2 is published,
  the same way krunai tracks it.
- **libkrunfw ABI 6** (`libkrunfw.dll`, `libkrunfw.so.6` or
  `libkrunfw.6.dylib`) on the loader path: the VMM child loads the guest
  kernel from it at boot, and libkrun reports a missing or mismatched
  library when the child starts.
- git, for repository discovery and the refs printed by `sluice rm`
- a local Podman or Docker engine is optional: `sluice images pull`
  imports an image that is already present there without using the
  network, and otherwise fetches it anonymously from its OCI registry

`sluice images pull` fills the image cache that `new` copies from; it
prefers an image already present in a local Podman or Docker engine and
only falls back to the registry. Run `sluice preflight` to see what is
available. Its warnings name the step that will use each missing piece;
only failures block the commands that exist today.

## Build and test

```sh
cargo build
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

Tests never need a VM, ext4kit, or a real image: the ext4kit boundary, the
supervisor probe and the secret store are traits with fakes. Tests that
create repositories use a temporary directory and do not touch your git
configuration.

## State layout

Sluice follows the XDG base directories:

```
$XDG_CONFIG_HOME/sluice/config.toml      # agent registry, supervisor defaults
$XDG_CACHE_HOME/sluice/images/<agent>-<tag>.img  # cached root disks, imported with `sluice images pull`
$XDG_CACHE_HOME/sluice/kernels/
$XDG_STATE_HOME/sluice/sandboxes/<name>/
  sandbox.toml                           # folders, agent, resources, label, secret *references*
  work.img                               # ext4kit-tracked work disk
  work.img.ext4kit-tracked
  root.img                               # sparse copy of the cached agent image
  vmm.lock                               # held by `__vmm` while it has the disks open
  guest.sock                             # guest channel while the supervisor runs
  gvproxy.sock, gvproxy-services.sock    # gvproxy endpoints while it runs
  logs/                                  # console, agent, vmm, supervisor, gvproxy, egress, recovery
$XDG_STATE_HOME/sluice/secrets/          # DPAPI-protected values (Windows)
$XDG_RUNTIME_DIR/sluice/sandboxes/<name>/supervisor.pid
```

The XDG directories are opt-in: anything whose variable is unset (or set
to a relative path, which the spec says to ignore) falls back to
`~/.sluice`, so with no XDG variables every file lives under `~/.sluice`
as before. The PID file also falls back to the state tree when
`XDG_RUNTIME_DIR` is unset. `--home DIR` or `$SLUICE_HOME` puts every
file under one explicit root.

The ext4kit label is `<sanitized-name>-<6 hex>`, generated at `new` and
recorded in `sandbox.toml`. `rm` leaves the old refs in your repositories,
so the random suffix is what lets `sluice rm demo && sluice new demo`
work.

## Usage

```sh
sluice preflight                          # platform, tools, state
sluice images pull claude-code            # import into the image cache
sluice images list
sluice new demo --agent claude-code --folder C:/src
sluice start demo                          # boots the VM and attaches its console
sluice attach demo                         # reattach after Ctrl-] or closing the terminal
sluice start --no-attach demo              # boot only (scripts)
sluice list
sluice inspect demo
sluice logs demo --follow
sluice egress ls demo                      # runtime and config allowlists
sluice egress add demo registry.npmjs.org  # allow until the sandbox stops
sluice snapshot demo                       # freeze → ext4kit → thaw
sluice diff demo                           # git diff base..head
sluice sync demo                           # host branch (and pending changes) → guest
sluice sync demo app --ref v1.2            # only /work/app, reset to that commit
sluice stop demo
sluice rm demo                             # final snapshot, recovery boot if needed
```

`--folder` takes a host directory and, optionally, the guest directory it
fills: `--folder C:/src` copies the folder to `/work/src` (its name),
`--folder C:/src:/app` copies it to `/work/app`, and
`--folder C:/src:/work/app` is accepted as already qualified, so a path
copied from the agent's session works as is. Targets name the work disk,
which the guest mounts at `/work`. `/` and `/work` are both refused: each
names the root of the work disk, and a folder cannot become the
filesystem root.

`images pull` imports through ext4kit's `create --from`: an image already
present in a local Podman or Docker engine is used first, otherwise it is
fetched anonymously from the OCI registry. An import is written to a
temporary file and renamed into place: an interrupted pull never leaves a
half image that `new` would copy.

### Interacting with the agent

`sluice start demo` attaches the console automatically once the VM is
running. On Windows this opens a separate console window titled
`sluice: demo`, so the PowerShell that ran `start` returns and stays
usable; on Unix it attaches in the current terminal. The window runs the
same bridge as `sluice attach`: raw mode and the agent's pseudo-terminal,
so a full-screen agent such as Claude Code works normally; the same raw
terminal output still lands in `logs/agent.log`. Press **Ctrl-]** (or
close the window) to detach; the detached supervisor keeps the VM and
agent running, and `sluice attach demo` (also spelled `sluice console
demo`) reconnects in the current terminal. Only one client can be
attached at a time. `sluice start --no-attach demo` boots without opening
a console, and a non-terminal stdin or stdout never opens one, so scripts
behave as before. An agent that has already exited must be
relaunched with `sluice stop demo && sluice start demo`.

### Reviewing the work and syncing it back

The review chain is a git history per repository:

```sh
sluice snapshot demo                 # publish the agent's work to refs/ext4kit/<label>/head
sluice diff demo                     # git diff base..head
git -C C:/src cherry-pick <sha>      # or apply the diff by hand
```

Committing the applied work on the host is optional. Once the host branch
is the state the agent should continue from, `sluice sync demo`:

1. snapshots the agent's work one last time, so the review just made is
   complete;
2. captures the host's working tree — committed and uncommitted changes,
   deletions and untracked non-ignored files — into a temporary `wip`
   commit, without touching the host's index, refs or files;
3. sends a git bundle to the running guest, which checks out the fixed
   `sluice-sync` branch at the host's HEAD and restores the captured tree;
4. moves `refs/ext4kit/<label>/base` to `wip` and retires the old
   `base`/`head` under `previous/<timestamp>/`.

To sync one repository of a sandbox that maps several, name its guest
directory: `sluice sync demo app` (or `/work/app`, as `sluice inspect`
lists it). Repositories you do not name are left as they are. A sandbox
with no repository mapped at its root is refused before anything runs.

To put the guest at a commit other than your checked-out working tree,
pass `--ref` with any git revision — a SHA, a tag, another branch:
`sluice sync demo app --ref v1.2`. The revision is resolved on the host,
your uncommitted changes are ignored, and the guest ends up exactly at
that commit with nothing pending; the review chain restarts from it. The
host's checkout is not touched. `--ref` needs the target when the sandbox
maps more than one repository, including one mapped only by subfolders.

The VM and the agent session keep running, and the guest needs no network
or credentials. Files the agent created and gitignored paths stay in
`/work`, so builds stay incremental. `sluice diff` afterwards shows only
what the agent does after the sync.

Two consequences are worth knowing:

- **An agent-created untracked file shows up as an addition after a
  sync.** It is still in the guest, but the new base does not contain it,
  so the next snapshot publishes it. Delete it in the guest first if it
  should not be part of the review.
- **Sync only handles repositories mapped at their root.** A folder whose
  host path is a subdirectory of its repository is skipped with a note,
  because `/work/<target>/.git` would not exist.

A stopped sandbox must be started first. Sandboxes created with
`--include-ignored` are refused: their baseline contains ignored files,
which a working-tree capture can never reproduce.

## Security model (short version)

- The agent is untrusted and root in its own VM. Sluice's host-side
  boundary is that no host directory is shared into the VM; work leaves
  only through reviewed git refs.
- Secrets are referenced from `sandbox.toml`, never stored there; values
  are protected with DPAPI on Windows.
- The freeze used during snapshots is cooperative, not a security
  boundary. Integrity rests on ext4kit's hostile-input reader and human
  review of the diff.
- Every snapshot scans the published blobs for the values sluice
  injected, in literal, base64 and URL-encoded forms, and warns before
  you review. The scan bounds detection, not the agent's ability to copy
  a secret: rotate anything it reports.
- A sync sends the host's content to the guest unscanned: the host is
  trusted, and the guest already holds every value sluice injects. A sync
  bundles only the temporary `refs/sluice/sync/<label>` ref (never every
  ref), and treats every guest reply as untrusted: it is size-capped and
  stripped of terminal escapes before it reaches the report.

The full model, including the egress filter, will be documented as it is
built.

[ext4kit]: https://github.com/redhat-developer/ext4kit
[libkrun]: https://github.com/containers/libkrun
