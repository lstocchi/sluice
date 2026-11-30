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
```

## Status

This repository currently contains the workspace, configuration,
sandbox state, secret store and the `new`/`list`/`inspect`/`rm` skeleton.
It builds and is unit-tested, but it does not boot a VM yet.

| Area | State |
|---|---|
| Workspace, config, state layout, labels | implemented |
| DPAPI secret store | implemented on Windows; Unix keychain is pending |
| `new`, `list`, `inspect`, `rm` | implemented (no final snapshot in `rm` yet) |
| ext4kit work-disk creation | implemented via ext4kit |
| Root-image pull, `doctor` | not implemented yet |
| `sluice-guest`, supervisor, VMM child, snapshots | pending |

Changes are recorded in [docs/implementation-log.md](docs/implementation-log.md).
The architecture and the current boundaries are in
[docs/architecture.md](docs/architecture.md).

## Requirements

- Rust 1.100 (pinned in `rust-toolchain.toml`)
- [`ext4kit`](https://github.com/redhat-developer/ext4kit), for
  `sluice new`: until the library's tracked API is available, `new` runs
  the binary from `PATH` or `SLUICE_EXT4KIT=/path/to/ext4kit`
- git, for repository discovery and the refs printed by `sluice rm`

The agent's OCI image must already be available as a cached root disk
under `$XDG_CACHE_HOME/sluice/images/` (default `~/.sluice/images/`, or
`$SLUICE_HOME/images/` when that is set). Image pulling
(`sluice images pull`) is not implemented yet.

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
$XDG_CACHE_HOME/sluice/images/<agent>-<tag>.img  # cached root disks
$XDG_CACHE_HOME/sluice/kernels/
$XDG_STATE_HOME/sluice/sandboxes/<name>/
  sandbox.toml                           # folders, agent, resources, label, secret *references*
  work.img                               # ext4kit-tracked work disk
  work.img.ext4kit-tracked
  root.img                               # sparse copy of the cached agent image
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

## Security model (short version)

- The agent is untrusted and root in its own VM. Sluice's host-side
  boundary is that no host directory is shared into the VM; work leaves
  only through reviewed git refs.
- Secrets are referenced from `sandbox.toml`, never stored there; values
  are protected with DPAPI on Windows.
- The freeze used during snapshots is cooperative, not a security
  boundary. Integrity rests on ext4kit's hostile-input reader and human
  review of the diff.

The full model, including the egress filter, will be documented as it is
built.

[ext4kit]: https://github.com/redhat-developer/ext4kit
[libkrun]: https://github.com/containers/libkrun
