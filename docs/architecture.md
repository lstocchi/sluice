# Architecture

Sluice is a Rust workspace with two binaries (`sluice`, `sluice-guest`)
and one shared types crate (`sluice-proto`). The supervisor and VMM child
entry points live in the `sluice` binary.

## Process model

```
sluice CLI ──unix socket──▶ supervisor (one per sandbox)
   │                          ├── gvproxy child (user-mode NAT + #687 filter)
   └── attach (PTY) ─────────┤── guest channel ──▶ sluice-guest (PID 1 in guest)
                              └── VMM child (libkrun; its run() never returns)
```

The CLI never freezes the guest and never owns a snapshot: it sends an
RPC. A Ctrl-C on the CLI therefore cannot leave `/work` frozen. The VMM
is a **separate process** because libkrun's `run` takes over its process;
its exit code distinguishes power-off (0), reboot (the reset code) and a
crash (anything else).

The supervisor owns gvproxy, the local socket, the logs, the VMM child's
exit code and the guest channel. The VMM child links libkrun 2.0 as a
crate and boots the two raw disks; the guest connects out over virtio-vsock,
which libkrun bridges to the unix socket the supervisor listens on.
`LocalProbe` asks the socket, and falls back to a PID check.

## Modules

| Module | Responsibility |
|---|---|
| `cli`, `main` | clap surface and dispatch; commands return printable text |
| `config` | `config.toml`: agent registry, supervisor defaults, image tag override |
| `paths` | XDG-aware layout (default `~/.sluice`) and sandbox-name validation |
| `label` | `<sanitized-name>-<6 hex>` generation with collision retries |
| `state` | `sandbox.toml` schema, validation, atomic read/write |
| `secrets` | `SecretStore`; DPAPI on Windows, explicit refusal elsewhere |
| `disk` | hole-preserving root-disk copies (`FSCTL_SET_SPARSE`/seek) |
| `egress` | allowlist validation, regex escaping/anchoring, gvproxy YAML configuration |
| `repo` | git repository discovery, `refs/ext4kit/<label>` listing, the review diff and the sync bundle (`Bundler`) |
| `ext4kit` | the `WorkDiskBuilder`, `ImagePuller`, `Snapshotter`, `WorkingTreeCapture` and `Rebaser` boundaries over ext4kit; test fakes |
| `secret_scan` | the per-snapshot scan of published blobs for injected secrets |
| `supervisor` | `SupervisorProbe`, the `AF_UNIX` socket, CLI RPC client, lifecycle runtime, gvproxy child, the guest channel, the attach session, the snapshot loop, the sync flow and the VMM child |
| `terminal` | raw console mode and window size for `sluice attach` (Unix and Windows) |
| `context` | assembles the real dependencies once per CLI invocation |
| `commands/*` | `new`, `list`, `inspect`, `rm`, `start`, `stop`, `attach`, `snapshot`, `sync`, `diff`, `logs`, `egress`, `images list/pull`, `preflight` |
| `sluice-proto` | `VmState`, `AgentState`, `SandboxStatus`, `MappingView`; the framed `Message` protocol |
| `sluice-guest` | PID 1: early mounts, work-disk discovery, vsock session, agent supervision, freeze lease and watchdog, bundle application (`sync`), recover boot |

## Boundaries

**ext4kit owns the image and its sidecar.** Sluice never walks either
itself. Creating a work disk goes through `ext4kit::api::create`, which
returns the filesystem UUID with the rest of its report; `new` records
that value in `sandbox.toml` and `start` builds `sluice.work_uuid` from
it, so nothing reads the tracking sidecar for the guest's kernel command
line. Snapshotting goes through `ext4kit::api::snapshot`: the freeze
guard has to run in-process between the last image read and the ref
update. A sync uses `ext4kit::api::capture_working_tree` and
`ext4kit::api::rebase`; sluice never reimplements their ignore, blob
limit or line-ending rules. Only importing an OCI image still uses the
`ext4kit` binary, through `ImagePuller`, because that entry point is not
part of the library yet. The `WorkDiskBuilder`, `ImagePuller`,
`Snapshotter`, `WorkingTreeCapture` and `Rebaser` traits are the seams
that switch without touching the commands.

**git is read directly by sluice**, but only for repository discovery,
for listing/deleting `refs/ext4kit/<label>` refs, for the review diff and
for building a sync's temporary bundle. Review is
`git diff refs/ext4kit/<label>/base refs/ext4kit/<label>/head`.

**The supervisor owns the children.** `sluice start` spawns a detached
`__supervisor`; the supervisor writes `gvproxy.yaml`, starts gvproxy,
binds the guest-channel socket, starts a VMM child and classifies its exit
code (0 power-off, 75 reboot, anything else crash). It serves the guest
channel: handshake, credentials, `StartAgent`, log streaming and
`PowerOff`. `sluice stop` is an RPC so a CLI Ctrl-C cannot leave children
behind. `list`/`inspect` probe the socket with a short timeout. See
[supervisor.md](supervisor.md).

**The supervisor owns every snapshot of a running guest.** `sluice
snapshot` is an RPC. The supervisor freezes the guest with a lease, runs
ext4kit on a worker thread with `before_publish` gated on the host's
lease and the guest's last acknowledgement, and thaws on every path; the
host timeout and the guest watchdog are independent stall paths. The CLI
never freezes, so a Ctrl-C cannot leave `/work` frozen. See
[supervisor.md](supervisor.md).

**The supervisor owns every sync of a running guest.** `sluice sync` is
an RPC, serialized with snapshots. The supervisor runs a pre-sync
snapshot, captures each repository-root mapping (or the one requested,
or uses a `--ref` commit instead of the working tree) on the host,
streams a git bundle to the guest, and only then rebases the tracking
chain. A repository that fails before the guest acknowledges
never reaches the rebase. See [supervisor.md](supervisor.md).

**`rm` owns the final snapshot and the recovery boot.** The VM is already
stopped, so there is no guest to freeze: the CLI runs ext4kit with
`before_publish` always true and scans what it published. An image the
guest left unclean is booted once with `sluice.mode=recover`, which
replays its journal through the kernel and powers off; the final
snapshot is then retried. The VMM child skips its vsock and virtio-net
devices in that mode, so the boot needs no gvproxy or supervisor. See
[supervisor.md](supervisor.md).

**The guest configures its own network.** The libkrunfw kernel has no
IP autoconfiguration and the guest runs no DHCP client, so `sluice-guest`
assigns gvproxy's fixed virtual network (192.168.127.2/24, gateway and DNS
192.168.127.1) before the agent starts. That keeps gvproxy the only path
in or out. See [egress.md](egress.md).

**Egress is generated, not passed through.** Every `egress` entry is
validated as a DNS name, lower-cased, escaped and anchored; a leading
`*.` becomes an explicit subdomain expression. The gvproxy configuration
carries no host-loopback NAT and no gateway virtual IPs. See
[egress.md](egress.md).

**The guest channel is the only control path.** The guest connects out
over `AF_VSOCK`, sends `Hello { version, sandbox }`, and validates the
host's `Welcome` (version, mode, agent command, `/work` paths). Agent
output and freeze events travel back as framed JSON; terminal input and
resizes travel the other way, and `sluice attach` multiplexes them over
the supervisor socket. The protocol and the lease state machine are
documented in [guest-channel.md](guest-channel.md).

**The image cache is per agent and tag.** `images pull` imports through
ext4kit, which prefers an image already present in a local Podman or
Docker engine and otherwise fetches it from the OCI registry. The import
goes to a hidden `.<file>.partial` beside the cache and is renamed into
place, so `new` can never copy a half-imported root disk. The cached file
is read-only input for the sparse per-sandbox copy; nothing writes back
to it.

**Secrets by reference.** `sandbox.toml` stores the environment variable
name and a secret-store key, never a value. On Windows the value is
encrypted with DPAPI under the current user and bound to the
`sluice/v1` entropy, so a copied file is useless to another user or
tool. Unix backends (keychain/libsecret) are not implemented yet; the
Unix build refuses to store rather than falling back to plaintext.

## Invariants

- **No host path in the guest.** `new` only imports folders through
  ext4kit into the work image; nothing is shared with the VMM at runtime.
- **Folders must be in a git repository**, and every stored host path is
  absolute and normalized (forward slashes, upper-case drive on Windows)
  the same way ext4kit records it.
- **One label per incarnation.** `new` refuses a sanitized-name collision
  and retries a label that already appears in a sandbox or in any source
  repository's refs.
- **State is written last.** `sandbox.toml` appears only after the disks
  and secrets are in place; an interrupted `new` is cleaned up, and a
  directory without `sandbox.toml` is skipped by `list`.
- **Errors clean up.** A failed `new` removes its directory and secret
  prefix. ext4kit refs can remain, but carry a unique label and are
  reported with their deletion commands.
- **No unsafe outside the OS boundary.** `unsafe` is denied at the
  workspace level; DPAPI, `DeviceIoControl`, the Windows process queries
  and the non-inheriting `CreateProcessW` spawn, and the Unix
  `setsid`/kill calls are the only exceptions, each with a safety
  argument.
- **Preflight distinguishes "not yet" from "broken".** A failure means an
  implemented command cannot work (git, ext4kit, writable state). A piece
  that arrives in a later step (the gvproxy filter) is a warning naming
  that step; a missing libkrunfw surfaces from libkrun when the VMM
  child boots, with its own ABI check.
- **Every freeze is followed by a thaw.** The supervisor thaws on every
  snapshot exit path (timeout, error, channel loss), the guest thaws on
  its own power-off path before unmounting `/work`, and its watchdog
  thaws if the host disappears. `before_publish` blocks publication
  whenever the host's lease or the guest's last acknowledgement says the
  freeze was lost.
- **A published snapshot is scanned for injected secrets.** The scan only
  reads git; it compares the new blobs against the values sluice injected
  (literal, base64, URL-encoded) and prints only their labels.
- **A capture never touches the host's git state.** `capture_working_tree`
  works on a throwaway copy of the index, so a sync leaves the real index,
  every ref and the working tree byte-identical.
- **Host decisions use host values only.** The guest's sync reply is
  untrusted input for the report; commit ids, refs and the new base all
  come from the host. A temporary `refs/sluice/sync/<label>` is deleted on
  every path, and the bundle only ever carries that ref.
