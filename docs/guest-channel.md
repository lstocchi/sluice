# The guest channel and the freeze lease

`sluice-guest` is PID 1 of the microVM. It connects out to the supervisor
over `AF_VSOCK` and speaks a length-prefixed JSON protocol
(`sluice-proto`). This document records the contract; both halves are
implemented. The supervisor listens on `sandboxes/<name>/guest.sock` and
libkrun bridges the guest's vsock connection to it.

## Framing and versioning

One frame is a 4-byte big-endian length followed by that many bytes of
UTF-8 JSON. The length is validated against an 8 MiB cap *before*
allocation, so a desynchronized or hostile peer cannot make the reader
reserve arbitrary memory. A partial header or payload is an error; a
clean EOF between frames is `None`.

The first exchange is versioned:

```
guest -> host  Hello { version, sandbox }
host -> guest  Welcome { version, mode, agent, workdirs, credential_paths }
```

Both sides compare `version` with `PROTOCOL_VERSION` (currently 3) and
refuse a mismatch. Version 2 moved the agent onto a pseudo-terminal and
added `Console`, `AgentInput` and `AgentResize`. Version 3 adds the sync
frames (`SyncBegin`, `SyncChunk`, `SyncEnd`, `SyncDone`, `SyncFailed`); a
version-2 guest image must be rebuilt before the new host can boot it.
The guest also refuses a `Welcome` whose mode differs
from its kernel command line, an empty agent command, or a working
directory that is not one of the mapped `/work` targets. `Error` before
`Welcome` is a clean refusal with a reason.

## Boot configuration

The VMM child passes everything through the kernel command line; the
guest parses only `sluice.*` keys and rejects unknown ones:

| Key | Meaning |
|---|---|
| `sluice.sandbox` | label, echoed in `Hello` (required) |
| `sluice.vsock_port` | supervisor port (required) |
| `sluice.mode` | `run` (default) or `recover` |
| `sluice.work_label` | ext4 volume label; default `sluice-work` |
| `sluice.work_uuid` | 32 hex digits; preferred over the label when set |

The guest mounts `/proc`, `/sys`, `/dev` and a `/run` tmpfs before it can
read `/proc/cmdline`, parses the boot configuration, then scans
`/sys/class/block` for ext4 superblocks. It mounts the single device whose
volume label or UUID matches — never a device index. Multiple matches are
an error, not a guess.

Credentials arrive after the handshake as `Credential { path, contents }`
frames and are written under `/run/sluice/` with 0600 (directories 0700);
the path is validated component by component. The agent starts only on
`StartAgent`, after the supervisor has sent those frames.

## The freeze lease

```
host -> guest  Freeze { lease, deadline_ms }
guest -> host  Frozen { lease } | FreezeFailed { lease, error }
host -> guest  Thaw { lease }
guest -> host  Thawed { lease } | ThawFailed { lease, error }
```

- Only one lease can be active. A second freeze is refused with
  `FreezeFailed` naming the active lease.
- `deadline_ms` is relative to receipt, so host and guest clock skew
  cannot extend or shorten it.
- A watchdog thread polls every 100 ms. When the deadline passes it runs
  FITHAW itself and sends `Thawed { lease }`. A host thaw that races this
  path gets `Thawed` again (an already-thawed lease is idempotent), never
  an error. The lease transition and its ioctl run under the same lock on
  both paths, so a lease expiring just as a new `Freeze` arrives cannot
  thaw the new lease.
- A thaw for an unrelated lease is `ThawFailed`; the supervisor treats
  that as an alarm.
- **Every exit path thaws before unmounting or powering off.** The
  watchdog is stopped first, then an active lease is ended and FITHAW is
  attempted; an unmount or power-off never runs under a freeze. If that
  final thaw fails, the guest reports `ThawFailed` and still shuts down,
  because leaving the VM alive with a stuck freeze is worse.

The host timeout is configured shorter than the guest deadline
(`freeze_host_timeout_ms` < `freeze_guest_deadline_ms`, enforced by the
config validator), so the host normally thaws first and the watchdog is
the stall path.

## The agent terminal

The agent runs on a pseudo-terminal (PTY) opened in the guest, not on
pipes. `setsid` plus `TIOCSCTTY` make the PTY its controlling terminal, so
`isatty(3)` is true, a TUI draws normally, and Ctrl-C reaches its foreground
process group. The master side is read in 16 KiB chunks and sent as
`Console` frames; `AgentInput` writes typed bytes back to the master, and
`AgentResize` applies `TIOCSWINSZ` (which also sends `SIGWINCH`). The guest
mounts `devpts` on `/dev/pts` at boot, because `openpty` needs it.

`sluice attach` is the host half: the supervisor forwards the client's
input and resize frames to the guest and streams `Console` bytes back. The
same raw bytes — VT/ANSI escape sequences included — are appended to
`logs/agent.log`, so `sluice logs` still works without a client attached.
Ctrl-] detaches without disturbing the agent.

## Sync

`sluice sync` streams a git bundle to the guest and resets one checkout:

```
host -> guest  SyncBegin { id, workdir, sync_ref, head, wip, bundle_len }
host -> guest  SyncChunk { id, data }        (<= 1 MiB each)
host -> guest  SyncEnd { id }
guest -> host  SyncDone { id }
guest -> host  SyncFailed { id, kind, error }
```

`head` is the host's branch tip (`None` for an unborn HEAD), `wip` is the
captured commit, and `sync_ref` is exactly `refs/sluice/sync/<label>`.
`bundle_len` is the exact byte count of the chunks that follow; the
largest accepted bundle is 8 GiB.

The guest validates the whole `SyncBegin` before writing a byte: the
workdir must be one of the `Welcome` targets, a `/work` path, and hold a
`.git`; the commit ids are 40 or 64 hex digits; the ref is the exact
expected name; and `bundle_len` bounds every chunk. A rejected chunk
discards the partial bundle, and so does a new `SyncBegin` arriving
before the previous stream's `SyncEnd` (the host abandoned it). The
chunks go to a temporary file under `/tmp`, outside `/work`, which is
deleted on every path. While a bundle is being applied, a new
`SyncBegin` is refused; the worker releases the job before it sends its
reply, so the host's next `SyncBegin` is never refused by mistake.

`SyncEnd` starts a worker thread (the channel reader keeps handling
console output and freezes) that runs, without a shell and with
`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.autocrlf=false`
and `safe.directory=*`:

```
git fetch --no-tags <bundle> <sync_ref>
git cat-file -e <wip>^{commit}
git checkout -f -B sluice-sync <head>
git restore --source=<wip> --worktree -- .
```

For an unborn `head`, the checkout step is replaced by
`read-tree --reset -u <empty tree>`, `update-ref -d refs/heads/sluice-sync`
and `symbolic-ref HEAD refs/heads/sluice-sync`: tracked files leave the
working tree, the index empties and the branch is unborn, even when an
earlier sync or the agent already created `sluice-sync` (where
`checkout --orphan` would refuse).

The branch and index end at `head`, and the working tree equals `wip`'s
tree: files the host deleted are removed, and host-untracked files show as
untracked. Agent-created untracked files and ignored files stay.
`core.autocrlf=false` is deliberate: `wip`'s blobs are already normalized
on the host, so ext4kit's snapshot normalizes them back to the same
objects.

A fetch that reports a missing prerequisite is `MissingPrerequisite`; the
host retries once with a full bundle. A missing `git` is `GitFailed` with
a clear message. An LFS-tracked file stays its pointer file, matching the
base; a required filter the image does not ship fails the sync with
`GitFailed` and names the likely cause. The guest is not consulted for
ids, refs or commits: the host's values are the only ones used.

## Agent supervision

The agent runs as a session and process-group leader with a cleared
environment plus `PATH`, `HOME=/root`, `TERM=xterm-256color` and the
boot-supplied variables. Terminal output is read in 16 KiB chunks as
`Console` frames; the exit code arrives as `AgentExited`. As PID 1 the guest reaps every child, including
orphaned grandchildren reparented to it, so zombies cannot accumulate. On
`PowerOff` the guest signals the agent's process group with SIGTERM and
waits up to two seconds for the agent to exit. As PID 1 it then kills and
reaps every process left — a shell or language server still holding a file
under `/work` would otherwise block the unmount — syncs, unmounts `/work`,
and calls `reboot(LINUX_REBOOT_CMD_POWER_OFF)`.

## Recover mode

`sluice.mode=recover` is the crash path used by `sluice rm`: mount
`/work` (the kernel replays the journal), unmount, power off. The agent
is not started and no channel is opened; the supervisor learns the
outcome from the VMM child's exit code.

## Host side

The supervisor binds `guest.sock` before the VMM starts, so a guest that
connects during boot finds it; the listener's backlog holds the
connection until the event loop accepts it. Accepted connections are
numbered and served on their own thread: the handshake happens there,
then a reader thread forwards `Log`, `Console`, `AgentStarted`,
`AgentExited`, `Frozen`/`FreezeFailed`, `Thawed`/`ThawFailed`,
`SyncDone`/`SyncFailed` and `Error`
frames while a writer thread carries `PowerOff`, `Freeze`, `Thaw`,
`AgentInput`, `AgentResize`, `SyncBegin`, `SyncChunk` and `SyncEnd` back.

- **Only a completed `Hello` claims the active slot.** A connection stays
  pending while it handshakes, so a local probe that connects and stays
  idle cannot lock the real guest out during boot. While a guest is
  active, extra connections are refused; after a reboot the VMM exit
  frees the slot, the supervisor restarts the VMM on the same disks, and
  the new guest connects to the same listener. Events are tagged with the
  connection number, so a late frame from a dead channel cannot change
  the new one's state.
- **Windows and BSDs inherit non-blocking mode through `accept`** (Linux
  does not). The supervisor clears it on every accepted socket — the
  guest channel and the CLI RPC socket — before reading.
- **Shutdown keeps draining.** When `stop` drops the event consumer, the
  reader keeps reading and discarding frames until the guest closes, so a
  flooding agent cannot fill the socket buffer and block its own unmount
  and power-off. `PowerOff` travels through the writer thread, which does
  not depend on event delivery.
- **`Console` frames go to `logs/agent.log`** (and to an attached
  client, if any). The older `Log` frames are still routed by stream:
  stdout and stderr to `logs/agent.log`, a `console` stream to
  `logs/console.log`. libkrun's console device also appends the guest
  console there, and `O_APPEND` keeps the two writers from interleaving
  partial writes.
- **The socket is private on Unix.** The sandbox directory is restricted
  to 0700 before `bind`, so the instant between the umask-created inode
  and the 0600 chmod is unreachable by other users. Windows AF_UNIX has
  no explicit ACL here yet.

`Welcome` is built once per supervisor by `GuestSetup::prepare`: the agent
command, its working directory (the first mapped target), every mapped
target, and the environment values and credential files from
`sandbox.toml`. The values are captured at `start`; a reboot replays them
rather than re-reading the host files or the secret store. A missing
secret or unreadable credential file fails `sluice start` rather than
booting a VM the agent cannot authenticate in.

## Current gap

The transitional `ext4kit create` CLI does not write a volume label, and
does not print the filesystem UUID. The VMM child therefore reads
`image_uuid` from the ext4kit tracking sidecar and puts it in
`sluice.work_uuid`; the label is left at the guest's `sluice-work`
default but never matches. When the ext4kit library's create result
exposes `fs_uuid` (and `volume_label`), `new` records the value in
`sandbox.toml` and the sidecar read goes away. As a diagnostic, the guest
prints every inspected device and its label when no match is found.
