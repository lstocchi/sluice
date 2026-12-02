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

Both sides compare `version` with `PROTOCOL_VERSION` (currently 1) and
refuse a mismatch. The guest also refuses a `Welcome` whose mode differs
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

## Agent supervision

The agent runs in its own process group with a cleared environment plus
`PATH`, `HOME=/root`, `TERM=dumb` and the boot-supplied variables.
stdout/stderr are pumped in 16 KiB chunks as `Log` frames; the exit code
arrives as `AgentExited`. As PID 1 the guest reaps every child, including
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
then a reader thread forwards `Log`, `AgentStarted`, `AgentExited`,
`Frozen`/`FreezeFailed`, `Thawed`/`ThawFailed` and `Error` frames while a
writer thread carries `PowerOff`, `Freeze` and `Thaw` back.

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
- **`Log` frames are routed by stream.** stdout and stderr go to
  `logs/agent.log`; a `console` stream goes to `logs/console.log`.
  libkrun's console device also appends the guest console there, and
  `O_APPEND` keeps the two writers from interleaving partial writes.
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
