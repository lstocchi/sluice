# The guest channel and the freeze lease

`sluice-guest` is PID 1 of the microVM. It connects out to the supervisor
over `AF_VSOCK` and speaks a length-prefixed JSON protocol
(`sluice-proto`). This document records the contract; the supervisor half
arrives with the VMM child in step 4.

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

## Current gap

The transitional `ext4kit create` CLI does not write a volume label, and
sluice cannot read the filesystem UUID without the ext4kit library API.
Until that API lands (with `volume_label` and the result UUID), the VMM
child has no value to put in `sluice.work_label` or `sluice.work_uuid`.
The guest side is complete and tested; wiring the value is a step-4/5
item. As a diagnostic, the guest prints every inspected device and its
label when no match is found.
