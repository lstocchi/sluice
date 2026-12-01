# The supervisor

Each sandbox has one supervisor process, started detached by `sluice
start`. It owns the gvproxy child, the VMM child, the local socket and
the logs. There is no global daemon: `sluice list` is a directory scan,
and each sandbox's probe asks its own socket.

```
sluice start demo
  └─ sluice --home ~/.sluice __supervisor demo      (detached)
       ├─ gvproxy -config sandboxes/demo/gvproxy.yaml
       ├─ sluice __vmm demo                          (VMM child, one process per VM)
       ├─ sandboxes/demo/supervisor.sock             (CLI RPC)
       └─ sandboxes/demo/guest.sock                  (guest channel; libkrun dials it)
```

## Files

```
sandboxes/<name>/
  supervisor.sock          CLI RPC (AF_UNIX)
  guest.sock               guest channel (libkrun dials it when the guest connects)
  supervisor.pid           PID of the supervisor
  gvproxy.yaml             generated egress configuration
  gvproxy.sock             qemu-protocol endpoint libkrun connects to
  gvproxy-services.sock    gvproxy REST/SSE endpoint (used by egress)
  logs/
    supervisor.log         supervisor stdout/stderr (self-redirected)
    console.log            guest console (libkrun console device)
    agent.log              agent output (guest channel)
    vmm.log                VMM child output
    gvproxy.log            gvproxy output
    egress.log             network decisions (with the REST/SSE client)
```

## RPC

Framed JSON over the socket, the same 4-byte length framing as the guest
channel (`sluice-proto::rpc`):

| Request | Reply |
|---|---|
| `Status` | `Status(SandboxStatus)`: VM state, agent state, mappings |
| `Stop` | `Ok`; the supervisor stops its children, removes the socket and exits |
| `EgressList` | `Ok` with the active allowlist (or "filtering is off") |
| `EgressAdd` / `EgressRemove` | `Error`: the #687 REST client lands next |

`list` and `inspect` probe with a 300 ms timeout. When no socket answers,
a live PID means `unknown`; a stale PID file (process gone) reads as
`stopped`, so a crashed supervisor never blocks `rm`.

## Lifecycle and exit codes

The VMM child's exit status is the whole interface (D7):

| Exit | Meaning | Supervisor action |
|---|---|---|
| 0 | guest powered off | state `stopped`; the image should be clean |
| 75 (`RESET_EXIT_CODE`) | guest rebooted | start a new VMM child on the same disks |
| anything else, or a signal | crash | state `crashed`, logs kept |

`start` waits for the first `running` state and then waits 300 ms more
before reporting success, so a VMM that dies immediately (a missing
libkrunfw, a bad disk) is reported as a crash with the tail of `vmm.log`
instead of a misleading “running”. `running` means the guest completed
the channel handshake, not merely that the VMM process exists; a guest
that never connects is a 20-second timeout with the tail of
`console.log`.

`stop` sends `PowerOff` over the guest channel and waits for the guest to
stop the agent, sync and unmount `/work` and power off. Only if that does
not produce a VMM exit within five seconds does the supervisor signal the
VMM child (and kill it two seconds later).

## Windows specifics

- **AF_UNIX** is not stable in `std` on Windows, so the supervisor uses
  the `uds_windows` crate for the socket. The path is length-checked
  against the transport's ~108-byte limit.
- **The detached supervisor is spawned with `CreateProcessW` and
  `bInheritHandles = FALSE`.** Rust's `Command` always enables handle
  inheritance on Windows; a supervisor inheriting the caller's pipe makes
  `sluice start | tee` hang forever because the pipe never sees EOF. The
  supervisor redirects its own stdout/stderr to `supervisor.log`.
- **The VMM child is a plain child process.** The Job Object
  (kill-on-close) from D7 is not wired yet; stopping a supervisor kills
  its children, but a hard kill of the supervisor can orphan them.

## Current limits

- **No snapshots yet.** The guest implements the freeze lease, but the
  supervisor has no `snapshot` RPC, so `Freeze`/`Thaw` are not sent and
  `sluice snapshot`/`diff` are the next change.
- **The work disk is found by UUID from the ext4kit sidecar.** The
  transitional `ext4kit create` CLI writes no volume label and does not
  print the filesystem UUID, so the VMM child reads `image_uuid` from the
  tracking sidecar. That is the one sidecar read sluice makes, and it goes
  away when ext4kit's library returns `fs_uuid`.
- **Runtime egress changes are refused with a clear error** until the
  #687 REST/SSE client is added. The startup allowlist is enforced by the
  generated gvproxy configuration.
- **PID reuse** is not fully guarded: liveness is checked, but the
  stored process start time is not compared yet.
