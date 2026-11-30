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
       └─ sandboxes/demo/supervisor.sock             (CLI RPC)
```

## Files

```
sandboxes/<name>/
  supervisor.sock          CLI RPC (AF_UNIX)
  supervisor.pid           PID of the supervisor
  gvproxy.yaml             generated egress configuration
  gvproxy.sock             qemu-protocol endpoint libkrun connects to
  gvproxy-services.sock    gvproxy REST/SSE endpoint (used by egress)
  logs/
    supervisor.log         supervisor stdout/stderr (self-redirected)
    console.log            guest console (with the libkrun binding)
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

`start` waits for the first non-starting state and then waits 300 ms more
before reporting success, so a VMM that dies immediately (for example the
current libkrun stub) is reported as a crash with the tail of `vmm.log`
instead of a misleading “running”.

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

- **The VMM is a stub.** `sluice __vmm` prints the configuration it will
  build (raw disks, no overlay, TSI off, gvproxy unix-stream net, reset
  exit code) and exits non-zero. The libkrun 2.0 binding is the next
  change; until then `start` always ends in `crashed` with that message
  in `vmm.log`.
- **`stop` terminates the VMM, not the guest.** A clean guest power-off
  needs the guest channel (`PowerOff`) and is part of the libkrun
  binding. Termination is recoverable: the work image is journaled, so
  the next mount replays it.
- **No guest channel yet**, so `agent_state` stays `not_started` and
  `console.log`/`agent.log` are empty. The freeze/lease protocol is
  already implemented on the guest side.
- **Runtime egress changes are refused with a clear error** until the
  #687 REST/SSE client is added. The startup allowlist is enforced by the
  generated gvproxy configuration.
- **PID reuse** is not fully guarded: liveness is checked, but the
  stored process start time is not compared yet.
