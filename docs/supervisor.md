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
| `Snapshot` | `Ok` with the report, or `Error` with the reason; the reply arrives after the guest is thawed |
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

## Snapshots

`sluice snapshot` is an RPC; the supervisor owns the whole freeze loop
(`supervisor/snapshot.rs`), so a Ctrl-C on the CLI cannot leave `/work`
frozen. One snapshot runs at a time and a second request is refused.

1. The supervisor sends `Freeze { lease, deadline_ms }`. The host timeout
   (`freeze_host_timeout_ms`, 30 s by default) is shorter than the guest
   deadline, so the host normally thaws first.
2. On `Frozen`, the host lease is valid. ext4kit's snapshot runs on its
   own thread while the event loop keeps routing acknowledgements and
   timeout signals. `before_publish` publishes only while the host lease
   is valid *and* the guest's last acknowledgement was `Frozen`.
3. A host timeout clears the lease, sends `Thaw` and records the window;
   the still-running ext4kit call refuses to publish. A guest watchdog
   thaw or a closed channel blocks publication the same way.
4. The reply is written on a clone of the CLI's connection when the
   snapshot finishes, including the per-repository outcomes, the freeze
   window (`Thawed` − `Frozen`) and the secret-scan warnings.

`FreezeLost`, `Unstable` and a per-repository `Concurrent` get one fresh
freeze and run. `JournalNotEmpty` under a confirmed freeze is a
coherence bug or an agent fighting the freeze: it is surfaced, not
retried. A UUID mismatch and a budget overrun are user decisions
(`--ignore-uuid`, the size flags).

After the run, the published blobs (`base..head`) are scanned for the
literal, base64 and URL-encoded injected secrets; a hit is appended to
the reply and written to `supervisor.log` without the value.

`stop`, a VMM exit and a guest channel close clear the lease before
teardown. The guest thaws itself on its power-off path, and its watchdog
thaws if the host disappears entirely.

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

- **`rm` has no final snapshot or recovery boot yet.** `sluice rm` still
  refuses tracked work unless `--discard-unsnapshotted` is passed.
- **The work disk is found by UUID from the ext4kit sidecar.** The
  transitional `ext4kit create` CLI writes no volume label and does not
  print the filesystem UUID, so the VMM child reads `image_uuid` from the
  tracking sidecar. That read goes away when ext4kit's library returns
  `fs_uuid`; `Ext4kitSnapshotter` also opens the image and its sidecar
  for its UUID pre-check, but only to classify a mismatch.
- **Runtime egress changes are refused with a clear error** until the
  #687 REST/SSE client is added. The startup allowlist is enforced by the
  generated gvproxy configuration.
- **PID reuse** is not fully guarded: liveness is checked, but the
  stored process start time is not compared yet.
