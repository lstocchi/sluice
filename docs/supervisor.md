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
  root.img                 sparse copy of the cached agent image
  work.img                 ext4kit-tracked work disk
  work.img.ext4kit-tracked  its tracking sidecar
  vmm.lock                 exclusive lock held by `__vmm` while it has the disks attached
  sync.bundle              temporary bundle of a running sync (deleted when it ends)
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
    recovery.log           console and VMM output of `rm`'s recovery boot
```

## RPC

Framed JSON over the socket, the same 4-byte length framing as the guest
channel (`sluice-proto::rpc`):

| Request | Reply |
|---|---|
| `Status` | `Status(SandboxStatus)`: VM state, agent state, mappings |
| `Stop` | `Ok`; the supervisor stops its children, removes the socket and exits |
| `Snapshot` | `Ok` with the report, or `Error` with the reason; the reply arrives after the guest is thawed |
| `Sync { force, target, commit }` | `Ok` with the per-repository report, or `Error` when the pre-sync snapshot or any repository failed; `force` carries the run past a failed pre-snapshot; `target` (a normalized `/work/...` directory) restricts the run to the repository mapped there at its root; `commit` (a full id the CLI resolved from `--ref`, which requires `target`) replaces the working-tree capture |
| `EgressList` | `Ok` with the filter's runtime and config allowlists, or "egress filtering is off" |
| `EgressAdd` / `EgressRemove` | `Ok` with what changed, or `Error` (validation, policy/VM state, or gvproxy's REST API) |
| `Attach { cols, rows }` | `Ok`, then `attach::Server` frames (`Output`, `Exit`, `Error`) on the same connection; the client sends `attach::Client` input/resize/detach frames |

`list` and `inspect` probe with a 300 ms timeout. When no socket answers,
a live PID means `unknown`; a stale PID file (process gone) reads as
`stopped`, so a crashed supervisor never blocks `rm`.

`Attach` hands the connection to a dedicated attach thread, like a
snapshot: it streams the guest PTY's output and forwards typed input, so
the supervisor's event loop stays free to route guest events and other
RPCs. Only one client may be attached at a time, and the agent must not
have exited. The attached output is also written to `logs/agent.log`.

`EgressList`, `EgressAdd` and `EgressRemove` call gvproxy's #687 REST API
on `gvproxy-services.sock`; runtime entries are validated as plain domain
names before they reach gvproxy. The same API is probed once before the
VMM starts when the agent has an active policy, so a gvproxy without the
filter stops the boot instead of leaving the agent unfiltered. See
[egress.md](egress.md).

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
frozen. One snapshot runs at a time and a second request is refused; a
sync also excludes snapshots and the reverse.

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

## Syncs

`sluice sync` is an RPC; the supervisor owns the whole flow
(`supervisor/sync.rs`), because it owns the guest channel and the same
"one long job at a time" guard. A sync and a snapshot exclude each other:
while either runs, the other is refused with a message saying so.

1. **Pre-sync snapshot.** The normal freeze/snapshot loop runs, so the
   agent's work is published to `head` before the chain restarts. Its
   report is embedded in the sync reply, secret scan included. If it
   fails, the sync stops with an `Error` unless `--force` was passed.
2. **Repository selection.** Every distinct `folder.repo` with a folder
   whose host path is that repository root is a target, with that
   folder's guest target as the workdir. A repository mapped only by
   subfolders is skipped with a note. With a `target`, only the
   repository whose root mapping is at that directory is kept and nothing
   is reported as skipped. A target that matches none, a `commit` without
   a target, or a sandbox with no repository mapped at its root is
   refused before the pre-sync snapshot.
3. **Capture.** ext4kit turns each host working tree into a `wip` commit
   (tree = working tree, parent = host HEAD) through a throwaway index;
   the host's index, refs and files are untouched. The capture's byte
   budget is the work image's size, like `create`'s baseline. A
   `BudgetExceeded` fails only that repository. With a `commit`, there is
   no capture: after checking that the id is a commit in the host
   repository, it is both the guest's HEAD and `wip` (nothing pending),
   and the rest of the flow is
   unchanged — the guest resets `sluice-sync` to it and `base` moves to
   it.
   Nothing sent to the guest is scanned: the host is trusted, and the
   guest already holds every value sluice injects. The guest→host
   direction is covered by the snapshot scan.
4. **Bundle.** A temporary `refs/sluice/sync/<label>` ref points at `wip`;
   `git bundle create` includes the host's new history plus `wip`. The
   bundle is thin (`^<expected_base^>`) when `expected_base^` is an
   ancestor of `wip`, and full otherwise (after a branch switch or
   rebase). The ref is deleted on
   every path, and the bundle file is written under the sandbox directory
   and deleted afterwards.
5. **Guest.** The bundle is streamed in `SyncBegin`/`SyncChunk`/`SyncEnd`
   frames, one repository at a time, with at most a few chunks queued for
   the connection's writer, so a large bundle is never held in memory and
   frames queued behind it (thaws, keystrokes) are not delayed. A reply
   the guest already sent is checked before every chunk, so a refused
   request stops the stream at once. The transfer itself gets
   `sync_timeout_ms` plus the bundle's length at 1 MiB/s; a guest that
   does not take the bundle in that time fails the repository without
   `SyncEnd`, so nothing is applied. Once every chunk has been written to
   the socket (`SyncEnd` is queued right behind them), the supervisor
   waits up to `sync_timeout_ms` (120 s by default) for `SyncDone` or
   `SyncFailed`. Attempt ids come from one counter per supervisor, so a
   late reply to an earlier sync never matches the current one. A
   `MissingPrerequisite` reply triggers exactly one retry with a full
   bundle.

   A timeout after the bundle was sent, or a channel that closes then,
   leaves a guest that may still apply it, so the report says so and
   tells the user to sync again. After any timeout or a closed channel,
   the remaining repositories are not attempted. The guest's error text is capped at 4 KiB and stripped of
   control characters and escape sequences before it reaches the report;
   no value from a reply is used for a host decision.
6. **Rebase.** One ext4kit `rebase` call moves each accepted
   repository's `base` to `wip` (compare-and-swap against the base read
   before the capture), retires the old `base`/`head` under
   `previous/<timestamp>/`, and updates the sidecar without opening the
   image. Repositories that failed or were skipped at any earlier step
   are not passed in, so their chains stay untouched.
7. **Report.** Per repository: the synced HEAD (short) and how many
   pending changes were carried, or the synced `--ref` commit, the
   `sluice-sync` branch, the
   `previous/` refs, files left out for size, or the sanitized failure
   reason. Skipped repositories carry their reason. Agent-created
   untracked files will appear as additions in the next diff; that is
   expected.

The guest's `/work` reset is forced: if the agent is editing during a
sync, its changes are overwritten. The pre-sync snapshot is the safety
net. `stop` during a sync marks the channel lost so the driver stops
waiting; ref and bundle cleanup still runs on every path.

## `rm`: the final snapshot and the recovery boot

`rm` is the one command that snapshots without a supervisor. The VM is
already stopped (a `running` or `starting` sandbox is refused with a
message to run `sluice stop` first), so there is no guest to freeze and
no lease to guard. The CLI runs ext4kit with `before_publish` always
true and renders the per-repository outcomes and review footer. The
injected-secret scan reads the same values as a supervisor snapshot but
collects them leniently: a deleted credential file or a missing
secret-store value is a warning, not a reason to keep the sandbox, and
neither is read unless at least one repository published.

Before anything touches the disks, `rm` probes `vmm.lock`. Every `__vmm`
holds it exclusively for its lifetime, so an orphaned VMM — a hard-killed
supervisor's child, which the state probe cannot see — still shows up and
blocks the snapshot and the deletion instead of writing the image
underneath them.

If the stopped image is unclean — the journal holds unreplayed
transactions (`JournalNotEmpty`) or the superblock still says it is
mounted (`FreezeLost`) — the snapshot refuses it. Unless
`--discard-unsnapshotted` was passed, `rm` then spawns
`sluice __vmm <name> --recover` and waits up to 120 seconds:

1. the VMM child appends `sluice.mode=recover` to the kernel command line
   and attaches only the two disks and the console (no vsock, no
   virtio-net, so no gvproxy or supervisor listener is needed);
2. sluice-guest mounts `/work` — the kernel replays the journal — then
   unmounts and powers off without starting an agent;
3. `rm` retries the final snapshot once. A UUID mismatch, a reader error
   or a budget overrun is surfaced without booting the image.

A final snapshot that still cannot publish keeps the sandbox unless
`--discard-unsnapshotted` is passed; that flag also skips the recovery
boot entirely, deleting the tracked work without running guest code.
Either way the surviving `refs/ext4kit/<label>` refs and their deletion
commands are printed.

`logs/recovery.log` receives both the VMM's output and the guest console
of the recovery boot. It is deleted with the sandbox on a successful
`rm`; it stays on disk only when `rm` aborts after a recovery attempt
(a retry that still cannot publish, without `--discard-unsnapshotted`).

## Windows specifics

- **AF_UNIX** is not stable in `std` on Windows, so the supervisor uses
  the `uds_windows` crate for the socket. The path is length-checked
  against the transport's ~108-byte limit.
- **The detached supervisor is spawned with `CreateProcessW` and
  `bInheritHandles = FALSE`.** Rust's `Command` always enables handle
  inheritance on Windows; a supervisor inheriting the caller's pipe makes
  `sluice start | tee` hang forever because the pipe never sees EOF. The
  supervisor redirects its own stdout/stderr to `supervisor.log`.
- **The supervisor owns a headless console.** It is created with
  `CREATE_NO_WINDOW`, which attaches a real console with no window. A
  process with no console makes Windows create a fresh visible console for
  every console child it spawns; during a snapshot that is a `git` process
  per repository and, on the clean-filter route, one `git hash-object` per
  file. Children inherit the headless console instead, so no windows
  flash. The supervisor's own stdin is redirected to `NUL`, because a
  read from the hidden console's input would block forever.
  `CREATE_NEW_CONSOLE` with `SW_HIDE` does not work here: when
  Windows Terminal is the default terminal, the DefTerm handoff ignores
  the startup show state (microsoft/terminal#12464).
- **The VMM child is a plain child process.** The Job Object
  (kill-on-close) from D7 is not wired yet; stopping a supervisor kills
  its children, but a hard kill of the supervisor can orphan them.
  `vmm.lock` covers that gap: an orphan still holds it, so `rm` refuses
  to touch the disks and a second VMM cannot attach them. The OS releases
  the lock when the orphan exits.

## Current limits

- **The work disk is found by UUID, not by volume label.** `new` stores
  the filesystem UUID ext4kit's create report returned in `sandbox.toml`,
  and `start` puts it in `sluice.work_uuid`. ext4kit writes no volume
  label yet, so the guest's `sluice-work` label never matches.
- **Runtime egress entries do not survive a restart.** gvproxy holds
  them until the sandbox stops; the agent's `egress` list is what `start`
  applies again. `egress add`/`rm` also require a live VM (`starting` or
  `running`) and are refused after a power-off or crash, while `egress
  ls` still answers.
- **PID reuse** is not fully guarded: liveness is checked, but the
  stored process start time is not compared yet.
