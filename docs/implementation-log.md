# Implementation log

This file records what each change contains and what it deliberately
leaves out. Branches are stacked locally as `pr/NN-…`; a change is listed
here when its branch is ready for review.

## Cross-cutting notes

- **ext4kit is in progress.** ext4kit is imported as a library dependency
  and its `tracked` create, snapshot and OCI import APIs are not available
  yet. Until they are, a temporary CLI adapter behind `WorkDiskBuilder`
  and `ImagePuller` keeps the commands unchanged.
- **libkrun is linked, not loaded from an external library.** The VMM
  child uses the libkrun 2.0 Rust crate (`krun`) from a local checkout
  until v2 is published, as krunai does. libkrunfw ABI 6 is still a
  runtime library: the child loads the guest kernel from it at boot. The
  child is a separate process because libkrun's `run` owns the process;
  its exit code distinguishes power-off, reboot and a crash.
- **Every change must pass** `cargo fmt --check`, `cargo test`, and
  `cargo clippy --all-targets -- -D warnings`. CI runs them on Linux and
  Windows.
- **Secrets never enter git.** `sandbox.toml` holds references only; the
  tests assert the plaintext is not in the state file and not in the
  ciphertext file.

## pr/06-vmm-libkrun: the VM runs

`feat(vmm): boot the sandbox with libkrun`

- `krun` is a workspace path dependency on
  `../../containers/libkrun/src/libkrun` (libkrun 2.0, `blk` + `net`),
  with the same local-checkout caveat krunai carries: until v2 is
  published, a fresh checkout needs that sibling directory, and CI needs
  it checked out next to this repository (or the dependency switched to a
  git revision). libkrunfw ABI 6 is still loaded at runtime.
- `VmPlan` builds the whole VM configuration from `sandbox.toml` and the
  state layout. The child attaches the root and work disks as raw
  block devices (in that order, so the guest root is `/dev/vda`), a
  virtio-net device on gvproxy's unix stream, a vsock device with TSI off
  and the guest channel port mapped to `guest.sock`, and the console on
  `logs/console.log`. It boots libkrunfw on `root=/dev/vda
  rootfstype=ext4 init=/sbin/init` and `reset_exit_code(75)`.
- The work-disk UUID is read from the ext4kit sidecar. This is the one
  place sluice reads that file, and the guest-channel and architecture
  docs say why and when it goes away.
- `preflight` drops its libkrun check: the VMM is linked in, and libkrun
  itself validates libkrunfw (ABI 6) when the child boots.

`feat(supervisor): serve the guest channel`

- The supervisor binds `guest.sock` before starting the VMM, accepts
  numbered connections, validates `Hello`, sends `Welcome` (agent
  command, working directory, mapped targets, credential paths),
  streams credentials, sends `StartAgent`, forwards `Log` frames
  (stdout/stderr to `agent.log`, the console stream to `console.log`) and
  reports agent state in `status`. Connections stay pending until `Hello`
  succeeds; while one is active, extra connections are refused, and the
  VMM exit on a reboot frees the slot. During shutdown the reader keeps
  draining and discarding frames so a flooding agent cannot block its own
  unmount and power-off.
- `running` now means "the guest handshake completed"; `start` waits for
  it, `stop` sends `PowerOff` and only signals the VMM if the guest does
  not power off. A reboot produces a new connection on the same listener.

Still missing: snapshots (`Freeze`/`Thaw` RPC, `sluice snapshot`, the
secret scan) and `sluice diff`; the runtime egress REST client; the
Windows Job Object; and the Unix secret backend.
