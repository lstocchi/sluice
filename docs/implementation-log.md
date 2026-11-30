# Implementation log

This file records what each change contains and what it deliberately
leaves out. Branches are stacked locally as `pr/NN-…`; a change is listed
here when its branch is ready for review.

## Cross-cutting notes

- **ext4kit is in progress.** ext4kit is imported as a library dependency
  and its `tracked` create, snapshot and OCI import APIs are not available
  yet. Until they are, a temporary CLI adapter behind `WorkDiskBuilder`
  and `ImagePuller` keeps the commands unchanged.
- **libkrun is referenced through `other/krunai`** for the VMM child. The
  child is a separate process because `krun_start_enter` owns its
  process; its exit code distinguishes power-off, reboot and a crash.
- **Every change must pass** `cargo fmt --check`, `cargo test`, and
  `cargo clippy --all-targets -- -D warnings`. CI runs them on Linux and
  Windows.
- **Secrets never enter git.** `sandbox.toml` holds references only; the
  tests assert the plaintext is not in the state file and not in the
  ciphertext file.
