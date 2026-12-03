//! `sluice snapshot`: an RPC to the sandbox's supervisor.
//!
//! The supervisor owns the whole loop: it freezes the guest, runs ext4kit
//! in-process, unfreezes on every path and reports the result. The CLI
//! never touches the freeze, so a Ctrl-C here cannot leave `/work` frozen.

use anyhow::{Context as _, Result};

use crate::context::Context;
use crate::supervisor::client;

/// The switches of `sluice snapshot`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SnapshotOptions {
    pub allow_unstable: bool,
    pub ignore_uuid: bool,
    pub max_blob_size_mib: Option<u64>,
    pub max_total_size_mib: Option<u64>,
}

/// Sends the snapshot request and prints the supervisor's report.
pub fn run(ctx: &Context, name: &str, options: &SnapshotOptions) -> Result<String> {
    ctx.store.load(name)?;
    let request = sluice_proto::rpc::SnapshotRequest {
        allow_unstable: options.allow_unstable,
        ignore_uuid: options.ignore_uuid,
        max_blob_size_mib: options.max_blob_size_mib,
        max_total_size_mib: options.max_total_size_mib,
    };
    let reply =
        client::snapshot(&ctx.home.supervisor_socket(name), &request).with_context(|| {
            format!("the supervisor for '{name}' is not running; run `sluice start {name}` first")
        })?;
    client::expect_ok(reply).map(|message| format!("{message}\n"))
}
