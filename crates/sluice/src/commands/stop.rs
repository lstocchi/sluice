//! `sluice stop`: an RPC to the sandbox's supervisor.

use anyhow::{Context as _, Result};
use std::fs;

use crate::context::Context;
use crate::supervisor::{client, socket};

/// Stops the VM, its network and the supervisor.
pub fn run(ctx: &Context, name: &str) -> Result<String> {
    ctx.store.load(name)?;
    let socket_path = ctx.home.supervisor_socket(name);
    let pid_path = ctx.home.supervisor_pid(name);
    match client::stop(&socket_path) {
        Ok(reply) => {
            let message = client::expect_ok(reply)?;
            Ok(format!("{message}\n"))
        }
        Err(error) => {
            if let Some(pid) = socket::read_pid(&pid_path)
                && socket::process_alive(pid)
            {
                return Err(error).context(format!(
                    "the supervisor for '{name}' is alive (pid {pid}) but did not answer"
                ));
            }
            socket::remove(&socket_path)?;
            let _ = fs::remove_file(&pid_path);
            Ok(format!("sandbox '{name}' is not running\n"))
        }
    }
}
