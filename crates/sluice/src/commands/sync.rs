//! `sluice sync`: an RPC to the sandbox's supervisor.
//!
//! The supervisor owns the whole flow: the pre-sync snapshot, the capture,
//! the bundle, the guest round-trip and the tracking rebase. The CLI only
//! checks what it can see locally (the sandbox exists, its VM is running,
//! it was not created with `--include-ignored`) and prints the report.

use anyhow::{Context as _, Result, bail};
use sluice_proto::VmState;

use crate::context::Context;
use crate::supervisor::client;

/// Sends the sync request and prints the supervisor's report.
pub fn run(ctx: &Context, name: &str, force: bool) -> Result<String> {
    let sandbox = ctx.store.load(name)?;
    let probe = ctx.supervisor.probe(&sandbox);
    if probe.vm != VmState::Running {
        bail!(
            "sandbox '{}' is {}; run `sluice start {}` first",
            sandbox.name,
            probe.vm,
            sandbox.name
        );
    }
    // ext4kit refuses this too, but a clear message here saves the whole
    // snapshot-and-capture round-trip.
    if sandbox.include_ignored {
        bail!(
            "sandbox '{}' was created with --include-ignored: its baseline contains \
             files git ignores, which a working-tree capture can never reproduce; \
             re-create it without --include-ignored to use `sluice sync`",
            sandbox.name
        );
    }
    let reply =
        client::sync(&ctx.home.supervisor_socket(&sandbox.name), force).with_context(|| {
            format!(
                "the supervisor for '{}' is not running; run `sluice start {}` first",
                sandbox.name, sandbox.name
            )
        })?;
    client::expect_ok(reply).map(|message| format!("{message}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::new;
    use crate::supervisor::FakeProbe;
    use crate::test_support::{fixture_with_sandbox, options_for};

    #[test]
    fn a_stopped_sandbox_names_the_start_command() {
        let fixture = fixture_with_sandbox("demo");
        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("is stopped"), "{error}");
        assert!(error.contains("sluice start demo"), "{error}");
    }

    #[test]
    fn an_include_ignored_sandbox_is_refused() {
        let fixture = crate::test_support::fixture();
        let mut options = options_for(&fixture.repo, "demo");
        options.include_ignored = true;
        new::run(&fixture.ctx, &options).unwrap();
        let mut fixture = fixture;
        fixture.ctx.supervisor = Box::new(FakeProbe::running());

        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("--include-ignored"), "{error}");
    }

    #[test]
    fn an_unknown_sandbox_is_reported_by_name() {
        let fixture = crate::test_support::fixture();
        let error = run(&fixture.ctx, "nope", false).unwrap_err().to_string();
        assert!(error.contains("no sandbox named 'nope'"), "{error}");
    }
}
