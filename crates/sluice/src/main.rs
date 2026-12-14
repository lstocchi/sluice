//! Sluice's entry point. The supervisor and VMM child will share this
//! binary (`sluice __vmm`, `sluice __supervisor`); for now the CLI verbs
//! are the whole surface.

mod cli;
mod commands;
mod config;
mod context;
mod disk;
mod egress;
mod ext4kit;
mod gvproxy_api;
mod label;
mod paths;
mod repo;
mod secret_scan;
mod secrets;
mod state;
mod supervisor;
mod terminal;
mod util;

#[cfg(test)]
mod test_support;

use anyhow::{Result, bail};
use clap::Parser;
use std::io::{IsTerminal as _, Write as _};
use std::process::ExitCode;

use crate::cli::{Cli, CliCommand, ImagesCommand};
use crate::commands::images::PullOptions;
use crate::commands::new::NewOptions;
use crate::context::Context;

fn main() -> ExitCode {
    let cli = Cli::parse();
    // Read before `run` consumes the command: only the console child
    // `start` spawns asks for this, and its window would otherwise vanish
    // with the error still on screen.
    let hold_on_error = matches!(
        &cli.command,
        CliCommand::Attach {
            hold_on_error: true,
            ..
        }
    );
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            if hold_on_error {
                eprintln!("\npress Enter to close this window");
                let _ = std::io::stdin().read_line(&mut String::new());
            }
            ExitCode::FAILURE
        }
    }
}

/// Starts `name` and, at an interactive terminal, opens its console. A
/// non-terminal stdin or stdout, or `--no-attach`, keeps the old
/// start-only behaviour: a redirected stream must not receive the agent's
/// terminal output.
fn start_and_attach(ctx: &Context, name: &str, no_attach: bool) -> Result<()> {
    let report = commands::start::run(ctx, name)?;
    print!("{}", report.message);
    if report.vm_running
        && !no_attach
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
    {
        // Flush the "started" line before the console takes over stdout.
        std::io::stdout().flush()?;
        match commands::start::open_console(ctx, name) {
            Ok(()) => {
                #[cfg(windows)]
                println!("console opened in a new window");
            }
            Err(error) => eprintln!(
                "warning: sandbox '{name}' is running but its console could not open: {error:#}"
            ),
        }
    }
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    let ctx = Context::load(cli.home)?;
    match cli.command {
        CliCommand::New {
            name,
            agent,
            folders,
            size_gib,
            cpu,
            mem,
            env,
            agent_tag,
            include_ignored,
        } => {
            let report = commands::new::run(
                &ctx,
                &NewOptions {
                    name,
                    agent,
                    folders,
                    size_gib,
                    cpu,
                    mem_mib: mem,
                    env,
                    agent_tag,
                    include_ignored,
                },
            )?;
            println!("{report}");
        }
        CliCommand::List => print!("{}", commands::list::run(&ctx)?),
        CliCommand::Inspect { name } => println!("{}", commands::inspect::run(&ctx, &name)?),
        CliCommand::Rm {
            name,
            discard_unsnapshotted,
        } => {
            let report = commands::rm::run(&ctx, &name, discard_unsnapshotted)?;
            println!("{report}");
        }
        CliCommand::Start { name, no_attach } => start_and_attach(&ctx, &name, no_attach)?,
        CliCommand::Stop { name } => print!("{}", commands::stop::run(&ctx, &name)?),
        CliCommand::Attach { name, .. } => commands::attach::run(&ctx, &name)?,
        CliCommand::Snapshot {
            name,
            allow_unstable,
            ignore_uuid,
            max_blob_size,
            max_total_size,
        } => {
            let report = commands::snapshot::run(
                &ctx,
                &name,
                &commands::snapshot::SnapshotOptions {
                    allow_unstable,
                    ignore_uuid,
                    max_blob_size_mib: max_blob_size,
                    max_total_size_mib: max_total_size,
                },
            )?;
            print!("{report}");
        }
        CliCommand::Diff { name, path } => {
            print!("{}", commands::diff::run(&ctx, &name, path.as_deref())?);
        }
        CliCommand::Sync { name, force } => {
            print!("{}", commands::sync::run(&ctx, &name, force)?);
        }
        CliCommand::Logs {
            name,
            follow,
            egress,
        } => {
            if follow {
                commands::logs::follow(&ctx, &name, egress)?;
            } else {
                print!("{}", commands::logs::run(&ctx, &name, egress)?);
            }
        }
        CliCommand::Egress { command } => {
            print!("{}", commands::egress::run(&ctx, &command)?);
        }
        CliCommand::Images { command } => match command {
            ImagesCommand::List => print!("{}", commands::images::list(&ctx)?),
            ImagesCommand::Pull { agent, tag, force } => {
                let report = commands::images::pull(&ctx, &PullOptions { agent, tag, force })?;
                print!("{report}");
            }
        },
        CliCommand::Preflight => {
            let report = commands::preflight::run(&ctx);
            println!("{report}");
            if !report.is_healthy() {
                bail!("preflight found {} failure(s)", report.failures());
            }
        }
        CliCommand::Supervisor { name } => commands::start::run_supervisor(&ctx, &name)?,
        CliCommand::Vmm { name, recover } => commands::start::run_vmm(&ctx, &name, recover)?,
    }
    Ok(())
}
