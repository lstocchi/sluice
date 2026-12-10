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
use std::process::ExitCode;

use crate::cli::{Cli, CliCommand, ImagesCommand};
use crate::commands::images::PullOptions;
use crate::commands::new::NewOptions;
use crate::context::Context;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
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
        CliCommand::Start { name } => print!("{}", commands::start::run(&ctx, &name)?),
        CliCommand::Stop { name } => print!("{}", commands::stop::run(&ctx, &name)?),
        CliCommand::Attach { name } => commands::attach::run(&ctx, &name)?,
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
