//! Sluice's entry point. The supervisor and VMM child will share this
//! binary (`sluice __vmm`, `sluice __supervisor`); for now the CLI verbs
//! are the whole surface.

mod cli;
mod commands;
mod config;
mod context;
mod disk;
mod ext4kit;
mod label;
mod paths;
mod repo;
mod secrets;
mod state;
mod supervisor;
mod util;

#[cfg(test)]
mod test_support;

use anyhow::Result;
use clap::Parser;
use std::process::ExitCode;

use crate::cli::{Cli, CliCommand};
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
    }
    Ok(())
}
