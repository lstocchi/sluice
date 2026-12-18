//! The command-line surface. Only the verbs implemented so far are
//! present.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

/// microVM sandboxes for AI agents, on ext4kit and libkrun.
#[derive(Debug, Parser)]
#[command(name = "sluice", version, about, disable_help_subcommand = true)]
pub struct Cli {
    /// Put every state file under DIR. Defaults to `$SLUICE_HOME`, then
    /// the XDG base directories, falling back to `~/.sluice`.
    #[arg(long, global = true, value_name = "DIR", env = "SLUICE_HOME")]
    pub home: Option<PathBuf>,

    #[command(subcommand)]
    pub command: CliCommand,
}

#[derive(Debug, Subcommand)]
pub enum CliCommand {
    /// Create a sandbox from folders that live in git repositories.
    New {
        /// Sandbox name; unique after sanitizing.
        name: String,

        /// Agent id from config.toml (for example claude-code).
        #[arg(long)]
        agent: String,

        /// Host folder, optionally with the guest directory it fills. The
        /// path is placed inside the sandbox's work disk: /app is stored
        /// as /work/app, and / names no directory (a folder cannot be the
        /// work disk's root). Without a path the folder's name is used.
        #[arg(long = "folder", value_name = "HOST[:/PATH]")]
        folders: Vec<String>,

        /// Work-disk size in GiB. Defaults to the folders' size plus
        /// headroom.
        #[arg(long = "size", value_name = "GIB")]
        size_gib: Option<u32>,

        /// Virtual CPUs for the guest.
        #[arg(long)]
        cpu: Option<u8>,

        /// Guest memory in MiB.
        #[arg(long, value_name = "MIB")]
        mem: Option<u32>,

        /// Inject an environment variable: KEY reads the value from the
        /// host, KEY=VALUE is accepted with a warning.
        #[arg(long = "env", value_name = "KEY[=VALUE]")]
        env: Vec<String>,

        /// Agent image tag to use instead of the configured one.
        #[arg(long)]
        agent_tag: Option<String>,

        /// Include gitignored files in the tracked baseline.
        #[arg(long)]
        include_ignored: bool,
    },

    /// List sandboxes with their VM and agent state.
    List,

    /// Show one sandbox's mapping table and surviving refs.
    Inspect {
        /// Sandbox name.
        name: String,
    },

    /// Remove a sandbox and print the ext4kit refs that survive.
    Rm {
        /// Sandbox name.
        name: String,

        /// Delete tracked work that was never snapshotted.
        #[arg(long)]
        discard_unsnapshotted: bool,
    },

    /// Start the sandbox's VM and attach its console.
    ///
    /// On Windows the console opens in a new window, so the shell that ran
    /// `start` stays usable. On other platforms it attaches in the current
    /// terminal, and `start` returns only when the console is detached.
    /// The supervisor is detached, so detaching the console (Ctrl-]) or
    /// closing the window leaves the VM and agent running; `sluice attach`
    /// reconnects. When stdin or stdout is not a terminal, no console is
    /// opened.
    Start {
        /// Sandbox name.
        name: String,

        /// Start the VM without opening its console.
        #[arg(long)]
        no_attach: bool,
    },

    /// Stop the VM, its network and the supervisor.
    Stop {
        /// Sandbox name.
        name: String,
    },

    /// Attach an interactive terminal to the running agent.
    ///
    /// Ctrl-] detaches without stopping the agent.
    #[command(visible_alias = "console")]
    Attach {
        /// Sandbox name.
        name: String,

        /// Internal: wait for Enter after an error, so the console window
        /// `start` opened stays readable instead of flashing and closing.
        #[arg(long, hide = true)]
        hold_on_error: bool,
    },

    /// Freeze the guest, snapshot the work disk and unfreeze.
    Snapshot {
        /// Sandbox name.
        name: String,

        /// Publish even when ext4kit's stability gates fired.
        #[arg(long)]
        allow_unstable: bool,

        /// Publish even when the image UUID does not match its sidecar.
        #[arg(long)]
        ignore_uuid: bool,

        /// Largest file included in the snapshot, in MiB.
        #[arg(long, value_name = "MIB", value_parser = clap::value_parser!(u64).range(1..))]
        max_blob_size: Option<u64>,

        /// Total bytes one snapshot may stream, in MiB.
        #[arg(long, value_name = "MIB", value_parser = clap::value_parser!(u64).range(1..))]
        max_total_size: Option<u64>,
    },

    /// Make the running sandbox's /work match the host's current branch,
    /// including uncommitted changes, and restart the review chain.
    ///
    /// The agent session survives the sync. Files the agent created and
    /// gitignored paths stay in place.
    Sync(SyncArgs),

    /// Show git diff base..head for the sandbox's mapped repositories.
    Diff {
        /// Sandbox name.
        name: String,

        /// Restrict the diff to a host folder (or a folder inside one).
        #[arg(long, value_name = "PATH")]
        path: Option<String>,
    },

    /// Show the console and agent logs.
    Logs {
        /// Sandbox name.
        name: String,

        /// Keep printing appended lines.
        #[arg(long)]
        follow: bool,

        /// Show the egress log instead of console and agent output.
        #[arg(long)]
        egress: bool,
    },

    /// Change or show the running sandbox's egress allowlist.
    Egress {
        #[command(subcommand)]
        command: EgressCommand,
    },

    /// Manage the cached root disks used by `new`.
    Images {
        #[command(subcommand)]
        command: ImagesCommand,
    },

    /// Check the platform, tools and state, and report what is not wired yet.
    Preflight,

    /// Internal: run one sandbox's supervisor.
    #[command(name = "__supervisor", hide = true)]
    Supervisor {
        /// Sandbox name.
        name: String,
    },

    /// Internal: run one sandbox's VMM child.
    #[command(name = "__vmm", hide = true)]
    Vmm {
        /// Sandbox name.
        name: String,

        /// Boot in recovery mode: mount and unmount the work disk so the
        /// kernel replays its journal, then power off. Used by `rm`.
        #[arg(long)]
        recover: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ImagesCommand {
    /// List cached root images.
    List,

    /// Import an agent image into the cache.
    Pull {
        /// Agent id from config.toml.
        agent: String,

        /// Image tag to pull instead of the configured one.
        #[arg(long)]
        tag: Option<String>,

        /// Re-import an image that is already cached.
        #[arg(long)]
        force: bool,
    },
}

/// Runtime changes to the running sandbox's filter (#687 REST API).
#[derive(Debug, Subcommand)]
pub enum EgressCommand {
    /// Allow one domain and its subdomains until the sandbox stops.
    Add {
        /// Sandbox name.
        name: String,

        /// Fully qualified domain name (no `*.`).
        domain: String,
    },

    /// Remove one runtime domain; config entries cannot be removed.
    #[command(name = "rm", visible_alias = "remove")]
    Remove {
        /// Sandbox name.
        name: String,

        /// Domain previously added at runtime.
        domain: String,
    },

    /// Show the runtime and config allowlists and whether they are enforced.
    #[command(name = "ls", visible_alias = "list")]
    List {
        /// Sandbox name.
        name: String,
    },
}

/// The arguments of `sluice sync`.
#[derive(Args, Debug)]
pub struct SyncArgs {
    /// Sandbox name.
    pub name: String,

    /// Sync only the repository mapped at this guest directory, as
    /// `app` or `/work/app` (`sluice inspect` lists them). Without it,
    /// every repository mapped at its root is synced.
    pub target: Option<String>,

    /// Reset the guest to this host commit (a SHA, tag, branch or any
    /// git revision) instead of the host's working tree. Uncommitted
    /// host changes are ignored. Needs TARGET when the sandbox maps
    /// more than one repository.
    #[arg(long = "ref", value_name = "REV")]
    pub rev: Option<String>,

    /// Sync even when the pre-sync snapshot fails.
    #[arg(long)]
    pub force: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_parses_every_documented_flag() {
        let cli = Cli::try_parse_from([
            "sluice",
            "--home",
            "/tmp/state",
            "new",
            "demo",
            "--agent",
            "claude-code",
            "--folder",
            "C:/src:/src",
            "--size",
            "2",
            "--cpu",
            "2",
            "--mem",
            "1024",
            "--env",
            "ANTHROPIC_API_KEY",
            "--agent-tag",
            "2",
            "--include-ignored",
        ])
        .unwrap();
        assert_eq!(
            cli.home.as_deref(),
            Some(std::path::Path::new("/tmp/state"))
        );
        let CliCommand::New {
            name,
            agent,
            folders,
            size_gib,
            cpu,
            mem,
            env,
            agent_tag,
            include_ignored,
        } = cli.command
        else {
            panic!("expected new");
        };
        assert_eq!(name, "demo");
        assert_eq!(agent, "claude-code");
        assert_eq!(folders, ["C:/src:/src"]);
        assert_eq!(size_gib, Some(2));
        assert_eq!(cpu, Some(2));
        assert_eq!(mem, Some(1024));
        assert_eq!(env, ["ANTHROPIC_API_KEY"]);
        assert_eq!(agent_tag.as_deref(), Some("2"));
        assert!(include_ignored);
    }

    #[test]
    fn new_requires_an_agent_and_a_name() {
        assert!(Cli::try_parse_from(["sluice", "new", "demo"]).is_err());
        assert!(Cli::try_parse_from(["sluice", "new", "--agent", "x"]).is_err());
    }

    #[test]
    fn inspect_and_rm_parse() {
        let cli = Cli::try_parse_from(["sluice", "inspect", "demo"]).unwrap();
        assert!(matches!(cli.command, CliCommand::Inspect { ref name } if name == "demo"));
        let cli = Cli::try_parse_from(["sluice", "rm", "demo", "--discard-unsnapshotted"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Rm {
                ref name,
                discard_unsnapshotted: true
            } if name == "demo"
        ));
        assert!(Cli::try_parse_from(["sluice", "list"]).is_ok());
    }

    #[test]
    fn lifecycle_verbs_and_hidden_entry_points_parse() {
        let cli = Cli::try_parse_from(["sluice", "start", "demo"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Start {
                ref name,
                no_attach: false
            } if name == "demo"
        ));
        let cli = Cli::try_parse_from(["sluice", "start", "demo", "--no-attach"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Start {
                ref name,
                no_attach: true
            } if name == "demo"
        ));
        let cli = Cli::try_parse_from(["sluice", "stop", "demo"]).unwrap();
        assert!(matches!(cli.command, CliCommand::Stop { ref name } if name == "demo"));
        let cli = Cli::try_parse_from(["sluice", "attach", "demo"]).unwrap();
        assert!(matches!(cli.command, CliCommand::Attach { ref name, .. } if name == "demo"));
        let cli = Cli::try_parse_from(["sluice", "console", "demo"]).unwrap();
        assert!(matches!(cli.command, CliCommand::Attach { ref name, .. } if name == "demo"));
        let cli = Cli::try_parse_from(["sluice", "logs", "demo", "--follow", "--egress"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Logs {
                ref name,
                follow: true,
                egress: true
            } if name == "demo"
        ));
        let cli = Cli::try_parse_from(["sluice", "__supervisor", "demo"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Supervisor { ref name } if name == "demo"
        ));
        let cli = Cli::try_parse_from(["sluice", "__vmm", "demo"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Vmm {
                ref name,
                recover: false
            } if name == "demo"
        ));
        let cli = Cli::try_parse_from(["sluice", "__vmm", "demo", "--recover"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Vmm {
                ref name,
                recover: true
            } if name == "demo"
        ));
    }

    #[test]
    fn snapshot_rejects_zero_budgets_and_accepts_positive_ones() {
        for flag in ["--max-blob-size", "--max-total-size"] {
            assert!(
                Cli::try_parse_from(["sluice", "snapshot", "demo", flag, "0"]).is_err(),
                "{flag} 0 must be refused"
            );
        }
        let cli = Cli::try_parse_from([
            "sluice",
            "snapshot",
            "demo",
            "--max-blob-size",
            "1",
            "--max-total-size",
            "2048",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Snapshot {
                ref name,
                max_blob_size: Some(1),
                max_total_size: Some(2048),
                ..
            } if name == "demo"
        ));
    }

    #[test]
    fn snapshot_and_diff_parse() {
        let cli = Cli::try_parse_from([
            "sluice",
            "snapshot",
            "demo",
            "--allow-unstable",
            "--ignore-uuid",
            "--max-blob-size",
            "10",
            "--max-total-size",
            "20",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Snapshot {
                ref name,
                allow_unstable: true,
                ignore_uuid: true,
                max_blob_size: Some(10),
                max_total_size: Some(20),
            } if name == "demo"
        ));

        let cli = Cli::try_parse_from(["sluice", "diff", "demo", "--path", "C:/src/sub"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Diff {
                ref name,
                path: Some(ref path),
            } if name == "demo" && path == "C:/src/sub"
        ));
        let cli = Cli::try_parse_from(["sluice", "diff", "demo"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Diff {
                ref name,
                path: None
            } if name == "demo"
        ));
    }

    #[test]
    fn sync_parses_its_target_ref_and_force() {
        let cli = Cli::try_parse_from(["sluice", "sync", "demo"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Sync(SyncArgs {
                ref name,
                target: None,
                rev: None,
                force: false
            }) if name == "demo"
        ));
        let cli = Cli::try_parse_from(["sluice", "sync", "demo", "--force"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Sync(SyncArgs {
                ref name,
                target: None,
                rev: None,
                force: true
            }) if name == "demo"
        ));
        let cli = Cli::try_parse_from(["sluice", "sync", "demo", "app", "--ref", "v1.2"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Sync(SyncArgs {
                ref name,
                target: Some(ref target),
                rev: Some(ref rev),
                force: false
            }) if name == "demo" && target == "app" && rev == "v1.2"
        ));
        assert!(Cli::try_parse_from(["sluice", "sync"]).is_err());
    }

    #[test]
    fn egress_subcommands_parse() {
        let cli = Cli::try_parse_from(["sluice", "egress", "add", "demo", "example.com"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Egress {
                command: EgressCommand::Add {
                    ref name,
                    ref domain
                }
            } if name == "demo" && domain == "example.com"
        ));
        let cli = Cli::try_parse_from(["sluice", "egress", "rm", "demo", "example.com"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Egress {
                command: EgressCommand::Remove {
                    ref name,
                    ref domain
                }
            } if name == "demo" && domain == "example.com"
        ));
        let cli = Cli::try_parse_from(["sluice", "egress", "ls", "demo"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Egress {
                command: EgressCommand::List { ref name }
            } if name == "demo"
        ));
        // The long spellings match `images list` muscle memory.
        let cli = Cli::try_parse_from(["sluice", "egress", "list", "demo"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Egress {
                command: EgressCommand::List { .. }
            }
        ));
        let cli =
            Cli::try_parse_from(["sluice", "egress", "remove", "demo", "example.com"]).unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Egress {
                command: EgressCommand::Remove { .. }
            }
        ));
        assert!(Cli::try_parse_from(["sluice", "egress", "add", "demo"]).is_err());
    }

    #[test]
    fn images_and_preflight_parse() {
        let cli = Cli::try_parse_from([
            "sluice",
            "images",
            "pull",
            "claude-code",
            "--tag",
            "2",
            "--force",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            CliCommand::Images {
                command: ImagesCommand::Pull {
                    ref agent,
                    tag: Some(ref tag),
                    force: true,
                }
            } if agent == "claude-code" && tag == "2"
        ));
        assert!(matches!(
            Cli::try_parse_from(["sluice", "images", "list"])
                .unwrap()
                .command,
            CliCommand::Images {
                command: ImagesCommand::List
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["sluice", "preflight"])
                .unwrap()
                .command,
            CliCommand::Preflight
        ));
    }
}
