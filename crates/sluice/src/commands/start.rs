//! `sluice start`, plus the hidden supervisor and VMM entry points.

use anyhow::{Context as _, Result, bail};
use sluice_proto::VmState;
use sluice_proto::rpc::Response;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::context::Context;
use crate::egress::Policy;
use crate::gvproxy_api::FilterApi;
use crate::supervisor::guest;
use crate::supervisor::network::GvproxyLauncher;
use crate::supervisor::runtime::{self, RuntimeConfig};
use crate::supervisor::vmm::{self, ExternalVmm};
use crate::supervisor::{client, socket};

/// The VM is `running` only once the guest has mounted its disks and
/// completed the channel handshake; a cold kernel boot is a few seconds.
const START_TIMEOUT: Duration = Duration::from_secs(20);

/// What one `start` did. `main` uses `vm_running` to decide whether to
/// open the console.
#[derive(Debug)]
pub struct StartReport {
    pub message: String,
    pub vm_running: bool,
}

/// Opens the agent console. On Windows this is a separate console window,
/// so the shell that ran `start` stays usable and can `attach` again later.
/// On other platforms there is no portable terminal emulator, so the
/// console attaches in the current terminal.
pub fn open_console(ctx: &Context, name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().context("cannot find the sluice executable")?;
        let mut args: Vec<std::ffi::OsString> = Vec::new();
        if let Some(root) = ctx.home.root_override() {
            args.push("--home".into());
            args.push(root.as_os_str().to_owned());
        }
        args.push("attach".into());
        args.push(name.into());
        // Keep the new window open on failure; otherwise a socket error
        // would flash past before it could be read.
        args.push("--hold-on-error".into());
        crate::supervisor::socket::spawn_console(&exe, &args, &format!("sluice: {name}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        super::attach::run(ctx, name)
    }
}

/// Starts a detached supervisor and waits for the VM state to settle.
pub fn run(ctx: &Context, name: &str) -> Result<StartReport> {
    let sandbox = ctx.store.load(name)?;
    // Fail before spawning a supervisor that would boot a VM the agent
    // cannot authenticate in (a removed credential file, a missing secret
    // value). The supervisor repeats the preparation for its own boot.
    let agent = ctx.config.agent(&sandbox.agent)?;
    guest::GuestSetup::prepare(&sandbox, agent, ctx.secrets.as_ref())
        .with_context(|| format!("cannot prepare the guest configuration of '{name}'"))?;
    let socket_path = ctx.home.supervisor_socket(name);
    // A socket file can exist for a moment before the supervisor starts
    // answering. Wait briefly rather than spawning a duplicate.
    let status = live_status(&socket_path).or_else(|| {
        if !socket_path.exists() {
            return None;
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
            if let Some(status) = live_status(&socket_path) {
                return Some(status);
            }
        }
        None
    });
    if let Some(status) = status {
        return match status.vm {
            VmState::Running => Ok(StartReport {
                message: format!("sandbox '{name}' is already running\n"),
                vm_running: true,
            }),
            // A previous `start` (perhaps `--no-attach`) is still booting.
            // Settle on that supervisor instead of spawning a second one,
            // so this invocation can still open the console.
            VmState::Starting => wait_until_running(ctx, name, &socket_path),
            state => Ok(StartReport {
                message: format!(
                    "sandbox '{name}' has a live supervisor but the VM is {state}; \
                     run `sluice stop {name}` first\n"
                ),
                vm_running: false,
            }),
        };
    }
    let pid_path = ctx.home.supervisor_pid(name);
    if let Some(pid) = socket::read_pid(&pid_path)
        && socket::process_alive(pid)
    {
        bail!(
            "the supervisor for '{name}' is alive (pid {pid}) but not answering; \
             run `sluice stop {name}`"
        );
    }
    socket::remove(&socket_path)?;
    let _ = fs::remove_file(&pid_path);
    fs::create_dir_all(ctx.home.logs_dir(name))?;

    let exe = std::env::current_exe().context("cannot find the sluice executable")?;
    socket::spawn_detached(&exe, name, ctx.home.root_override())?;
    wait_until_running(ctx, name, &socket_path)
}

/// Waits for the supervisor's VM to reach `running`. A cold kernel boot
/// takes a few seconds; a guest that never connects is reported with the
/// logs that explain why, rather than hanging `start`.
fn wait_until_running(ctx: &Context, name: &str, socket_path: &Path) -> Result<StartReport> {
    let log = ctx.home.supervisor_log(name);
    let deadline = Instant::now() + START_TIMEOUT;
    let mut settled = false;
    loop {
        if let Some(status) = live_status(socket_path) {
            match status.vm {
                // Give a VMM that dies right after the handshake a chance
                // to report its exit before claiming success.
                VmState::Running if !settled => {
                    settled = true;
                    std::thread::sleep(Duration::from_millis(300));
                }
                VmState::Running => {
                    return Ok(StartReport {
                        message: format!("started sandbox '{name}' ({})\n", status.vm),
                        vm_running: true,
                    });
                }
                VmState::Starting | VmState::Unknown => {}
                VmState::Crashed => bail!(
                    "sandbox '{name}' started but the VMM crashed; see {}:\n{}",
                    ctx.home.vmm_log(name).display(),
                    tail(&ctx.home.vmm_log(name))
                ),
                VmState::Stopped => bail!(
                    "sandbox '{name}' powered off before the guest channel connected; see {}:\n{}",
                    ctx.home.console_log(name).display(),
                    tail(&ctx.home.console_log(name))
                ),
            }
        }
        if Instant::now() >= deadline {
            bail!(
                "the guest of '{name}' did not connect within {} s; see {}:\n{}\nand {}:\n{}",
                START_TIMEOUT.as_secs(),
                ctx.home.console_log(name).display(),
                tail(&ctx.home.console_log(name)),
                log.display(),
                tail(&log)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The hidden `__supervisor` entry point: runs one sandbox's supervisor.
pub fn run_supervisor(ctx: &Context, name: &str) -> Result<()> {
    socket::redirect_stdio(&ctx.home.supervisor_log(name))?;
    let sandbox = ctx.store.load(name)?;
    let agent = ctx.config.agent(&sandbox.agent)?;
    let policy = Policy::parse(&agent.egress)
        .with_context(|| format!("cannot apply the egress policy of agents.{}", sandbox.agent))?;
    let guest = std::sync::Arc::new(
        guest::GuestSetup::prepare(&sandbox, agent, ctx.secrets.as_ref())
            .context("cannot prepare the guest's boot configuration")?,
    );
    let egress_socket = ctx.home.gvproxy_services_socket(&sandbox.name);
    runtime::serve(RuntimeConfig {
        home: ctx.home.clone(),
        sandbox,
        policy,
        guest,
        network: Box::new(GvproxyLauncher::from_env()),
        egress: Box::new(FilterApi::new(egress_socket)),
        vmm: Box::new(ExternalVmm::from_env()),
        snapshotter: Box::new(crate::ext4kit::Ext4kitSnapshotter::new()),
        capture: Box::new(crate::ext4kit::Ext4kitCapture::new()),
        bundler: Box::new(crate::repo::GitBundler::new()),
        rebaser: Box::new(crate::ext4kit::Ext4kitRebaser::new()),
        snapshot_settings: crate::supervisor::snapshot::Settings {
            host_timeout: Duration::from_millis(ctx.config.defaults.freeze_host_timeout_ms),
            guest_deadline: Duration::from_millis(ctx.config.defaults.freeze_guest_deadline_ms),
            retries: ctx.config.defaults.snapshot_retries,
        },
        sync_timeout: Duration::from_millis(ctx.config.defaults.sync_timeout_ms),
    })
}

/// The hidden `__vmm` entry point: boots one sandbox's VM.
pub fn run_vmm(ctx: &Context, name: &str, recover: bool) -> Result<()> {
    let sandbox = ctx.store.load(name)?;
    let mode = if recover {
        vmm::BootMode::Recover
    } else {
        vmm::BootMode::Run
    };
    vmm::run(&ctx.home, &sandbox, mode)
}

fn live_status(socket_path: &Path) -> Option<sluice_proto::SandboxStatus> {
    match client::status(socket_path) {
        Ok(Response::Status(status)) => Some(status),
        _ => None,
    }
}

fn tail(path: &Path) -> String {
    const LIMIT: usize = 2000;
    let Ok(bytes) = fs::read(path) else {
        return "(log is empty)".to_owned();
    };
    let start = bytes.len().saturating_sub(LIMIT);
    String::from_utf8_lossy(&bytes[start..]).trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::stop;
    use crate::state::Sandbox;
    use crate::test_support::fixture_with_sandbox;
    use sluice_proto::rpc::{Request, Response};
    use sluice_proto::{AgentState, SandboxStatus, read_frame, write_frame};

    /// Answers `Request::Status` with one scripted state per probe, so a
    /// test can walk a supervisor through its boot without a guest.
    fn status_server(
        path: &Path,
        sandbox: &Sandbox,
        states: Vec<VmState>,
    ) -> std::thread::JoinHandle<()> {
        let listener = socket::bind(path).unwrap();
        let sandbox = sandbox.clone();
        std::thread::spawn(move || {
            for vm in states {
                let (mut stream, _) = listener.accept().unwrap();
                assert!(matches!(
                    read_frame::<Request>(&mut stream).unwrap(),
                    Some(Request::Status)
                ));
                write_frame(
                    &mut stream,
                    &Response::Status(SandboxStatus {
                        name: sandbox.name.clone(),
                        agent: sandbox.agent.clone(),
                        label: sandbox.label.clone(),
                        vm,
                        agent_state: AgentState::NotStarted,
                        mappings: Vec::new(),
                    }),
                )
                .unwrap();
            }
        })
    }

    #[test]
    fn start_reports_an_already_running_sandbox() {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        let server = status_server(
            &fixture.home.supervisor_socket("demo"),
            &sandbox,
            vec![VmState::Running],
        );
        let report = run(&fixture.ctx, "demo").unwrap();
        assert!(report.vm_running);
        assert!(report.message.contains("already running"), "{report:?}");
        server.join().unwrap();
    }

    #[test]
    fn start_waits_for_a_supervisor_that_is_still_starting() {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        // The live check still sees `starting`; the settle loop then needs
        // two `running` probes, one before and one after its grace sleep.
        let server = status_server(
            &fixture.home.supervisor_socket("demo"),
            &sandbox,
            vec![VmState::Starting, VmState::Running, VmState::Running],
        );
        let report = run(&fixture.ctx, "demo").unwrap();
        assert!(report.vm_running);
        assert!(report.message.contains("started"), "{report:?}");
        server.join().unwrap();
    }

    #[test]
    fn stopping_a_stopped_sandbox_is_a_no_op() {
        let fixture = fixture_with_sandbox("demo");
        let text = stop::run(&fixture.ctx, "demo").unwrap();
        assert!(text.contains("not running"), "{text}");
    }

    #[test]
    fn the_vmm_child_refuses_a_sandbox_without_a_work_uuid() {
        let fixture = fixture_with_sandbox("demo");
        // A state file that predates the recorded UUID, or one hand-edited
        // to drop it, must fail before libkrun boots: the guest has to
        // recognize the filesystem it formats.
        let path = fixture.home.sandbox_toml("demo");
        let text = fs::read_to_string(&path).unwrap();
        let without = text
            .lines()
            .filter(|line| !line.starts_with("work_uuid"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&path, without).unwrap();

        let error = run_vmm(&fixture.ctx, "demo", false).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("work_uuid"), "{text}");
    }
}
