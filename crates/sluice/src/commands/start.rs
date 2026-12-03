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

/// Starts a detached supervisor and waits for the VM state to settle.
pub fn run(ctx: &Context, name: &str) -> Result<String> {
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
        return Ok(match status.vm {
            VmState::Running | VmState::Starting => {
                format!("sandbox '{name}' is already {}\n", status.vm)
            }
            state => format!(
                "sandbox '{name}' has a live supervisor but the VM is {state}; \
                 run `sluice stop {name}` first\n"
            ),
        });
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
    let log = ctx.home.supervisor_log(name);
    socket::spawn_detached(&exe, name, ctx.home.root_override())?;

    let deadline = Instant::now() + START_TIMEOUT;
    let mut settled = false;
    loop {
        if let Some(status) = live_status(&socket_path) {
            match status.vm {
                // Give a VMM that dies right after the handshake a chance
                // to report its exit before claiming success.
                VmState::Running if !settled => {
                    settled = true;
                    std::thread::sleep(Duration::from_millis(300));
                }
                VmState::Running => {
                    return Ok(format!("started sandbox '{name}' ({})\n", status.vm));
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
        snapshot_settings: crate::supervisor::snapshot::Settings {
            host_timeout: Duration::from_millis(ctx.config.defaults.freeze_host_timeout_ms),
            guest_deadline: Duration::from_millis(ctx.config.defaults.freeze_guest_deadline_ms),
            retries: ctx.config.defaults.snapshot_retries,
        },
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
    use crate::supervisor::network::NoopLauncher;
    use crate::supervisor::vmm::FakeVmm;
    use crate::test_support::fixture_with_sandbox;
    use std::sync::Arc;

    #[test]
    fn start_reports_an_already_running_sandbox() {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        let agent = fixture.ctx.config.agent("test").unwrap();
        let policy = Policy::parse(&agent.egress).unwrap();
        let guest = Arc::new(
            guest::GuestSetup::prepare(&sandbox, agent, fixture.ctx.secrets.as_ref()).unwrap(),
        );
        let socket_path = fixture.home.supervisor_socket("demo");
        let config = RuntimeConfig {
            home: fixture.home.clone(),
            sandbox,
            policy,
            guest,
            network: Box::new(Arc::new(NoopLauncher::default())),
            egress: Box::new(crate::gvproxy_api::FakeEgress::default()),
            vmm: Box::new(FakeVmm::new()),
            snapshotter: Box::new(crate::ext4kit::FakeSnapshotter::new()),
            snapshot_settings: crate::supervisor::snapshot::Settings {
                host_timeout: Duration::from_secs(2),
                guest_deadline: Duration::from_secs(3),
                retries: 1,
            },
        };
        let handle = std::thread::spawn(move || runtime::serve(config));
        for _ in 0..200 {
            if client::status(&socket_path).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let text = run(&fixture.ctx, "demo").unwrap();
        // No guest connects in this test, so the supervisor is still
        // waiting for the channel handshake.
        assert!(text.contains("already starting"), "{text}");
        stop::run(&fixture.ctx, "demo").unwrap();
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn stopping_a_stopped_sandbox_is_a_no_op() {
        let fixture = fixture_with_sandbox("demo");
        let text = stop::run(&fixture.ctx, "demo").unwrap();
        assert!(text.contains("not running"), "{text}");
    }

    #[test]
    fn the_vmm_child_refuses_a_work_disk_without_tracking_data() {
        let fixture = fixture_with_sandbox("demo");
        let error = run_vmm(&fixture.ctx, "demo", false).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("--track"), "{text}");
    }
}
