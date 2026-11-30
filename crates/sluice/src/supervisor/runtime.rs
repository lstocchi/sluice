//! The per-sandbox supervisor loop: socket RPC, lifecycle and the exit
//! code table.
//!
//! There is one supervisor per sandbox, started detached by `sluice
//! start`. It owns the network child, the VMM child and the local socket;
//! `sluice stop` is an RPC, so a Ctrl-C on the CLI cannot leave a VM or a
//! gvproxy behind.

use anyhow::{Context as _, Result, bail};
use sluice_proto::rpc::{Request, Response};
use sluice_proto::{AgentState, MappingView, SandboxStatus, VmState, read_frame, write_frame};
use std::fs;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use crate::egress::Policy;
use crate::paths::SluiceHome;
use crate::state::Sandbox;

use super::network::{NetworkLauncher, NetworkProcess};
use super::socket::{UnixListener, UnixStream};
use super::vmm::{self, ExitKind, VmmProcess, VmmRunner};

/// How long a `Stop` waits for the VMM child after `SIGTERM`, before
/// escalating to `SIGKILL`, and then for the kill to take effect.
const STOP_GRACE: Duration = Duration::from_secs(2);

/// Everything one supervisor needs.
pub struct RuntimeConfig {
    pub home: SluiceHome,
    pub sandbox: Sandbox,
    pub policy: Policy,
    pub network: Box<dyn NetworkLauncher>,
    pub vmm: Box<dyn VmmRunner>,
}

#[derive(Clone, Copy)]
struct State {
    vm: VmState,
    agent: AgentState,
}

impl State {
    const STARTING: Self = Self {
        vm: VmState::Starting,
        agent: AgentState::NotStarted,
    };
}

struct Session<'a> {
    home: &'a SluiceHome,
    sandbox: &'a Sandbox,
    policy: &'a Policy,
    vmm: &'a dyn VmmRunner,
    events: Sender<Option<i32>>,
    exits: &'a Receiver<Option<i32>>,
    network: Option<Box<dyn NetworkProcess>>,
    state: State,
    process: Option<VmmProcess>,
}

/// Runs until a `Stop` request or a fatal socket error.
pub fn serve(config: RuntimeConfig) -> Result<()> {
    let RuntimeConfig {
        home,
        sandbox,
        policy,
        network,
        vmm,
    } = config;
    let name = sandbox.name.clone();
    prepare_logs(&home, &name)?;

    let socket_path = home.supervisor_socket(&name);
    let pid_path = home.supervisor_pid(&name);
    if let Some(pid) = super::socket::read_pid(&pid_path)
        && super::socket::process_alive(pid)
    {
        bail!("a supervisor for '{name}' is already running (pid {pid})");
    }
    super::socket::remove(&socket_path)?;
    let _ = fs::remove_file(&pid_path);

    let mut network = network.start(&home, &sandbox, &policy)?;
    let (events, receiver) = mpsc::channel();
    let process = match vmm.start(&home, &sandbox, events.clone()) {
        Ok(process) => process,
        Err(error) => {
            network.stop();
            return Err(error).context("cannot start the VMM child");
        }
    };
    let listener = match super::socket::bind(&socket_path) {
        Ok(listener) => listener,
        Err(error) => {
            process.stop();
            network.stop();
            return Err(error);
        }
    };
    listener
        .set_nonblocking(true)
        .context("cannot make the supervisor socket non-blocking")?;
    // With `$XDG_RUNTIME_DIR` the PID file lives in its own per-sandbox
    // directory, which nothing else creates.
    if let Some(dir) = pid_path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    fs::write(&pid_path, format!("{}\n", std::process::id()))
        .with_context(|| format!("cannot write {}", pid_path.display()))?;

    let mut session = Session {
        home: &home,
        sandbox: &sandbox,
        policy: &policy,
        vmm: vmm.as_ref(),
        events,
        exits: &receiver,
        network: Some(network),
        state: State::STARTING,
        process: Some(process),
    };
    // Without the guest channel this is as far as the lifecycle can be
    // confirmed; the libkrun binding and the handshake narrow it to
    // "running" once the guest answers.
    session.state.vm = VmState::Running;

    let result = event_loop(&listener, &mut session);
    // Also runs on a fatal socket error; a `Stop` already did it and left
    // nothing to take.
    session.shutdown();
    result
}

fn prepare_logs(home: &SluiceHome, name: &str) -> Result<()> {
    let dir = home.logs_dir(name);
    fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    for path in [
        home.console_log(name),
        home.agent_log(name),
        home.egress_log(name),
        home.vmm_log(name),
        home.supervisor_log(name),
        home.gvproxy_log(name),
    ] {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("cannot create {}", path.display()))?;
    }
    Ok(())
}

fn event_loop(listener: &UnixListener, session: &mut Session<'_>) -> Result<()> {
    loop {
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .context("cannot set the request timeout")?;
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .context("cannot set the reply timeout")?;
                    let (response, stop) = handle_connection(&mut stream, session);
                    if stop {
                        // Stop the children and remove the PID file and
                        // socket before acknowledging, so `sluice stop &&
                        // sluice rm` never sees a live-looking sandbox or
                        // an open disk.
                        session.shutdown();
                    }
                    let _ = write_frame(&mut stream, &response);
                    if stop {
                        return Ok(());
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error).context("cannot accept a supervisor connection"),
            }
        }
        let event = session.exits.recv_timeout(Duration::from_millis(50));
        match event {
            Ok(code) => session.on_vmm_exit(code),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

fn handle_connection(stream: &mut UnixStream, session: &mut Session<'_>) -> (Response, bool) {
    let request = match read_frame::<Request>(stream) {
        Ok(Some(request)) => request,
        Ok(None) => return (Response::error("empty request"), false),
        Err(error) => {
            return (
                Response::error(format!("cannot read the request: {error}")),
                false,
            );
        }
    };
    session.respond(request)
}

impl Session<'_> {
    fn respond(&mut self, request: Request) -> (Response, bool) {
        match request {
            Request::Status => (Response::Status(self.status()), false),
            Request::Stop => (
                Response::ok(format!("stopped sandbox '{}'", self.sandbox.name)),
                true,
            ),
            Request::EgressList => {
                let domains = self
                    .policy
                    .patterns()
                    .iter()
                    .map(crate::egress::Pattern::source)
                    .collect::<Vec<_>>()
                    .join(", ");
                let message = if self.policy.is_disabled() {
                    "egress filtering is off".to_owned()
                } else {
                    format!("allowed: {domains}")
                };
                (Response::ok(message), false)
            }
            Request::EgressAdd { domain } | Request::EgressRemove { domain } => (
                Response::error(format!(
                    "runtime egress change for {domain} needs the #687 REST API, which the next change adds"
                )),
                false,
            ),
        }
    }

    fn status(&self) -> SandboxStatus {
        SandboxStatus {
            name: self.sandbox.name.clone(),
            agent: self.sandbox.agent.clone(),
            label: self.sandbox.label.clone(),
            vm: self.state.vm,
            agent_state: self.state.agent,
            mappings: self
                .sandbox
                .folders
                .iter()
                .map(|folder| MappingView {
                    host: folder.host.clone(),
                    target: folder.target.clone(),
                    repo: folder.repo.clone(),
                })
                .collect(),
        }
    }

    /// Stops the VMM and the network, waits for the VMM child to exit, and
    /// removes the PID file and socket. Idempotent: a second call finds
    /// nothing left to do.
    fn shutdown(&mut self) {
        // At most one child runs at a time and the loop consumes its
        // predecessor's exit before starting the next, so an exit left in
        // the queue belongs to `self.process`. Draining it first keeps us
        // from signalling a dead PID that the OS may have recycled.
        // `recv_timeout` cannot report `Disconnected`: the session itself
        // holds a sender.
        let mut exited = false;
        while self.exits.try_recv().is_ok() {
            exited = true;
        }
        if let Some(process) = self.process.take()
            && !exited
        {
            process.stop();
            if self.exits.recv_timeout(STOP_GRACE).is_err() {
                process.kill();
                let _ = self.exits.recv_timeout(STOP_GRACE);
            }
        }
        if let Some(mut network) = self.network.take() {
            network.stop();
        }
        let _ = fs::remove_file(self.home.supervisor_pid(&self.sandbox.name));
        let _ = super::socket::remove(&self.home.supervisor_socket(&self.sandbox.name));
    }

    fn on_vmm_exit(&mut self, code: Option<i32>) {
        match vmm::classify_exit(code) {
            ExitKind::PowerOff => {
                self.state = State {
                    vm: VmState::Stopped,
                    agent: AgentState::NotStarted,
                };
                self.process = None;
            }
            ExitKind::Crash => {
                self.state = State {
                    vm: VmState::Crashed,
                    agent: AgentState::Unknown,
                };
                self.process = None;
            }
            ExitKind::Reboot => {
                self.process = None;
                match self.vmm.start(self.home, self.sandbox, self.events.clone()) {
                    Ok(process) => {
                        self.process = Some(process);
                        self.state = State {
                            vm: VmState::Running,
                            agent: AgentState::NotStarted,
                        };
                    }
                    Err(error) => {
                        eprintln!(
                            "sluice supervisor: cannot restart the VMM after a guest reboot: {error:#}"
                        );
                        self.state = State {
                            vm: VmState::Crashed,
                            agent: AgentState::Unknown,
                        };
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::client;
    use crate::supervisor::network::NoopLauncher;
    use crate::supervisor::vmm::FakeVmm;
    use crate::test_support::fixture_with_sandbox;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::thread::JoinHandle;

    struct Harness {
        _fixture: crate::test_support::Fixture,
        socket: PathBuf,
        fake: Arc<FakeVmm>,
        handle: JoinHandle<Result<()>>,
    }

    fn start() -> Harness {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        let policy =
            crate::egress::Policy::parse(&fixture.ctx.config.agent("test").unwrap().egress)
                .unwrap();
        let socket = fixture.home.supervisor_socket("demo");
        let fake = Arc::new(FakeVmm::new());
        let config = RuntimeConfig {
            home: fixture.home.clone(),
            sandbox,
            policy,
            network: Box::new(Arc::new(NoopLauncher::default())),
            vmm: Box::new(fake.clone()),
        };
        let handle = std::thread::spawn(move || serve(config));
        wait_until(|| socket.exists());
        Harness {
            _fixture: fixture,
            socket,
            fake,
            handle,
        }
    }

    fn wait_until(mut condition: impl FnMut() -> bool) {
        for _ in 0..200 {
            if condition() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("condition did not become true");
    }

    fn status(socket: &std::path::Path) -> SandboxStatus {
        match client::status(socket) {
            Ok(Response::Status(status)) => status,
            other => panic!("unexpected status reply: {other:?}"),
        }
    }

    #[test]
    fn status_reports_running_and_a_crash_is_recorded() {
        let harness = start();
        let observed = status(&harness.socket);
        assert_eq!(observed.vm, VmState::Running);
        assert_eq!(observed.mappings.len(), 1);
        assert_eq!(harness.fake.starts(), 1);

        assert!(harness.fake.exit(Some(1)));
        wait_until(|| status(&harness.socket).vm == VmState::Crashed);
        assert_eq!(status(&harness.socket).vm, VmState::Crashed);

        let reply = client::stop(&harness.socket).unwrap();
        assert!(matches!(reply, Response::Ok { .. }));
        harness.handle.join().unwrap().unwrap();
        assert!(!harness.socket.exists());
    }

    #[test]
    fn a_power_off_becomes_stopped_and_a_reboot_restarts_the_child() {
        let harness = start();
        assert!(harness.fake.exit(Some(0)));
        wait_until(|| status(&harness.socket).vm == VmState::Stopped);

        // A reboot restarts the VMM on the same disks.
        let restarted_before = harness.fake.starts();
        // There is no child after power-off, so stop and re-run is the
        // realistic path; exercise Reboot on a fresh harness instead.
        assert_eq!(restarted_before, 1);
        let reply = client::stop(&harness.socket).unwrap();
        assert!(matches!(reply, Response::Ok { .. }));
        harness.handle.join().unwrap().unwrap();

        let harness = start();
        let before = harness.fake.starts();
        assert!(harness.fake.exit(Some(vmm::RESET_EXIT_CODE)));
        wait_until(|| harness.fake.starts() == before + 1);
        wait_until(|| status(&harness.socket).vm == VmState::Running);
        let reply = client::stop(&harness.socket).unwrap();
        assert!(matches!(reply, Response::Ok { .. }));
        harness.handle.join().unwrap().unwrap();
    }

    #[test]
    fn egress_list_reports_the_policy_and_mutation_is_honest() {
        let harness = start();
        let list = client::call(
            &harness.socket,
            &Request::EgressList,
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(list, Response::ok("egress filtering is off"));
        let add = client::call(
            &harness.socket,
            &Request::EgressAdd {
                domain: "example.com".to_owned(),
            },
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(add, Response::Error { .. }));
        let reply = client::stop(&harness.socket).unwrap();
        assert!(matches!(reply, Response::Ok { .. }));
        harness.handle.join().unwrap().unwrap();
    }
}
