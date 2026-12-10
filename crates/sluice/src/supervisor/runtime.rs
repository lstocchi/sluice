//! The per-sandbox supervisor loop: socket RPC, lifecycle and the exit
//! code table.
//!
//! There is one supervisor per sandbox, started detached by `sluice
//! start`. It owns the network child, the VMM child and the local socket;
//! `sluice stop` is an RPC, so a Ctrl-C on the CLI cannot leave a VM or a
//! gvproxy behind.

use anyhow::{Context as _, Result, bail};
use sluice_proto::attach::Server as AttachServer;
use sluice_proto::rpc::{Request, Response, SnapshotRequest};
use sluice_proto::{
    AgentState, LogStream, MappingView, SandboxStatus, VmState, read_frame, write_frame,
};
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::egress::Policy;
use crate::ext4kit::Snapshotter;
use crate::gvproxy_api::{Allowlist, EgressAdmin};
use crate::paths::SluiceHome;
use crate::state::Sandbox;

use super::guest::{self, GuestEvent, GuestLink, GuestSetup};
use super::network::{NetworkLauncher, NetworkProcess};
use super::snapshot::{self, Driver, Job, Settings};
use super::socket::{UnixListener, UnixStream};
use super::vmm::{self, ExitKind, VmmProcess, VmmRunner};

/// How long the guest gets to stop the agent, unmount `/work` and power
/// off after a `PowerOff`, before the VMM child is signalled.
const POWER_OFF_GRACE: Duration = Duration::from_secs(5);

/// Guest events buffered between a connection thread and the event loop.
/// Bounded so a guest that floods its output applies backpressure through
/// vsock instead of growing the supervisor's memory without limit.
const GUEST_EVENT_QUEUE: usize = 256;

/// Unauthenticated connections kept while they run the handshake. A local
/// probe that connects and stays idle cannot occupy the active slot, and
/// the cap keeps a local flood from accumulating threads and sockets.
const MAX_PENDING_GUESTS: usize = 4;

/// How long a `Stop` waits for the VMM child after `SIGTERM`, before
/// escalating to `SIGKILL`, and then for the kill to take effect.
const STOP_GRACE: Duration = Duration::from_secs(2);

/// Everything one supervisor needs.
pub struct RuntimeConfig {
    pub home: SluiceHome,
    pub sandbox: Sandbox,
    pub policy: Policy,
    /// The boot configuration and credentials handed to the guest.
    pub guest: Arc<GuestSetup>,
    pub network: Box<dyn NetworkLauncher>,
    /// The running filter's REST API; `egress add|rm|ls` go through it.
    pub egress: Box<dyn EgressAdmin>,
    pub vmm: Box<dyn VmmRunner>,
    /// The ext4kit snapshot boundary.
    pub snapshotter: Box<dyn Snapshotter>,
    /// Freeze timeouts and retry policy, from `config.toml`.
    pub snapshot_settings: Settings,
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
    egress: Box<dyn EgressAdmin>,
    /// The policy was `Disabled` (empty list or `*`), so no filter is
    /// configured and runtime entries cannot turn one on.
    policy_disabled: bool,
    vmm: &'a dyn VmmRunner,
    events: Sender<Option<i32>>,
    exits: &'a Receiver<Option<i32>>,
    guest_setup: Arc<GuestSetup>,
    guest_listener: Option<UnixListener>,
    /// Dropped during shutdown so a connection blocked on a full queue can
    /// finish instead of holding the guest back.
    guest_events: Option<Receiver<GuestEvent>>,
    guest_requests: SyncSender<GuestEvent>,
    /// The connection that completed `Hello`; only one guest exists.
    active: Option<GuestLink>,
    /// Connections whose handshake has not finished yet.
    pending: Vec<GuestLink>,
    next_connection: u64,
    logs: GuestLogs,
    network: Option<Box<dyn NetworkProcess>>,
    state: State,
    process: Option<VmmProcess>,
    snapshotter: Arc<dyn Snapshotter>,
    snapshot_settings: Settings,
    work_image: PathBuf,
    /// Allocates freeze leases for every snapshot job and retry.
    lease_counter: Arc<AtomicU64>,
    /// The snapshot in flight, if any.
    snapshot: Option<Job>,
    /// The interactive client, if one is attached.
    attach: Option<AttachSink>,
}

/// One attached `sluice attach` client. `finished` is set by the attach
/// thread when the connection ends, so the event loop can accept a new
/// client even when no console output follows.
struct AttachSink {
    output: SyncSender<AttachServer>,
    /// The terminal frame (`Exit`/`Error`), kept outside the bounded queue
    /// so a saturated queue can never swallow it. Set before `output` is
    /// dropped, so the attach thread finds it after draining the queue.
    ending: Arc<OnceLock<AttachServer>>,
    finished: Arc<AtomicBool>,
}

/// The agent and console logs the guest writes to.
struct GuestLogs {
    agent: fs::File,
    console: fs::File,
}

impl GuestLogs {
    fn open(home: &SluiceHome, name: &str) -> Result<Self> {
        let open = |path: std::path::PathBuf| -> Result<fs::File> {
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .with_context(|| format!("cannot open {}", path.display()))
        };
        Ok(Self {
            agent: open(home.agent_log(name))?,
            console: open(home.console_log(name))?,
        })
    }

    fn write(&mut self, stream: LogStream, data: &[u8]) {
        let file = match stream {
            LogStream::Console => &mut self.console,
            LogStream::Stdout | LogStream::Stderr => &mut self.agent,
        };
        // `File` is unbuffered: `write_all` is the whole write, no flush.
        let _ = file.write_all(data);
    }
}

/// Runs until a `Stop` request or a fatal socket error.
pub fn serve(config: RuntimeConfig) -> Result<()> {
    let RuntimeConfig {
        home,
        sandbox,
        policy,
        guest,
        network,
        egress,
        vmm,
        snapshotter,
        snapshot_settings,
    } = config;
    let name = sandbox.name.clone();
    let policy_disabled = policy.is_disabled();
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

    // Bound before the VMM starts: the guest connects out as soon as it
    // has mounted its disks, and the listener's backlog holds it until the
    // event loop accepts.
    let guest_listener = super::socket::bind_guest(&home.guest_socket(&name))?;
    guest_listener
        .set_nonblocking(true)
        .context("cannot make the guest channel socket non-blocking")?;

    let mut network = network.start(&home, &sandbox, &policy)?;
    let (events, receiver) = mpsc::channel();
    let process = match vmm.start(&home, &sandbox, events.clone()) {
        Ok(process) => process,
        Err(error) => {
            network.stop();
            let _ = super::socket::remove(&home.guest_socket(&name));
            return Err(error).context("cannot start the VMM child");
        }
    };
    let listener = match super::socket::bind(&socket_path) {
        Ok(listener) => listener,
        Err(error) => {
            process.stop();
            network.stop();
            let _ = super::socket::remove(&home.guest_socket(&name));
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

    let (guest_requests, guest_events) = mpsc::sync_channel(GUEST_EVENT_QUEUE);
    let mut session = Session {
        home: &home,
        sandbox: &sandbox,
        egress,
        policy_disabled,
        vmm: vmm.as_ref(),
        events,
        exits: &receiver,
        guest_setup: guest,
        guest_listener: Some(guest_listener),
        guest_events: Some(guest_events),
        guest_requests,
        active: None,
        pending: Vec::new(),
        next_connection: 0,
        logs: GuestLogs::open(&home, &name)?,
        network: Some(network),
        state: State::STARTING,
        process: Some(process),
        snapshotter: Arc::from(snapshotter),
        snapshot_settings,
        work_image: home.work_image(&name),
        lease_counter: Arc::new(AtomicU64::new(1)),
        snapshot: None,
        attach: None,
    };
    // The VM stays `starting` until the guest completes the handshake.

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

/// Renders the filter's view for `sluice egress ls`. A filter with
/// nothing configured and enforcement off is reported as off, because on
/// a sandbox without an allowlist that is the normal state.
fn render_allowlist(allowlist: &Allowlist) -> String {
    if !allowlist.enforced && allowlist.domains.is_empty() && allowlist.config_patterns.is_empty() {
        return "egress filtering is off".to_owned();
    }
    let runtime = join_or_none(allowlist.domain_names().map(str::to_owned));
    let config = join_or_none(allowlist.config_patterns.iter().cloned());
    let enforcement = if allowlist.enforced {
        "enforced"
    } else {
        "not enforced"
    };
    format!("egress filtering: {enforcement}\n  runtime: {runtime}\n  config:  {config}")
}

fn join_or_none(values: impl Iterator<Item = String>) -> String {
    let values: Vec<String> = values.collect();
    if values.is_empty() {
        "(none)".to_owned()
    } else {
        values.join(", ")
    }
}

fn event_loop(listener: &UnixListener, session: &mut Session<'_>) -> Result<()> {
    loop {
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // A listener in non-blocking mode can hand out
                    // non-blocking sockets on Windows and BSDs; the request
                    // handler reads with a timeout, which needs blocking IO.
                    // A client that reset during accept must not take the
                    // supervisor (and the VM) down with it.
                    let configured = stream
                        .set_nonblocking(false)
                        .and_then(|()| stream.set_read_timeout(Some(Duration::from_secs(5))))
                        .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(5))));
                    if let Err(error) = configured {
                        eprintln!(
                            "sluice supervisor: dropping an unusable request socket: {error}"
                        );
                        continue;
                    }
                    let Some((response, stop)) = handle_connection(&mut stream, session) else {
                        // A snapshot job replies on its own clone once the
                        // guest is thawed; the event loop must stay free to
                        // route freeze acks and handle `stop`.
                        continue;
                    };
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
        // An attach client that went away must free the slot even when no
        // console output follows its disconnect.
        session.reap_attach();
        // Drain first, so a channel that just closed frees the slot a
        // rebooted guest connects to.
        session.drain_guest_events();
        session.accept_guest();
        // While a terminal is attached, poll faster so the agent's output
        // (including the echo of typed characters) is not visibly delayed;
        // input itself bypasses this loop.
        let tick = if session.attach.is_some() {
            Duration::from_millis(10)
        } else {
            Duration::from_millis(50)
        };
        let event = session.exits.recv_timeout(tick);
        match event {
            Ok(code) => session.on_vmm_exit(code),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

fn handle_connection(
    stream: &mut UnixStream,
    session: &mut Session<'_>,
) -> Option<(Response, bool)> {
    let request = match read_frame::<Request>(stream) {
        Ok(Some(request)) => request,
        Ok(None) => return Some((Response::error("empty request"), false)),
        Err(error) => {
            return Some((
                Response::error(format!("cannot read the request: {error}")),
                false,
            ));
        }
    };
    session.respond(request, stream)
}

impl Session<'_> {
    fn respond(&mut self, request: Request, stream: &mut UnixStream) -> Option<(Response, bool)> {
        match request {
            Request::Status => Some((Response::Status(self.status()), false)),
            Request::Stop => Some((
                Response::ok(format!("stopped sandbox '{}'", self.sandbox.name)),
                true,
            )),
            Request::Snapshot(options) => self.start_snapshot(&options, stream),
            Request::EgressList => {
                // With filtering off there is no filter to ask, and a
                // pre-#687 gvproxy is allowed in that case; the answer is
                // known without touching the socket.
                if self.policy_disabled {
                    return Some((Response::ok("egress filtering is off"), false));
                }
                let response = match self.egress.allowlist() {
                    Ok(allowlist) => Response::ok(render_allowlist(&allowlist)),
                    Err(error) => {
                        Response::error(format!("cannot read the egress allowlist: {error:#}"))
                    }
                };
                Some((response, false))
            }
            Request::EgressAdd { domain } => Some((self.egress_add(&domain), false)),
            Request::EgressRemove { domain } => Some((self.egress_remove(&domain), false)),
            Request::Attach { cols, rows } => self.start_attach(stream, cols, rows),
        }
    }

    /// Starts one attach session. Like a snapshot, the session owns a clone
    /// of the request connection and writes its own replies, so the event
    /// loop keeps routing guest events and console output while a user is
    /// typing.
    fn start_attach(
        &mut self,
        stream: &mut UnixStream,
        cols: u16,
        rows: u16,
    ) -> Option<(Response, bool)> {
        // The protocol promises non-zero dimensions (`AgentResize` reaches a
        // TUI that divides by the columns); enforce it here rather than
        // trusting whoever connected to the socket.
        if cols == 0 || rows == 0 {
            return Some((
                Response::error(format!(
                    "the attach terminal size must be non-zero (got {cols}x{rows})"
                )),
                false,
            ));
        }
        if self.state.vm != VmState::Running {
            return Some((
                Response::error(format!(
                    "sandbox '{}' is {}; start it before attaching",
                    self.sandbox.name, self.state.vm
                )),
                false,
            ));
        }
        // `NotStarted` is allowed: the guest already received `StartAgent`
        // before the handshake was reported complete, and the channel
        // preserves order, so terminal input is handled after the PTY
        // exists. Only an agent that has already exited cannot be attached
        // to.
        if matches!(
            self.state.agent,
            AgentState::Exited { .. } | AgentState::Unknown
        ) {
            return Some((
                Response::error(format!(
                    "the agent of '{}' is {}; run `sluice stop {}` and `sluice start {}` \
                     to launch it again",
                    self.sandbox.name,
                    self.state.agent.label(),
                    self.sandbox.name,
                    self.sandbox.name
                )),
                false,
            ));
        }
        if self.attach.is_some() {
            return Some((
                Response::error("another client is already attached to this sandbox"),
                false,
            ));
        }
        let Some(active) = self.active.as_ref() else {
            return Some((Response::error("the guest channel is not connected"), false));
        };
        let control = active.control();
        let stream = match stream.try_clone() {
            Ok(stream) => stream,
            Err(error) => {
                return Some((
                    Response::error(format!("cannot keep the attach connection open: {error}")),
                    false,
                ));
            }
        };
        // The accepted CLI socket carries the supervisor's 5 s request
        // read timeout. An attached terminal may sit idle for minutes
        // between keystrokes, so clear it before the session's reader
        // blocks on input. The option is shared by the duplicated handle.
        if let Err(error) = stream.set_read_timeout(None) {
            return Some((
                Response::error(format!("cannot clear the attach read timeout: {error}")),
                false,
            ));
        }
        // Bounded: a client that stops reading loses terminal output rather
        // than blocking the supervisor's event loop.
        let (output, receiver) = mpsc::sync_channel(256);
        let ending = Arc::new(OnceLock::new());
        let finished = Arc::new(AtomicBool::new(false));
        self.attach = Some(AttachSink {
            output,
            ending: Arc::clone(&ending),
            finished: Arc::clone(&finished),
        });
        super::attach::spawn(stream, control, receiver, ending, finished, cols, rows);
        // The attach thread writes the reply and the console frames.
        None
    }

    /// Frees the attach slot once its thread reports the client is gone.
    fn reap_attach(&mut self) {
        if self
            .attach
            .as_ref()
            .is_some_and(|sink| sink.finished.load(Ordering::Acquire))
        {
            self.attach = None;
        }
    }

    /// Queues one console message for the attached client, if any.
    fn try_attach_output(&self, message: AttachServer) {
        if let Some(sink) = &self.attach {
            let _ = sink.output.try_send(message);
        }
    }

    /// Ends the attached session with a final message. The message is kept
    /// outside the bounded output queue, so a saturated queue delays it but
    /// can never drop it.
    fn end_attach(&mut self, message: AttachServer) {
        if let Some(sink) = self.attach.take() {
            // Set the final frame before `sink` drops the sender: the attach
            // thread drains queued output, then reads this and writes it
            // last.
            let _ = sink.ending.set(message);
        }
    }

    /// With filtering off, adding a runtime domain would either flip the
    /// whole sandbox into enforcement (locking out every other name) or
    /// silently do nothing, depending on the gvproxy build. Neither is
    /// what `sluice egress add` should do, so it is refused.
    fn disabled_egress(&self) -> Response {
        Response::error(format!(
            "egress filtering is off for sandbox '{}': the agent's `egress` list is empty \
             or `*`, and a runtime entry cannot turn the filter on; set the list and \
             restart the sandbox",
            self.sandbox.name
        ))
    }

    /// Runtime entries are ephemeral: they last until the sandbox stops,
    /// and they only matter while a VM is using the filter. After a
    /// power-off or a crash the supervisor and its gvproxy are still
    /// alive, so a mutation would report success without affecting
    /// anything; refuse it instead.
    fn require_live_vm(&self) -> Option<Response> {
        if matches!(self.state.vm, VmState::Starting | VmState::Running) {
            return None;
        }
        Some(Response::error(format!(
            "sandbox '{}' is {}; start it before changing its egress",
            self.sandbox.name, self.state.vm
        )))
    }

    /// Validates a runtime entry before it reaches gvproxy: the REST API
    /// has no wildcards and no regexes, only plain names.
    fn egress_add(&self, entry: &str) -> Response {
        if self.policy_disabled {
            return self.disabled_egress();
        }
        if let Some(response) = self.require_live_vm() {
            return response;
        }
        match crate::egress::runtime_entry(entry) {
            Ok(domain) => match self.egress.add(&domain) {
                Ok(()) => Response::ok(format!("allowed {domain} and its subdomains at runtime")),
                Err(error) => Response::error(format!("cannot allow {domain}: {error:#}")),
            },
            Err(error) => Response::error(format!("{error:#}")),
        }
    }

    fn egress_remove(&self, entry: &str) -> Response {
        if self.policy_disabled {
            return self.disabled_egress();
        }
        if let Some(response) = self.require_live_vm() {
            return response;
        }
        match crate::egress::runtime_entry(entry) {
            Ok(domain) => match self.egress.remove(&domain) {
                Ok(()) => Response::ok(format!("removed {domain} from the runtime allowlist")),
                Err(error) => Response::error(format!("cannot remove {domain}: {error:#}")),
            },
            Err(error) => Response::error(format!("{error:#}")),
        }
    }

    /// Starts one snapshot job. The job writes the reply on a clone of the
    /// CLI's connection, so a long freeze never blocks the event loop.
    fn start_snapshot(
        &mut self,
        options: &SnapshotRequest,
        stream: &mut UnixStream,
    ) -> Option<(Response, bool)> {
        if self.state.vm != VmState::Running {
            return Some((
                Response::error(format!(
                    "sandbox '{}' is {}; start it before snapshotting",
                    self.sandbox.name, self.state.vm
                )),
                false,
            ));
        }
        if self.snapshot.as_ref().is_some_and(Job::is_running) {
            return Some((
                Response::error("a snapshot of this sandbox is already running"),
                false,
            ));
        }
        let Some(active) = self.active.as_ref() else {
            return Some((
                Response::error("the guest channel is not connected yet"),
                false,
            ));
        };
        let connection = active.connection();
        let control = active.control();
        let reply = match stream.try_clone() {
            Ok(reply) => reply,
            Err(error) => {
                return Some((
                    Response::error(format!("cannot keep the request connection open: {error}")),
                    false,
                ));
            }
        };
        let (job, ack_rx) = Job::new(connection, Arc::clone(&self.lease_counter));
        let secrets = self.guest_setup.secret_values();
        let driver = Driver {
            lease_counter: job.lease_counter(),
            lease: job.current_lease(),
            freeze: job.freeze_state(),
            ack_rx,
            running: job.running_flag(),
            control,
            snapshotter: Arc::clone(&self.snapshotter),
            image: self.work_image.clone(),
            label: self.sandbox.label.clone(),
            settings: self.snapshot_settings,
            secrets,
            allow_unstable: options.allow_unstable,
            ignore_uuid: options.ignore_uuid,
            max_blob_size_mib: options.max_blob_size_mib,
            max_total_size_mib: options.max_total_size_mib,
        };
        self.snapshot = Some(job);
        snapshot::spawn(driver, reply);
        // The job writes the reply; no immediate response.
        None
    }

    /// Accepts every pending guest connection. A connection only becomes
    /// `active` once its handshake completes, so a local probe that
    /// connects and stays idle cannot lock the real guest out during boot.
    /// While a guest is active, new connections are refused outright: only
    /// one exists, and dropping a healthy link would shut it down.
    fn accept_guest(&mut self) {
        loop {
            let Some(listener) = self.guest_listener.as_ref() else {
                return;
            };
            match listener.accept() {
                Ok((stream, _)) => {
                    if self.active.is_some() {
                        eprintln!(
                            "sluice supervisor: refusing an extra guest connection; one is already active"
                        );
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        continue;
                    }
                    if self.pending.len() >= MAX_PENDING_GUESTS {
                        eprintln!(
                            "sluice supervisor: refusing a guest connection; too many unauthenticated connections"
                        );
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        continue;
                    }
                    let connection = self.next_connection;
                    self.next_connection += 1;
                    self.pending.push(guest::serve(
                        connection,
                        stream,
                        self.guest_setup.clone(),
                        self.guest_requests.clone(),
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return,
                Err(error) => {
                    eprintln!("sluice supervisor: cannot accept a guest connection: {error}");
                    return;
                }
            }
        }
    }

    fn drain_guest_events(&mut self) {
        loop {
            let next = match self.guest_events.as_ref() {
                Some(events) => events.try_recv(),
                None => return,
            };
            match next {
                Ok(event) => self.on_guest_event(event),
                Err(_) => return,
            }
        }
    }

    fn current_connection(&self, connection: u64) -> bool {
        self.active
            .as_ref()
            .is_some_and(|guest| guest.connection() == connection)
    }

    fn on_guest_event(&mut self, event: GuestEvent) {
        match event {
            GuestEvent::Ready { connection } => self.promote(connection),
            GuestEvent::Closed { connection } => self.closed(connection),
            GuestEvent::AgentStarted { connection, .. } if self.current_connection(connection) => {
                self.state.agent = AgentState::Running;
            }
            GuestEvent::AgentExited { connection, code } if self.current_connection(connection) => {
                self.state.agent = AgentState::Exited { code };
                self.end_attach(AttachServer::Exit { code });
            }
            GuestEvent::Log {
                connection,
                stream,
                data,
            } if self.current_connection(connection) => self.logs.write(stream, &data),
            GuestEvent::Console { connection, data } if self.current_connection(connection) => {
                // Keep the log workflow: `sluice logs` still shows what the
                // agent printed, and an attached client sees the same bytes.
                self.logs.write(LogStream::Stdout, &data);
                self.try_attach_output(AttachServer::Output { data });
            }
            GuestEvent::Frozen { connection, lease } => {
                if let Some(job) = &self.snapshot {
                    job.guest_froze(connection, lease);
                }
            }
            GuestEvent::FreezeFailed {
                connection,
                lease,
                error,
            } => {
                if let Some(job) = &self.snapshot {
                    job.freeze_failed(connection, lease, error);
                }
            }
            GuestEvent::Thawed { connection, lease } => {
                if let Some(job) = &self.snapshot {
                    job.guest_thawed(connection, lease);
                }
            }
            GuestEvent::ThawFailed {
                connection,
                lease,
                error,
            } => {
                if let Some(job) = &self.snapshot {
                    job.thaw_failed(connection, lease, error);
                }
            }
            GuestEvent::Warning {
                connection,
                message,
            } => {
                eprintln!("sluice supervisor: guest channel {connection}: {message}");
            }
            // An event from a connection the supervisor has not promoted
            // (or no longer owns).
            _ => {}
        }
    }

    /// A completed handshake claims the active slot; a second authenticated
    /// connection is refused.
    fn promote(&mut self, connection: u64) {
        let Some(index) = self
            .pending
            .iter()
            .position(|guest| guest.connection() == connection)
        else {
            return;
        };
        let link = self.pending.swap_remove(index);
        if self.active.is_some() {
            eprintln!(
                "sluice supervisor: refusing authenticated guest connection {connection}; another guest already holds the channel"
            );
            return;
        }
        self.active = Some(link);
        self.state = State {
            vm: VmState::Running,
            agent: AgentState::NotStarted,
        };
    }

    fn closed(&mut self, connection: u64) {
        if self.current_connection(connection) {
            if let Some(job) = &self.snapshot
                && job.connection() == connection
            {
                job.channel_lost();
            }
            self.active = None;
            self.end_attach(AttachServer::Error {
                message: "the guest channel closed".to_owned(),
            });
            if self.state.vm == VmState::Running {
                self.state.agent = AgentState::Unknown;
            }
        } else {
            self.pending
                .retain(|guest| guest.connection() != connection);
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
        // `sluice stop` (or a fatal supervisor error) takes the VM away;
        // say that, rather than reporting an exit status that was never
        // observed.
        self.end_attach(AttachServer::Error {
            message: "the sandbox was stopped".to_owned(),
        });
        // A snapshot in flight must not publish once shutdown starts; the
        // guest thaws itself on its power-off path. Wait (briefly) for the
        // driver to release work.img so `sluice stop` replies only after
        // ext4kit is no longer holding it: `sluice stop && sluice rm`
        // would otherwise fail on Windows with a sharing violation.
        if let Some(job) = &self.snapshot {
            job.channel_lost();
            job.wait_idle(snapshot::SNAPSHOT_STOP_GRACE);
        }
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
        // Stop consuming guest events: a connection blocked on a full
        // queue (a flooding agent during the power-off) must not hold the
        // guest back from unmounting /work and powering off. Once a send
        // fails the channel reader keeps draining and discarding frames
        // until the guest closes, so its final output never blocks on a
        // full socket buffer.
        self.guest_events = None;
        if let Some(process) = self.process.take() {
            // A live guest channel gets an orderly power-off first: it
            // stops the agent, syncs and unmounts /work. Only if that does
            // not produce an exit do we signal the VMM.
            let mut stopped = exited;
            // Only a completed handshake has a writer thread that can
            // deliver `PowerOff`; during `starting` the channel may be
            // mid-handshake, so waiting would just stall for the grace
            // period. The VMM signal below is the fallback.
            if !stopped
                && self.state.vm == VmState::Running
                && let Some(guest) = self.active.take()
                && guest.power_off()
            {
                stopped = self.exits.recv_timeout(POWER_OFF_GRACE).is_ok();
            }
            if !stopped {
                process.stop();
                if self.exits.recv_timeout(STOP_GRACE).is_err() {
                    process.kill();
                    let _ = self.exits.recv_timeout(STOP_GRACE);
                }
            }
        }
        self.active = None;
        // Dropping the pending links shuts their sockets down, so their
        // handshake threads see the error and exit.
        self.pending.clear();
        self.guest_listener = None;
        if let Some(mut network) = self.network.take() {
            network.stop();
        }
        let _ = fs::remove_file(self.home.supervisor_pid(&self.sandbox.name));
        let _ = super::socket::remove(&self.home.supervisor_socket(&self.sandbox.name));
        let _ = super::socket::remove(&self.home.guest_socket(&self.sandbox.name));
    }

    fn on_vmm_exit(&mut self, code: Option<i32>) {
        self.end_attach(AttachServer::Error {
            message: "the VM stopped".to_owned(),
        });
        // The VMM's exit closes every guest connection; their threads
        // report `Closed`, but the state transition happens here.
        if let Some(job) = &self.snapshot {
            job.channel_lost();
        }
        self.active = None;
        self.pending.clear();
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
                        // The new guest has not connected yet.
                        self.state = State::STARTING;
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
    use crate::ext4kit::{RepoSnapshot, RepoSnapshotOutcome, SnapshotReport};
    use crate::supervisor::client;
    use crate::supervisor::network::NoopLauncher;
    use crate::supervisor::vmm::FakeVmm;
    use crate::test_support::fixture_with_sandbox;
    use sluice_proto::{Message, PROTOCOL_VERSION};
    use std::io::BufReader;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::thread::JoinHandle;

    /// The harness tests each start a supervisor, a scripted guest and a
    /// driver. Running a dozen of them at once on a loaded machine makes
    /// the 50 ms event-loop tick miss short freeze deadlines, so they take
    /// turns; the rest of the suite stays parallel. The guard lives in the
    /// [`Harness`] and is taken by [`start_with`], so a test cannot forget
    /// it and keeps it until its supervisor is dropped.
    static HARNESS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        HARNESS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    struct Harness {
        _fixture: crate::test_support::Fixture,
        socket: PathBuf,
        guest_socket: PathBuf,
        label: String,
        fake: Arc<FakeVmm>,
        snapshotter: Arc<crate::ext4kit::FakeSnapshotter>,
        egress: Arc<crate::gvproxy_api::FakeEgress>,
        /// Every freeze, thaw and power-off the scripted guest received.
        requests: Arc<std::sync::Mutex<Vec<Message>>>,
        handle: JoinHandle<Result<()>>,
        /// Held for the whole test; released when the harness is dropped.
        _serial: std::sync::MutexGuard<'static, ()>,
    }

    /// How the scripted guest answers a `Thaw`.
    #[derive(Clone, Copy, Debug)]
    enum Thaw {
        Confirm,
        /// Stay silent, so the supervisor's confirmation wait times out.
        Silence,
        /// Report that the ioctl failed.
        Fail,
    }

    impl Harness {
        /// Connects a scripted guest and waits for the handshake to be
        /// reported as running. Returns the scripted guest's thread.
        fn guest_connects(&self) -> JoinHandle<()> {
            self.guest_connects_with(Thaw::Confirm)
        }

        /// As [`Harness::guest_connects`], with control over the thaw.
        fn guest_connects_with(&self, thaw: Thaw) -> JoinHandle<()> {
            wait_until(|| self.guest_socket.exists());
            let stream =
                crate::supervisor::socket::connect(&self.guest_socket, Duration::from_secs(5))
                    .unwrap();
            let label = self.label.clone();
            let fake = self.fake.clone();
            let requests = Arc::clone(&self.requests);
            let guest = std::thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                write_frame(
                    &mut writer,
                    &Message::Hello {
                        version: PROTOCOL_VERSION,
                        sandbox: label,
                    },
                )
                .unwrap();
                let mut reader = BufReader::new(stream);
                assert!(matches!(
                    read_frame::<Message>(&mut reader).unwrap(),
                    Some(Message::Welcome { .. })
                ));
                assert_eq!(
                    read_frame::<Message>(&mut reader).unwrap(),
                    Some(Message::StartAgent)
                );
                // Stay connected until the supervisor closes the channel
                // or asks for a power-off, which a real guest turns into a
                // clean VMM exit.
                while let Ok(Some(message)) = read_frame::<Message>(&mut reader) {
                    match &message {
                        Message::Freeze { lease, .. } => {
                            requests.lock().unwrap().push(message.clone());
                            write_frame(&mut writer, &Message::Frozen { lease: *lease }).unwrap();
                        }
                        Message::Thaw { lease } => {
                            requests.lock().unwrap().push(message.clone());
                            match thaw {
                                Thaw::Confirm => {
                                    write_frame(&mut writer, &Message::Thawed { lease: *lease })
                                        .unwrap();
                                }
                                Thaw::Silence => {}
                                Thaw::Fail => {
                                    write_frame(
                                        &mut writer,
                                        &Message::ThawFailed {
                                            lease: *lease,
                                            error: "the thaw ioctl failed".to_owned(),
                                        },
                                    )
                                    .unwrap();
                                }
                            }
                        }
                        Message::PowerOff => {
                            let _ = fake.exit(Some(0));
                            break;
                        }
                        _ => {}
                    }
                }
            });
            wait_until(|| status(&self.socket).vm == VmState::Running);
            guest
        }

        fn freezes(&self) -> Vec<u64> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter_map(|message| match message {
                    Message::Freeze { lease, .. } => Some(*lease),
                    _ => None,
                })
                .collect()
        }

        fn thaws(&self) -> Vec<u64> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter_map(|message| match message {
                    Message::Thaw { lease } => Some(*lease),
                    _ => None,
                })
                .collect()
        }
    }

    fn start() -> Harness {
        start_with(
            Arc::new(crate::ext4kit::FakeSnapshotter::new()),
            Settings {
                host_timeout: Duration::from_secs(2),
                guest_deadline: Duration::from_secs(3),
                retries: 1,
            },
        )
    }

    /// A supervisor whose agent already has an allowlist, so runtime
    /// egress changes reach the filter API instead of being refused.
    fn start_enforcing() -> Harness {
        start_full(
            Some(
                crate::egress::Policy::parse(&["api.anthropic.com".to_owned()])
                    .expect("the test policy is valid"),
            ),
            Arc::new(crate::ext4kit::FakeSnapshotter::new()),
            Settings {
                host_timeout: Duration::from_secs(2),
                guest_deadline: Duration::from_secs(3),
                retries: 1,
            },
        )
    }

    fn start_with(
        snapshotter: Arc<crate::ext4kit::FakeSnapshotter>,
        snapshot_settings: Settings,
    ) -> Harness {
        start_full(None, snapshotter, snapshot_settings)
    }

    fn start_full(
        policy_override: Option<Policy>,
        snapshotter: Arc<crate::ext4kit::FakeSnapshotter>,
        snapshot_settings: Settings,
    ) -> Harness {
        let serial = serial();
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        let agent = fixture.ctx.config.agent("test").unwrap();
        let policy =
            policy_override.unwrap_or_else(|| crate::egress::Policy::parse(&agent.egress).unwrap());
        let guest = Arc::new(
            crate::supervisor::guest::GuestSetup::prepare(
                &sandbox,
                agent,
                fixture.ctx.secrets.as_ref(),
            )
            .unwrap(),
        );
        let socket = fixture.home.supervisor_socket("demo");
        let guest_socket = fixture.home.guest_socket("demo");
        let label = sandbox.label.clone();
        let fake = Arc::new(FakeVmm::new());
        // The scripted filter mirrors the policy: an allowlist is
        // enforcing from boot, and no policy leaves the filter off.
        let egress = Arc::new(if policy.is_disabled() {
            crate::gvproxy_api::FakeEgress::default()
        } else {
            crate::gvproxy_api::FakeEgress::enforcing(
                policy
                    .patterns()
                    .iter()
                    .map(|pattern| pattern.regex().to_owned())
                    .collect(),
            )
        });
        let config = RuntimeConfig {
            home: fixture.home.clone(),
            sandbox,
            policy,
            guest,
            network: Box::new(Arc::new(NoopLauncher::default())),
            egress: Box::new(Arc::clone(&egress)),
            vmm: Box::new(fake.clone()),
            snapshotter: Box::new(snapshotter.clone()),
            snapshot_settings,
        };
        let handle = std::thread::spawn(move || serve(config));
        wait_until(|| socket.exists());
        Harness {
            _fixture: fixture,
            socket,
            guest_socket,
            label,
            fake,
            snapshotter,
            egress,
            requests: Arc::new(std::sync::Mutex::new(Vec::new())),
            handle,
            _serial: serial,
        }
    }

    fn wait_until(mut condition: impl FnMut() -> bool) {
        for _ in 0..500 {
            if condition() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("condition did not become true");
    }

    fn status(socket: &std::path::Path) -> SandboxStatus {
        // 300 ms is right for `list`/`inspect`; the test suite runs the
        // whole workspace in parallel, so a transient failure is retried
        // instead of failing because the machine was busy for a moment.
        // The per-attempt timeout stays short so a wedged supervisor makes
        // `wait_until` fail in a bounded time rather than stalling for
        // hours. A reply that is not a status is a real bug: fail at once
        // instead of treating it as transient.
        let mut last: Option<anyhow::Error> = None;
        for _ in 0..4 {
            match client::call(socket, &Request::Status, Duration::from_secs(2)) {
                Ok(Response::Status(status)) => return status,
                Ok(other) => panic!("unexpected status reply: {other:?}"),
                Err(error) => {
                    last = Some(error);
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
        panic!("status probe kept failing: {last:?}");
    }

    #[test]
    fn the_handshake_makes_the_vm_running_and_a_crash_is_recorded() {
        let harness = start();
        assert_eq!(status(&harness.socket).vm, VmState::Starting);
        let guest = harness.guest_connects();
        let observed = status(&harness.socket);
        assert_eq!(observed.vm, VmState::Running);
        assert_eq!(observed.agent_state, AgentState::NotStarted);
        assert_eq!(observed.mappings.len(), 1);
        assert_eq!(harness.fake.starts(), 1);

        assert!(harness.fake.exit(Some(1)));
        wait_until(|| status(&harness.socket).vm == VmState::Crashed);
        assert_eq!(status(&harness.socket).vm, VmState::Crashed);

        let reply = client::stop(&harness.socket).unwrap();
        assert!(matches!(reply, Response::Ok { .. }));
        harness.handle.join().unwrap().unwrap();
        assert!(!harness.socket.exists());
        guest.join().unwrap();
    }

    #[test]
    fn a_power_off_becomes_stopped_and_a_reboot_restarts_the_child() {
        let harness = start();
        let guest = harness.guest_connects();
        assert!(harness.fake.exit(Some(0)));
        wait_until(|| status(&harness.socket).vm == VmState::Stopped);
        // Consume the harness so it releases the serialization guard
        // before the reboot starts a second supervisor.
        stop_and_join(harness, guest);

        // A reboot restarts the VMM on the same disks; the new guest
        // completes a fresh handshake on the same listener.
        let harness = start();
        let first = harness.guest_connects();
        let before = harness.fake.starts();
        assert!(harness.fake.exit(Some(vmm::RESET_EXIT_CODE)));
        wait_until(|| harness.fake.starts() == before + 1);
        first.join().unwrap();
        wait_until(|| status(&harness.socket).vm == VmState::Starting);
        let second = harness.guest_connects();
        let reply = client::stop(&harness.socket).unwrap();
        assert!(matches!(reply, Response::Ok { .. }));
        harness.handle.join().unwrap().unwrap();
        second.join().unwrap();
    }

    #[test]
    fn a_stray_connection_does_not_replace_the_guest() {
        use std::io::Read as _;

        let harness = start();
        let guest = harness.guest_connects();
        let mut stray =
            crate::supervisor::socket::connect(&harness.guest_socket, Duration::from_secs(5))
                .unwrap();
        // The supervisor refuses it before any handshake.
        let mut byte = [0u8; 1];
        assert!(matches!(stray.read(&mut byte), Ok(0) | Err(_)));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(status(&harness.socket).vm, VmState::Running);
        assert!(!guest.is_finished(), "the healthy channel was torn down");

        let reply = client::stop(&harness.socket).unwrap();
        assert!(matches!(reply, Response::Ok { .. }));
        harness.handle.join().unwrap().unwrap();
        guest.join().unwrap();
    }

    #[test]
    fn a_stray_connection_before_boot_does_not_lock_out_the_guest() {
        let harness = start();
        // A local probe that connects and never sends Hello must not hold
        // the slot the real guest needs.
        let _stray =
            crate::supervisor::socket::connect(&harness.guest_socket, Duration::from_secs(5))
                .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let guest = harness.guest_connects();
        assert_eq!(status(&harness.socket).vm, VmState::Running);

        let reply = client::stop(&harness.socket).unwrap();
        assert!(matches!(reply, Response::Ok { .. }));
        harness.handle.join().unwrap().unwrap();
        guest.join().unwrap();
    }

    fn snapshot_request() -> sluice_proto::rpc::SnapshotRequest {
        sluice_proto::rpc::SnapshotRequest::default()
    }

    fn snapshot(socket: &std::path::Path) -> Response {
        client::snapshot(socket, &snapshot_request()).unwrap()
    }

    fn report_with(repos: Vec<(&str, RepoSnapshotOutcome)>) -> SnapshotReport {
        SnapshotReport {
            label: "demo-3f9a1c".to_owned(),
            repos: repos
                .into_iter()
                .map(|(root, outcome)| RepoSnapshot {
                    root: root.to_owned(),
                    outcome,
                    notes: Vec::new(),
                })
                .collect(),
            notes: Vec::new(),
            gates: Vec::new(),
        }
    }

    fn stop_and_join(harness: Harness, guest: JoinHandle<()>) {
        let reply = client::stop(&harness.socket).unwrap();
        assert!(matches!(reply, Response::Ok { .. }));
        harness.handle.join().unwrap().unwrap();
        guest.join().unwrap();
    }

    #[test]
    fn a_snapshot_freezes_and_thaws_around_the_snapshot() {
        let harness = start();
        let guest = harness.guest_connects();
        let reply = snapshot(&harness.socket);
        let Response::Ok { message } = reply else {
            panic!("expected success, got {reply:?}");
        };
        assert!(message.contains("published abc1234"), "{message}");
        assert!(message.contains("freeze window"), "{message}");
        assert!(message.contains("refs/ext4kit/"), "{message}");

        let calls = harness.snapshotter.calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].before_publish);
        // One freeze and its matching thaw, under the same lease.
        assert_eq!(harness.freezes(), harness.thaws());
        assert_eq!(harness.freezes().len(), 1);
        stop_and_join(harness, guest);
    }

    #[test]
    fn a_lost_freeze_blocks_publication_and_still_thaws() {
        let snapshotter =
            Arc::new(crate::ext4kit::FakeSnapshotter::new().delaying(Duration::from_millis(800)));
        let harness = start_with(
            snapshotter,
            Settings {
                host_timeout: Duration::from_millis(300),
                guest_deadline: Duration::from_millis(2_000),
                retries: 0,
            },
        );
        let guest = harness.guest_connects();
        let reply = snapshot(&harness.socket);
        let Response::Error { message } = reply else {
            panic!("expected a refusal, got {reply:?}");
        };
        assert!(message.contains("failed"), "{message}");
        assert!(message.contains("before_publish"), "{message}");

        // The host timeout fired before the snapshot checked the hook, and
        // the guest was thawed exactly once.
        let calls = harness.snapshotter.calls();
        assert_eq!(calls.len(), 1);
        assert!(!calls[0].before_publish);
        assert_eq!(harness.freezes(), harness.thaws());
        assert_eq!(harness.freezes().len(), 1);
        stop_and_join(harness, guest);
    }

    #[test]
    fn a_concurrent_repository_is_retried_once() {
        let mut concurrent = crate::ext4kit::fake_snapshot_report();
        concurrent.repos[0].outcome = crate::ext4kit::RepoSnapshotOutcome::Concurrent;
        let snapshotter = Arc::new(crate::ext4kit::FakeSnapshotter::with_outcomes(vec![
            Ok(concurrent),
            Ok(crate::ext4kit::fake_snapshot_report()),
        ]));
        let harness = start_with(
            snapshotter.clone(),
            Settings {
                host_timeout: Duration::from_secs(2),
                guest_deadline: Duration::from_secs(3),
                retries: 1,
            },
        );
        let guest = harness.guest_connects();
        let Response::Ok { message } = snapshot(&harness.socket) else {
            panic!("the retry did not publish");
        };
        assert!(message.contains("published abc1234"), "{message}");
        assert!(message.contains("after 2 attempt"), "{message}");
        assert_eq!(snapshotter.calls().len(), 2);
        assert_eq!(harness.freezes().len(), 2);
        assert_eq!(harness.thaws().len(), 2);
        stop_and_join(harness, guest);
    }

    #[test]
    fn a_retryable_failure_is_not_retried_when_the_thaw_is_unconfirmed() {
        let snapshotter = Arc::new(crate::ext4kit::FakeSnapshotter::failing(
            crate::ext4kit::SnapshotFailureKind::FreezeLost,
        ));
        let harness = start_with(
            snapshotter.clone(),
            Settings {
                host_timeout: Duration::from_millis(100),
                guest_deadline: Duration::from_secs(1),
                retries: 1,
            },
        );
        let guest = harness.guest_connects_with(Thaw::Silence);
        let Response::Error { message } = snapshot(&harness.socket) else {
            panic!("expected a failure");
        };
        assert!(message.contains("did not confirm the thaw"), "{message}");
        assert!(message.contains("not retried"), "{message}");
        // One freeze, not two: a second would start while the guest is
        // still frozen under the first lease.
        assert_eq!(snapshotter.calls().len(), 1);
        assert_eq!(harness.freezes().len(), 1);
        assert_eq!(harness.thaws().len(), 1);
        stop_and_join(harness, guest);
    }

    #[test]
    fn a_thaw_failure_also_blocks_a_retry() {
        let snapshotter = Arc::new(crate::ext4kit::FakeSnapshotter::failing(
            crate::ext4kit::SnapshotFailureKind::FreezeLost,
        ));
        let harness = start_with(
            snapshotter.clone(),
            Settings {
                host_timeout: Duration::from_secs(2),
                guest_deadline: Duration::from_secs(3),
                retries: 1,
            },
        );
        let guest = harness.guest_connects_with(Thaw::Fail);
        let Response::Error { message } = snapshot(&harness.socket) else {
            panic!("expected a failure");
        };
        assert!(message.contains("the thaw ioctl failed"), "{message}");
        assert_eq!(snapshotter.calls().len(), 1);
        assert_eq!(harness.freezes().len(), 1);
        stop_and_join(harness, guest);
    }

    #[test]
    fn a_commit_published_by_a_retried_attempt_is_still_reported() {
        let partial = report_with(vec![
            ("/a", RepoSnapshotOutcome::Published("aaa".to_owned())),
            ("/b", RepoSnapshotOutcome::Concurrent),
        ]);
        let complete = report_with(vec![
            ("/a", RepoSnapshotOutcome::NoChanges),
            ("/b", RepoSnapshotOutcome::Published("bbb".to_owned())),
        ]);
        let snapshotter = Arc::new(crate::ext4kit::FakeSnapshotter::with_outcomes(vec![
            Ok(partial),
            Ok(complete),
        ]));
        let harness = start_with(
            snapshotter,
            Settings {
                host_timeout: Duration::from_secs(2),
                guest_deadline: Duration::from_secs(3),
                retries: 1,
            },
        );
        let guest = harness.guest_connects();
        let Response::Ok { message } = snapshot(&harness.socket) else {
            panic!("the retry did not publish");
        };
        assert!(message.contains("published aaa in /a"), "{message}");
        assert!(message.contains("published bbb in /b"), "{message}");
        assert!(message.contains("after 2 attempt"), "{message}");
        assert!(message.contains("cherry-pick aaa"), "{message}");
        stop_and_join(harness, guest);
    }

    #[test]
    fn a_failed_retry_still_reports_what_the_earlier_attempt_published() {
        let partial = report_with(vec![
            ("/a", RepoSnapshotOutcome::Published("aaa".to_owned())),
            ("/b", RepoSnapshotOutcome::Concurrent),
        ]);
        let snapshotter = Arc::new(crate::ext4kit::FakeSnapshotter::with_outcomes(vec![
            Ok(partial),
            Err(crate::ext4kit::SnapshotFailure::new(
                crate::ext4kit::SnapshotFailureKind::Other,
                "the second freeze never started",
            )),
        ]));
        let harness = start_with(
            snapshotter,
            Settings {
                host_timeout: Duration::from_secs(2),
                guest_deadline: Duration::from_secs(3),
                retries: 1,
            },
        );
        let guest = harness.guest_connects();
        let Response::Error { message } = snapshot(&harness.socket) else {
            panic!("expected the retry to fail");
        };
        assert!(
            message.contains("the second freeze never started"),
            "{message}"
        );
        assert!(message.contains("published aaa in /a"), "{message}");
        assert!(message.contains("cherry-pick aaa"), "{message}");
        stop_and_join(harness, guest);
    }

    #[test]
    fn a_journal_refusal_is_surfaced_without_a_retry() {
        let snapshotter = Arc::new(crate::ext4kit::FakeSnapshotter::failing(
            crate::ext4kit::SnapshotFailureKind::JournalNotEmpty,
        ));
        let harness = start_with(
            snapshotter.clone(),
            Settings {
                host_timeout: Duration::from_secs(2),
                guest_deadline: Duration::from_secs(3),
                retries: 1,
            },
        );
        let guest = harness.guest_connects();
        let reply = snapshot(&harness.socket);
        assert!(
            matches!(&reply, Response::Error { message } if message.contains("canned failure")),
            "{reply:?}"
        );
        // A non-retryable failure freezes once and thaws once.
        assert_eq!(snapshotter.calls().len(), 1);
        assert_eq!(harness.freezes().len(), 1);
        assert_eq!(harness.thaws().len(), 1);
        stop_and_join(harness, guest);
    }

    #[test]
    fn a_second_snapshot_is_refused_while_one_runs() {
        let harness = start_with(
            Arc::new(crate::ext4kit::FakeSnapshotter::new().delaying(Duration::from_millis(300))),
            Settings {
                host_timeout: Duration::from_secs(2),
                guest_deadline: Duration::from_secs(3),
                retries: 0,
            },
        );
        let guest = harness.guest_connects();
        let socket = harness.socket.clone();
        let first = std::thread::spawn(move || {
            client::snapshot(&socket, &sluice_proto::rpc::SnapshotRequest::default()).unwrap()
        });
        wait_until(|| !harness.freezes().is_empty());
        let second = snapshot(&harness.socket);
        assert!(
            matches!(&second, Response::Error { message } if message.contains("already running")),
            "{second:?}"
        );
        assert!(matches!(first.join().unwrap(), Response::Ok { .. }));
        stop_and_join(harness, guest);
    }

    #[test]
    fn a_snapshot_of_a_stopped_vm_is_refused() {
        let harness = start();
        let guest = harness.guest_connects();
        assert!(harness.fake.exit(Some(0)));
        wait_until(|| status(&harness.socket).vm == VmState::Stopped);
        let reply = snapshot(&harness.socket);
        assert!(
            matches!(&reply, Response::Error { message } if message.contains("start it before snapshotting")),
            "{reply:?}"
        );
        stop_and_join(harness, guest);
    }

    #[test]
    fn egress_lists_and_mutates_through_the_filter_api() {
        let harness = start_enforcing();
        let guest = harness.guest_connects();
        let egress =
            |request| client::call(&harness.socket, &request, Duration::from_secs(1)).unwrap();
        let list = egress(Request::EgressList);
        assert!(
            matches!(&list, Response::Ok { message } if message.contains("egress filtering: enforced")),
            "{list:?}"
        );

        let added = egress(Request::EgressAdd {
            domain: "Example.com".to_owned(),
        });
        assert!(
            matches!(&added, Response::Ok { message } if message.contains("allowed example.com")),
            "{added:?}"
        );
        assert_eq!(harness.egress.added(), ["example.com"]);

        let list = egress(Request::EgressList);
        assert!(
            matches!(&list, Response::Ok { message } if message.contains("enforced")
                && message.contains("runtime: example.com")),
            "{list:?}"
        );

        let refused = egress(Request::EgressAdd {
            domain: "*.example.com".to_owned(),
        });
        assert!(
            matches!(&refused, Response::Error { message } if message.contains("plain domains")),
            "{refused:?}"
        );
        assert_eq!(harness.egress.added().len(), 1);

        let removed = egress(Request::EgressRemove {
            domain: "example.com".to_owned(),
        });
        assert!(matches!(removed, Response::Ok { .. }), "{removed:?}");
        assert_eq!(harness.egress.removed(), ["example.com"]);

        stop_and_join(harness, guest);
    }

    #[test]
    fn runtime_egress_changes_are_refused_when_filtering_is_off() {
        let harness = start();
        let guest = harness.guest_connects();
        let egress =
            |request| client::call(&harness.socket, &request, Duration::from_secs(1)).unwrap();
        assert_eq!(
            egress(Request::EgressList),
            Response::ok("egress filtering is off")
        );

        // Adding a name to an unfiltered sandbox would either lock every
        // other name out or do nothing, depending on gvproxy; refuse it
        // and leave the decision to the agent's config.
        let added = egress(Request::EgressAdd {
            domain: "example.com".to_owned(),
        });
        assert!(
            matches!(&added, Response::Error { message } if message.contains("egress filtering is off")),
            "{added:?}"
        );
        let removed = egress(Request::EgressRemove {
            domain: "example.com".to_owned(),
        });
        assert!(
            matches!(&removed, Response::Error { message } if message.contains("egress filtering is off")),
            "{removed:?}"
        );
        assert_eq!(harness.egress.added(), Vec::<String>::new());
        assert_eq!(harness.egress.removed(), Vec::<String>::new());

        stop_and_join(harness, guest);
    }

    #[test]
    fn runtime_egress_changes_are_refused_after_the_vm_stops() {
        let harness = start_enforcing();
        let guest = harness.guest_connects();
        assert!(harness.fake.exit(Some(0)));
        wait_until(|| status(&harness.socket).vm == VmState::Stopped);

        let egress =
            |request| client::call(&harness.socket, &request, Duration::from_secs(1)).unwrap();
        let added = egress(Request::EgressAdd {
            domain: "example.com".to_owned(),
        });
        assert!(
            matches!(&added, Response::Error { message } if message.contains("is stopped")),
            "{added:?}"
        );
        let removed = egress(Request::EgressRemove {
            domain: "example.com".to_owned(),
        });
        assert!(
            matches!(&removed, Response::Error { message } if message.contains("is stopped")),
            "{removed:?}"
        );
        assert_eq!(harness.egress.added(), Vec::<String>::new());
        assert_eq!(harness.egress.removed(), Vec::<String>::new());
        // Listing stays read-only and still answers while gvproxy is up.
        assert!(matches!(egress(Request::EgressList), Response::Ok { .. }));

        stop_and_join(harness, guest);
    }

    #[test]
    fn the_allowlist_rendering_separates_runtime_from_config() {
        let list = crate::gvproxy_api::Allowlist {
            domains: vec![crate::gvproxy_api::AllowEntry {
                domain: "api.anthropic.com".to_owned(),
            }],
            config_patterns: vec![r"^api\.anthropic\.com$".to_owned()],
            enforced: true,
        };
        let text = render_allowlist(&list);
        assert!(text.contains("egress filtering: enforced"), "{text}");
        assert!(text.contains("runtime: api.anthropic.com"), "{text}");
        assert!(text.contains(r"config:  ^api\.anthropic\.com$"), "{text}");

        let empty = crate::gvproxy_api::Allowlist {
            domains: Vec::new(),
            config_patterns: Vec::new(),
            enforced: true,
        };
        let text = render_allowlist(&empty);
        assert!(text.contains("runtime: (none)"), "{text}");
        assert!(text.contains("config:  (none)"), "{text}");
    }
}
