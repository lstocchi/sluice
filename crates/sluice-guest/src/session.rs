//! The run-mode session: handshake, event loop, freeze handling and the
//! always-unfreeze shutdown path.
//!
//! One reader thread forwards host messages and agent exits into a single
//! event channel, so the main loop never blocks on the agent while the
//! host asks for a freeze. The watchdog is independent of both, which is
//! what makes a stalled host survivable.

use anyhow::{Context as _, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use sluice_proto::{AgentState, GuestMode, Message, VmState, WORK_MOUNT_POINT};

use crate::channel::{Connection, Sender as ChannelSender, VsockStream, WelcomeInfo, handshake};
use crate::cmdline::GuestConfig;
use crate::{agent, children, credentials, freeze, init, mount, network, paths, sync};

enum Event {
    Host(Message),
    /// A child was reaped; `pid` tells the agent's exit from an orphan's.
    ChildExited {
        pid: u32,
        code: Option<i32>,
    },
    Closed,
    ReadError(String),
}

/// How long the agent gets to leave on SIGTERM before everything left in
/// the guest is killed.
const AGENT_GRACE: Duration = Duration::from_secs(2);
/// How long the shutdown waits for the killed processes to be reaped.
const REAP_TIMEOUT: Duration = Duration::from_secs(1);
/// How long the reaper sleeps when PID 1 temporarily has no children.
const REAP_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// How long the exit report waits for the terminal's reader to reach EOF.
const LOG_DRAIN_GRACE: Duration = Duration::from_millis(250);
/// Where a sync bundle is spooled. It is outside `/work`, so the bundle is
/// never part of the tracked tree, and the root filesystem is writable.
const SYNC_TEMP_DIR: &str = "/tmp";

/// The agent's process and its last reported state. The pid is only set
/// while the process exists; the state outlives it, so a `Status` query
/// after an exit still reports `Exited` rather than `NotStarted`.
#[derive(Default)]
struct AgentTracker {
    pid: Option<u32>,
    state: AgentState,
    logs: Option<agent::Logs>,
}

impl AgentTracker {
    fn running(&mut self, pid: u32, logs: agent::Logs) {
        self.pid = Some(pid);
        self.state = AgentState::Running;
        self.logs = Some(logs);
    }

    fn take_logs(&mut self) -> Option<agent::Logs> {
        self.logs.take()
    }

    fn exited(&mut self, code: Option<i32>) {
        self.pid = None;
        self.state = AgentState::Exited { code };
    }

    fn pid(&self) -> Option<u32> {
        self.pid
    }

    fn state(&self) -> AgentState {
        self.state
    }

    /// Forwards typed bytes to the agent's terminal. Ignored once the agent
    /// has exited, when there is no terminal left to write to.
    fn write_input(&self, data: &[u8]) -> std::io::Result<()> {
        match &self.logs {
            Some(logs) => logs.write(data),
            None => Ok(()),
        }
    }

    /// Applies a new terminal size, which also wakes a TUI with `SIGWINCH`.
    fn resize(&self, cols: u16, rows: u16) -> std::io::Result<()> {
        match &self.logs {
            Some(logs) => logs.resize(cols, rows),
            None => Ok(()),
        }
    }
}

/// Boots the guest and runs until the supervisor powers it off.
pub fn run() -> Result<()> {
    // As PID 1 nothing has mounted /proc yet, so mount the pseudo-filesystems
    // before reading the kernel command line from /proc/cmdline.
    init::early_init()?;
    let cmdline = fs::read_to_string("/proc/cmdline").context("cannot read /proc/cmdline")?;
    let config = GuestConfig::parse(&cmdline)?;

    let mut work = mount::mount_work(&config)?;
    if config.mode == GuestMode::Recover {
        eprintln!("sluice-guest: recover boot; the kernel replayed the journal on mount");
        work.unmount()?;
        init::power_off();
    }

    // The recover boot attaches no network device, so this runs only for a
    // real boot, before the agent is started.
    network::configure().context("cannot configure the guest network")?;

    let transport = VsockStream::connect(config.vsock_port).with_context(|| {
        format!(
            "cannot connect to the supervisor on vsock port {}",
            config.vsock_port
        )
    })?;
    let mut connection = Connection::new(transport)?;
    let welcome = handshake(&mut connection, &config.sandbox, GuestMode::Run)?;
    paths::validate_boot_paths(&welcome.workdirs, &welcome.agent.cwd)?;
    for path in &welcome.credential_paths {
        credentials::validate_guest_path(path)?;
    }

    let (sender, mut reader) = connection.split();
    let (event_tx, event_rx) = mpsc::channel();
    let reader_tx = event_tx.clone();
    thread::spawn(move || {
        loop {
            match reader.recv() {
                Ok(Some(message)) => {
                    if reader_tx.send(Event::Host(message)).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = reader_tx.send(Event::Closed);
                    break;
                }
                Err(error) => {
                    let _ = reader_tx.send(Event::ReadError(format!("{error:#}")));
                    break;
                }
            }
        }
    });
    let reaper_tx = event_tx.clone();
    thread::spawn(move || reap_children(&reaper_tx));

    let freezer: Arc<dyn freeze::WorkFreezer> = Arc::new(
        freeze::LinuxFreezer::open(WORK_MOUNT_POINT)
            .with_context(|| format!("cannot open {WORK_MOUNT_POINT} for freeze ioctls"))?,
    );
    let book = Arc::new(Mutex::new(freeze::LeaseBook::new()));
    let notify_sender = sender.clone();
    let notify: freeze::Notify = Arc::new(move |message| {
        let _ = notify_sender.send(&message);
    });
    let watchdog = freeze::Watchdog::start(
        book.clone(),
        freezer.clone(),
        Duration::from_millis(100),
        notify,
    );

    let mut agents = AgentTracker::default();
    let mut sync = sync::SyncHandler::new(
        config.sandbox.clone(),
        PathBuf::from(SYNC_TEMP_DIR),
        welcome.workdirs.clone(),
    );
    let outcome = event_loop(
        &event_rx,
        &sender,
        &book,
        freezer.as_ref(),
        &welcome,
        &mut agents,
        &mut sync,
    );

    // Every exit path thaws before unmounting or powering off (D9): a
    // stuck freeze would otherwise hang the next mount.
    watchdog.stop();
    thaw_before_exit(&book, freezer.as_ref(), &sender);
    shutdown_agent(&agents, &event_rx);
    // The freezer holds an open descriptor on /work for the freeze ioctls.
    // umount(2) reports EBUSY while any descriptor on the mount is open,
    // including this one, and nothing below needs it.
    drop(freezer);
    mount::sync();
    if let Err(error) = work.unmount() {
        eprintln!("sluice-guest: {error:#}");
    }
    if let Err(error) = outcome {
        eprintln!("sluice-guest: session ended with an error: {error:#}");
    }
    init::power_off();
}

/// Reaps every child as it exits. As PID 1, orphaned grandchildren are
/// reparented to this process; reaping them keeps zombies from piling up.
/// The event loop recognizes the agent's pid among the reports.
#[allow(unsafe_code)] // one waitpid(2) call, with its safety argument below
fn reap_children(events: &Sender<Event>) {
    /// Tells `children` the reaper is gone on every way out of the loop.
    struct Stopped;
    impl Drop for Stopped {
        fn drop(&mut self) {
            children::reaper_stopped();
        }
    }
    children::reaper_started();
    let _stopped = Stopped;
    loop {
        let mut status = 0;
        // SAFETY: waitpid(2) writes only to `status` and reads nothing else;
        // a pid of -1 waits for any child.
        let pid = unsafe { libc::waitpid(-1, &raw mut status, 0) };
        if pid < 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => continue,
                // As PID 1 this thread outlives every childless interval
                // (before the agent starts, and between restarts): waitpid
                // returns ECHILD while there is nothing to reap, which is
                // not a reason to stop reaping for the rest of the session.
                Some(libc::ECHILD) => {
                    thread::sleep(REAP_POLL_INTERVAL);
                    continue;
                }
                _ => return,
            }
        }
        let Ok(pid) = u32::try_from(pid) else {
            continue;
        };
        // A child run through `children::output` (the sync's git) is
        // waited on there, not by the event loop.
        if children::deliver(pid, status) {
            continue;
        }
        // Report a signal death with the shell convention (128 + signal:
        // 137 for SIGKILL, which is how an OOM kill inside the VM shows
        // up) instead of a bare `exited`. A stopped/continued status cannot
        // be returned without WUNTRACED/WCONTINUED, so ignore it rather
        // than misreport it as an exit.
        let code = if libc::WIFEXITED(status) {
            Some(libc::WEXITSTATUS(status))
        } else if libc::WIFSIGNALED(status) {
            Some(128 + libc::WTERMSIG(status))
        } else {
            continue;
        };
        if events.send(Event::ChildExited { pid, code }).is_err() {
            return;
        }
    }
}

fn event_loop(
    events: &Receiver<Event>,
    sender: &ChannelSender<VsockStream>,
    book: &Mutex<freeze::LeaseBook>,
    freezer: &dyn freeze::WorkFreezer,
    welcome: &WelcomeInfo,
    agents: &mut AgentTracker,
    sync: &mut sync::SyncHandler,
) -> Result<()> {
    loop {
        let event = events
            .recv()
            .context("the guest event loop ended unexpectedly")?;
        match event {
            Event::Host(message) => match message {
                Message::Freeze { lease, deadline_ms } => {
                    handle_freeze(book, freezer, lease, deadline_ms, sender)?;
                }
                Message::Thaw { lease } => {
                    handle_thaw(book, freezer, lease, sender)?;
                }
                Message::Credential { path, contents } => {
                    credentials::write_credential(
                        Path::new(credentials::TMPFS_ROOT),
                        &path,
                        &contents,
                    )?;
                    sender.send(&Message::CredentialStored { path })?;
                }
                Message::StartAgent => {
                    if agents.pid().is_some() {
                        sender.send(&Message::Error {
                            message: "agent is already running".to_owned(),
                        })?;
                        continue;
                    }
                    let log_sender = sender.clone();
                    let (pid, logs) = agent::start(&welcome.agent, move |data| {
                        let _ = log_sender.send(&Message::Console { data });
                    })?;
                    agents.running(pid, logs);
                    sender.send(&Message::AgentStarted { pid })?;
                }
                Message::AgentInput { data } => {
                    // Input races the agent's exit and can outrun a busy
                    // agent; a dropped keystroke is not worth a protocol
                    // error frame, so keep the complaint in the guest log.
                    if let Err(error) = agents.write_input(&data) {
                        eprintln!("sluice-guest: dropped agent input: {error}");
                    }
                }
                Message::AgentResize { cols, rows } => {
                    if let Err(error) = agents.resize(cols, rows) {
                        eprintln!("sluice-guest: cannot resize the agent terminal: {error}");
                    }
                }
                Message::PowerOff => return Ok(()),
                message @ (Message::SyncBegin { .. }
                | Message::SyncChunk { .. }
                | Message::SyncEnd { .. }) => handle_sync(sync, message, sender)?,
                Message::Status { .. } => {
                    sender.send(&Message::Status {
                        vm: VmState::Running,
                        agent: agents.state(),
                    })?;
                }
                other => {
                    sender.send(&Message::Error {
                        message: format!("unexpected message from the supervisor: {other:?}"),
                    })?;
                }
            },
            Event::ChildExited { pid, code } => {
                if agents.pid() == Some(pid) {
                    // The agent is waitable as soon as it exits, but the
                    // reader may still be draining the terminal. Let it
                    // finish so every `Console` frame precedes
                    // `AgentExited`.
                    if let Some(mut logs) = agents.take_logs() {
                        logs.drain(LOG_DRAIN_GRACE);
                    }
                    agents.exited(code);
                    sender.send(&Message::AgentExited { code })?;
                }
                // Any other pid is an orphan reparented to PID 1; reaping it
                // is all that was required.
            }
            Event::Closed => {
                eprintln!("sluice-guest: supervisor closed the channel");
                return Ok(());
            }
            Event::ReadError(error) => bail!("channel error: {error}"),
        }
    }
}

/// Handles one sync frame. Every refusal is answered with `SyncFailed`;
/// a complete bundle is applied on a worker thread, so git never stalls the
/// channel reader (console output, freezes).
fn handle_sync(
    sync: &mut sync::SyncHandler,
    message: Message,
    sender: &ChannelSender<VsockStream>,
) -> Result<()> {
    let (id, accepted) = match message {
        Message::SyncBegin {
            id,
            workdir,
            sync_ref,
            head,
            wip,
            bundle_len,
        } => (
            id,
            sync.begin(id, &workdir, &sync_ref, head.as_deref(), &wip, bundle_len),
        ),
        Message::SyncChunk { id, data } => (id, sync.chunk(id, &data)),
        Message::SyncEnd { id } => (
            id,
            sync.end(id).map(|mut job| {
                let sender = sender.clone();
                thread::spawn(move || {
                    let id = job.id();
                    let reply = match job.run() {
                        sync::Outcome::Done => Message::SyncDone { id },
                        sync::Outcome::Failed(failure) => Message::SyncFailed {
                            id,
                            kind: failure.kind,
                            error: failure.message,
                        },
                    };
                    // Release the job (its "sync in progress" flag and
                    // bundle file) before replying: the host answers a
                    // reply with the next `SyncBegin` (a retry or the next
                    // repository), which must not find this job still
                    // active.
                    drop(job);
                    let _ = sender.send(&reply);
                });
            }),
        ),
        // The only caller passes sync frames; anything else is ignored
        // rather than panicking PID 1.
        _ => return Ok(()),
    };
    if let Err(failure) = accepted {
        sender.send(&Message::SyncFailed {
            id,
            kind: failure.kind,
            error: failure.message,
        })?;
    }
    Ok(())
}

fn handle_freeze(
    book: &Mutex<freeze::LeaseBook>,
    freezer: &dyn freeze::WorkFreezer,
    lease: u64,
    deadline_ms: u64,
    sender: &ChannelSender<VsockStream>,
) -> Result<()> {
    // The book lock is held across FIFREEZE, matching the watchdog's
    // expired+thaw pair under the same lock: a new lease can neither begin
    // while an old one is being thawed nor report frozen before its own
    // ioctl has run.
    let result = {
        let mut book = book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match book.begin(lease, Duration::from_millis(deadline_ms), Instant::now()) {
            Err(active) => Err(format!("already frozen under lease {}", active.0)),
            Ok(()) => match freezer.freeze() {
                Ok(()) => Ok(()),
                Err(error) => {
                    book.cancel(lease);
                    Err(error.to_string())
                }
            },
        }
    };
    match result {
        Ok(()) => sender.send(&Message::Frozen { lease })?,
        Err(error) => sender.send(&Message::FreezeFailed { lease, error })?,
    }
    Ok(())
}

fn handle_thaw(
    book: &Mutex<freeze::LeaseBook>,
    freezer: &dyn freeze::WorkFreezer,
    lease: u64,
    sender: &ChannelSender<VsockStream>,
) -> Result<()> {
    // As in `handle_freeze`, the book transition and FITHAW happen under the
    // same lock the watchdog uses, so a thaw cannot interleave with a new
    // freeze.
    let reply = {
        let mut book = book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match book.end(lease, Instant::now()) {
            freeze::ThawOutcome::Thawed => match freezer.thaw() {
                Ok(()) => Message::Thawed { lease },
                Err(error) => Message::ThawFailed {
                    lease,
                    error: error.to_string(),
                },
            },
            // The watchdog already thawed this lease; answering Thawed keeps
            // a late host thaw idempotent.
            freeze::ThawOutcome::AlreadyThawed => Message::Thawed { lease },
            freeze::ThawOutcome::UnknownLease => Message::ThawFailed {
                lease,
                error: "unknown or inactive lease".to_owned(),
            },
        }
    };
    sender.send(&reply)?;
    Ok(())
}

/// Stops the agent tree before the work disk is unmounted. The process
/// group gets SIGTERM, so shells and language servers the agent spawned
/// stop with it. As PID 1 we then kill whatever is left and reap the
/// children reparented to us: any process still holding a file under
/// `/work` would block the unmount.
fn shutdown_agent(agents: &AgentTracker, events: &Receiver<Event>) {
    if let Some(pid) = agents.pid() {
        agent::terminate(pid);
        wait_for_agent_exit(events, pid, AGENT_GRACE);
    }
    // Only PID 1 may address every process; elsewhere this would signal
    // unrelated processes on the host.
    if std::process::id() == 1 {
        agent::kill_all();
        agent::reap_until_gone(REAP_TIMEOUT);
    }
}

/// Waits for the agent's own exit event, up to `timeout`, instead of
/// sleeping for the whole grace period.
fn wait_for_agent_exit(events: &Receiver<Event>, pid: u32, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        match events.recv_timeout(remaining) {
            Ok(Event::ChildExited { pid: exited, .. }) if exited == pid => return,
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn thaw_before_exit(
    book: &Mutex<freeze::LeaseBook>,
    freezer: &dyn freeze::WorkFreezer,
    sender: &ChannelSender<VsockStream>,
) {
    // As in `handle_freeze` and `handle_thaw`, the book transition and
    // FITHAW happen under the lock the watchdog takes, so a thaw cannot
    // interleave with a new freeze.
    let failure = {
        let mut book = book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if book.is_frozen() {
            match book.active_lease() {
                Some(lease) => {
                    let _ = book.end(lease, Instant::now());
                    freezer.thaw().err().map(|error| (lease, error))
                }
                None => None,
            }
        } else {
            None
        }
    };
    if let Some((lease, error)) = failure {
        let _ = sender.send(&Message::ThawFailed {
            lease,
            error: format!("thaw during shutdown failed: {error}"),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_query_remembers_an_exit() {
        let mut agents = AgentTracker::default();
        assert_eq!(agents.state(), AgentState::NotStarted);
        agents.running(7, agent::Logs::empty());
        assert_eq!(agents.pid(), Some(7));
        assert_eq!(agents.state(), AgentState::Running);
        agents.exited(Some(3));
        assert_eq!(agents.pid(), None);
        assert_eq!(agents.state(), AgentState::Exited { code: Some(3) });
    }

    #[test]
    fn an_agent_can_be_restarted_after_it_exits() {
        let mut agents = AgentTracker::default();
        agents.running(1, agent::Logs::empty());
        agents.exited(None);
        agents.running(2, agent::Logs::empty());
        assert_eq!(agents.pid(), Some(2));
        assert_eq!(agents.state(), AgentState::Running);
    }
}
