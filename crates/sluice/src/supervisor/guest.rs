//! The supervisor's half of the guest channel.
//!
//! The guest connects out over vsock; libkrun maps that connection to the
//! unix socket the supervisor listens on. Each accepted connection is
//! handed to a thread that runs the versioned handshake, sends the boot
//! configuration and credentials, starts the agent, and then forwards
//! guest events to the supervisor while a writer thread carries requests
//! the other way.
//!
//! Connections are numbered: a reboot replaces the guest, and a late event
//! from the old connection must not touch the new one's state.

use anyhow::{Context as _, Result, bail};
use sluice_proto::{
    AgentSpec, GuestMode, LogStream, Message, PROTOCOL_VERSION, read_frame, write_frame,
};
use std::io::BufReader;
use std::sync::mpsc::{Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::config::AgentConfig;
use crate::secrets::SecretStore;
use crate::state::Sandbox;

use super::socket::UnixStream;

/// How long the guest has to send `Hello` once connected.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A credential file to place on the guest tmpfs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestCredential {
    pub path: String,
    pub contents: Vec<u8>,
}

/// What the supervisor sends the guest at boot. Prepared once per
/// supervisor so a reboot can hand the same configuration to the new
/// guest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestSetup {
    /// The sandbox label the guest echoes in `Hello`.
    pub label: String,
    pub agent: AgentSpec,
    pub workdirs: Vec<String>,
    pub credentials: Vec<GuestCredential>,
}

impl GuestSetup {
    /// Collects the agent command, mapped targets, environment values and
    /// credential files. Secret values are read here, not at handshake
    /// time, so a missing secret fails `start` instead of leaving a booted
    /// VM without its credentials.
    pub fn prepare(
        sandbox: &Sandbox,
        agent: &AgentConfig,
        secrets: &dyn SecretStore,
    ) -> Result<Self> {
        if agent.command.is_empty() || agent.command[0].is_empty() {
            bail!("agents.{} has an empty command", sandbox.agent);
        }
        let Some(folder) = sandbox.folders.first() else {
            bail!("sandbox '{}' maps no folders", sandbox.name);
        };
        let mut env = Vec::with_capacity(sandbox.secrets.env.len());
        for secret in &sandbox.secrets.env {
            let value = secrets.get(&secret.store_key)?.with_context(|| {
                format!(
                    "the value of {} is missing from the secret store; \
                     set it again with `sluice new`",
                    secret.key
                )
            })?;
            let value = String::from_utf8(value)
                .with_context(|| format!("the value of {} is not valid UTF-8", secret.key))?;
            env.push((secret.key.clone(), value));
        }
        let mut credentials = Vec::with_capacity(sandbox.secrets.credentials.len());
        for credential in &sandbox.secrets.credentials {
            let contents = std::fs::read(&credential.host).with_context(|| {
                format!(
                    "cannot read the credential file {}; log in on the host first",
                    credential.host
                )
            })?;
            credentials.push(GuestCredential {
                path: credential.guest.clone(),
                contents,
            });
        }
        Ok(Self {
            label: sandbox.label.clone(),
            agent: AgentSpec {
                command: agent.command.clone(),
                cwd: folder.target.clone(),
                env,
            },
            workdirs: sandbox
                .folders
                .iter()
                .map(|folder| folder.target.clone())
                .collect(),
            credentials,
        })
    }

    /// The literal values injected into the guest, for the per-snapshot
    /// secret scan. Values never leave this process; only their labels
    /// appear in a warning.
    ///
    /// Every agent env entry comes from the sandbox's secret store, so all
    /// of them are secrets. Credential files are scanned both verbatim and
    /// without trailing line endings: an agent that reads a single-line
    /// file with `$(cat ...)` sees the trimmed form, which would otherwise
    /// slip past the scan.
    #[must_use]
    pub fn secret_values(&self) -> Vec<crate::secret_scan::SecretValue> {
        let mut values: Vec<crate::secret_scan::SecretValue> = self
            .agent
            .env
            .iter()
            .map(|(key, value)| {
                crate::secret_scan::SecretValue::new(key.clone(), value.as_bytes().to_vec())
            })
            .collect();
        for credential in &self.credentials {
            push_credential_values(&mut values, &credential.path, &credential.contents);
        }
        values
    }
}

/// The injected values that can still be resolved when no guest is
/// running, for `rm`'s final snapshot.
///
/// Unlike [`GuestSetup::prepare`], a missing store value or an unreadable
/// credential file is a warning rather than a failure: removing a sandbox
/// must not depend on a credential the user already deleted. Every value
/// that could be read is still scanned.
#[must_use]
pub fn stored_secret_values(
    sandbox: &Sandbox,
    secrets: &dyn SecretStore,
) -> (Vec<crate::secret_scan::SecretValue>, Vec<String>) {
    let mut values = Vec::new();
    let mut warnings = Vec::new();
    for secret in &sandbox.secrets.env {
        match secrets.get(&secret.store_key) {
            Ok(Some(value)) => {
                values.push(crate::secret_scan::SecretValue::new(
                    secret.key.clone(),
                    value,
                ));
            }
            Ok(None) => warnings.push(format!(
                "the value of {} is missing from the secret store; it was not scanned",
                secret.key
            )),
            Err(error) => warnings.push(format!(
                "cannot read the value of {} from the secret store; it was not scanned: {error:#}",
                secret.key
            )),
        }
    }
    for credential in &sandbox.secrets.credentials {
        match std::fs::read(&credential.host) {
            Ok(contents) => {
                push_credential_values(&mut values, &credential.guest, &contents);
            }
            Err(error) => warnings.push(format!(
                "cannot read the credential file {}; it was not scanned: {error}",
                credential.host
            )),
        }
    }
    (values, warnings)
}

/// Adds a credential file's contents, verbatim and with trailing line
/// endings trimmed, to a scan list.
fn push_credential_values(
    values: &mut Vec<crate::secret_scan::SecretValue>,
    label: &str,
    contents: &[u8],
) {
    values.push(crate::secret_scan::SecretValue::new(
        label.to_owned(),
        contents.to_vec(),
    ));
    let trimmed = trim_line_end(contents);
    if trimmed.len() < contents.len() && !trimmed.is_empty() {
        values.push(crate::secret_scan::SecretValue::new(
            label.to_owned(),
            trimmed.to_vec(),
        ));
    }
}

/// `bytes` without its trailing `\r`/`\n` run, which is what a shell's
/// command substitution keeps.
fn trim_line_end(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    &bytes[..end]
}

/// Something the guest told the supervisor, tagged with the connection it
/// arrived on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuestEvent {
    /// The handshake finished and the agent was told to start.
    Ready {
        connection: u64,
    },
    AgentStarted {
        connection: u64,
        pid: u32,
    },
    AgentExited {
        connection: u64,
        code: Option<i32>,
    },
    Log {
        connection: u64,
        stream: LogStream,
        data: Vec<u8>,
    },
    /// Bytes read from the agent's pseudo-terminal.
    Console {
        connection: u64,
        data: Vec<u8>,
    },
    /// The guest froze `/work` under `lease`.
    Frozen {
        connection: u64,
        lease: u64,
    },
    /// The guest refused the freeze, or its ioctl failed.
    FreezeFailed {
        connection: u64,
        lease: u64,
        error: String,
    },
    /// The guest thawed `/work` under `lease` (its own watchdog included).
    Thawed {
        connection: u64,
        lease: u64,
    },
    /// The guest could not thaw; the supervisor raises its alarm.
    ThawFailed {
        connection: u64,
        lease: u64,
        error: String,
    },
    /// The guest applied a sync.
    SyncDone {
        connection: u64,
        id: u64,
    },
    /// The guest could not apply a sync. `error` is untrusted text.
    SyncFailed {
        connection: u64,
        id: u64,
        kind: sluice_proto::SyncFailureKind,
        error: String,
    },
    /// A protocol or peer error worth logging but not a channel end.
    Warning {
        connection: u64,
        message: String,
    },
    /// The channel closed; no more events arrive for this connection.
    Closed {
        connection: u64,
    },
}

/// The supervisor's end of one live connection.
pub struct GuestLink {
    connection: u64,
    outbox: Sender<Message>,
    backlog: Arc<SyncBacklog>,
    /// A duplicate of the connection used to tear it down on drop, so the
    /// reader thread of a connection the supervisor abandoned does not
    /// stay blocked forever.
    closer: Option<UnixStream>,
}

impl Drop for GuestLink {
    fn drop(&mut self) {
        if let Some(stream) = &self.closer {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl GuestLink {
    /// The connection number, so late events can be recognized.
    #[must_use]
    pub fn connection(&self) -> u64 {
        self.connection
    }

    /// Asks the guest to stop the agent, unmount `/work` and power off.
    /// Returns false when the channel is already closed.
    pub fn power_off(&self) -> bool {
        self.outbox.send(Message::PowerOff).is_ok()
    }

    /// A cloneable handle for the snapshot driver: it sends freeze and thaw
    /// requests without holding the connection's reader.
    #[must_use]
    pub fn control(&self) -> GuestControl {
        GuestControl {
            outbox: self.outbox.clone(),
            backlog: Arc::clone(&self.backlog),
        }
    }
}

/// Sends freeze and thaw requests to one guest connection.
#[derive(Clone, Debug)]
pub struct GuestControl {
    outbox: Sender<Message>,
    backlog: Arc<SyncBacklog>,
}

/// How many [`Message::SyncChunk`] frames are queued for the writer and
/// not yet written to the socket.
///
/// The outbox is unbounded because the event loop must never block on it
/// (a thaw or a keystroke has to go out at once). A sync driver, which can
/// block, uses this count to keep only a few chunks queued, so a large
/// bundle neither sits in supervisor memory nor delays the frames queued
/// behind it, and so the driver knows when the last chunk has actually
/// left.
#[derive(Debug, Default)]
pub struct SyncBacklog {
    state: Mutex<BacklogState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct BacklogState {
    queued: usize,
    /// The writer is gone; nothing queued will ever be written.
    closed: bool,
}

/// What [`GuestControl::wait_sync_backlog`] saw.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BacklogWait {
    /// At most the requested number of chunks are still queued.
    Ready,
    /// The connection's writer stopped; queued chunks are lost.
    Closed,
    /// The wait timed out with more chunks still queued.
    Pending,
}

impl SyncBacklog {
    fn update(&self, change: impl FnOnce(&mut BacklogState)) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        change(&mut state);
        drop(state);
        self.changed.notify_all();
    }

    fn push(&self) {
        self.update(|state| state.queued += 1);
    }

    fn written(&self) {
        self.update(|state| state.queued = state.queued.saturating_sub(1));
    }

    fn close(&self) {
        self.update(|state| state.closed = true);
    }

    fn wait(&self, at_most: usize, timeout: Duration) -> BacklogWait {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (state, _) = self
            .changed
            .wait_timeout_while(state, timeout, |state| {
                !state.closed && state.queued > at_most
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            BacklogWait::Closed
        } else if state.queued <= at_most {
            BacklogWait::Ready
        } else {
            BacklogWait::Pending
        }
    }
}

/// The writer's end of the outbox. Dropping it, on whatever path the
/// connection ends, marks the sync backlog closed so a driver waiting for
/// chunks to drain stops waiting.
struct Outbox {
    requests: Receiver<Message>,
    backlog: Arc<SyncBacklog>,
}

impl Drop for Outbox {
    fn drop(&mut self) {
        self.backlog.close();
    }
}

impl GuestControl {
    /// Asks the guest to freeze `/work`. `deadline_ms` is relative to the
    /// guest's receipt.
    pub fn freeze(&self, lease: u64, deadline_ms: u64) -> bool {
        self.outbox
            .send(Message::Freeze { lease, deadline_ms })
            .is_ok()
    }

    /// Asks the guest to thaw `/work`.
    pub fn thaw(&self, lease: u64) -> bool {
        self.outbox.send(Message::Thaw { lease }).is_ok()
    }

    /// Feeds typed bytes to the agent's terminal. Returns false when the
    /// channel is closed.
    pub fn input(&self, data: Vec<u8>) -> bool {
        self.outbox.send(Message::AgentInput { data }).is_ok()
    }

    /// Resizes the agent's terminal. Returns false when the channel is
    /// closed.
    pub fn resize(&self, cols: u16, rows: u16) -> bool {
        self.outbox
            .send(Message::AgentResize { cols, rows })
            .is_ok()
    }

    /// Starts a sync. Returns false when the channel is closed.
    pub fn sync_begin(
        &self,
        id: u64,
        workdir: String,
        sync_ref: String,
        head: Option<String>,
        wip: String,
        bundle_len: u64,
    ) -> bool {
        self.outbox
            .send(Message::SyncBegin {
                id,
                workdir,
                sync_ref,
                head,
                wip,
                bundle_len,
            })
            .is_ok()
    }

    /// Sends one bundle chunk. Returns false when the channel is closed.
    pub fn sync_chunk(&self, id: u64, data: Vec<u8>) -> bool {
        self.backlog.push();
        if self.outbox.send(Message::SyncChunk { id, data }).is_ok() {
            true
        } else {
            self.backlog.close();
            false
        }
    }

    /// A control with no connection behind it, for unit tests: the
    /// returned receiver sees every queued message, and nothing ever
    /// writes the chunks, so the backlog only grows.
    #[cfg(test)]
    #[must_use]
    pub fn detached() -> (Self, Receiver<Message>) {
        let (outbox, requests) = std::sync::mpsc::channel();
        (
            Self {
                outbox,
                backlog: Arc::new(SyncBacklog::default()),
            },
            requests,
        )
    }

    /// Waits up to `timeout` until at most `at_most` sync chunks are still
    /// queued for the writer. `at_most == 0` means every chunk sent so far
    /// has been written to the socket.
    pub fn wait_sync_backlog(&self, at_most: usize, timeout: Duration) -> BacklogWait {
        self.backlog.wait(at_most, timeout)
    }

    /// Finishes a sync's bundle. Returns false when the channel is closed.
    pub fn sync_end(&self, id: u64) -> bool {
        self.outbox.send(Message::SyncEnd { id }).is_ok()
    }
}

/// Serves one accepted connection on a background thread.
#[must_use]
pub fn serve(
    connection: u64,
    stream: UnixStream,
    setup: Arc<GuestSetup>,
    events: SyncSender<GuestEvent>,
) -> GuestLink {
    let (outbox, requests) = std::sync::mpsc::channel();
    let backlog = Arc::new(SyncBacklog::default());
    let writer_end = Outbox {
        requests,
        backlog: Arc::clone(&backlog),
    };
    let closer = stream.try_clone().ok();
    std::thread::spawn(move || run(connection, stream, &setup, &events, writer_end));
    GuestLink {
        connection,
        outbox,
        backlog,
        closer,
    }
}

/// The connection's whole life: handshake, start the agent, then forward
/// messages until either side closes.
fn run(
    connection: u64,
    stream: UnixStream,
    setup: &GuestSetup,
    events: &SyncSender<GuestEvent>,
    requests: Outbox,
) {
    // Accepted sockets inherit the listener's non-blocking mode on Windows
    // and BSDs (not on Linux); the connection threads use blocking calls
    // with deadlines.
    if let Err(error) = stream.set_nonblocking(false) {
        let _ = events.send(GuestEvent::Warning {
            connection,
            message: format!("cannot make the guest channel blocking: {error}"),
        });
        let _ = events.send(GuestEvent::Closed { connection });
        return;
    }
    let writer = match stream.try_clone() {
        Ok(writer) => writer,
        Err(error) => {
            let _ = events.send(GuestEvent::Warning {
                connection,
                message: format!("cannot duplicate the guest channel: {error}"),
            });
            let _ = events.send(GuestEvent::Closed { connection });
            return;
        }
    };
    // One buffered reader for the whole connection: a second `BufReader`
    // after the handshake would lose whatever the first one read ahead.
    let mut reader = BufReader::new(stream);
    if let Err(error) = connect_and_handshake(&mut reader, &writer, setup) {
        let _ = events.send(GuestEvent::Warning {
            connection,
            message: format!("{error:#}"),
        });
        let _ = events.send(GuestEvent::Closed { connection });
        return;
    }
    // A failed `Ready` means the supervisor is shutting down and dropped
    // its receiver. Keep going anyway: the connection must stay readable
    // through the shutdown so a guest flushing its final output before
    // unmounting /work never blocks on a full socket buffer.
    let mut deliver = events.send(GuestEvent::Ready { connection }).is_ok();

    // The writer thread is independent of event delivery: `PowerOff` must
    // still reach the guest even when no events are consumed any more.
    std::thread::spawn(move || forward_requests(writer, &requests));

    loop {
        let event = match read_frame::<Message>(&mut reader) {
            Ok(Some(Message::Log { stream, data })) => GuestEvent::Log {
                connection,
                stream,
                data,
            },
            Ok(Some(Message::Console { data })) => GuestEvent::Console { connection, data },
            Ok(Some(Message::AgentStarted { pid })) => GuestEvent::AgentStarted { connection, pid },
            Ok(Some(Message::AgentExited { code })) => GuestEvent::AgentExited { connection, code },
            Ok(Some(Message::Frozen { lease })) => GuestEvent::Frozen { connection, lease },
            Ok(Some(Message::FreezeFailed { lease, error })) => GuestEvent::FreezeFailed {
                connection,
                lease,
                error,
            },
            Ok(Some(Message::Thawed { lease })) => GuestEvent::Thawed { connection, lease },
            Ok(Some(Message::ThawFailed { lease, error })) => GuestEvent::ThawFailed {
                connection,
                lease,
                error,
            },
            Ok(Some(Message::SyncDone { id })) => GuestEvent::SyncDone { connection, id },
            Ok(Some(Message::SyncFailed { id, kind, error })) => GuestEvent::SyncFailed {
                connection,
                id,
                kind,
                error,
            },
            Ok(Some(Message::Error { message })) => GuestEvent::Warning {
                connection,
                message,
            },
            // The guest acknowledging a credential is expected but carries
            // nothing the supervisor acts on.
            Ok(Some(Message::CredentialStored { .. })) => continue,
            Ok(Some(other)) => GuestEvent::Warning {
                connection,
                message: format!("unexpected message from the guest: {other:?}"),
            },
            Ok(None) => break,
            Err(error) => {
                if deliver {
                    let _ = events.send(GuestEvent::Warning {
                        connection,
                        message: format!("cannot read from the guest: {error:#}"),
                    });
                }
                break;
            }
        };
        if deliver && events.send(event).is_err() {
            // Once the supervisor stops consuming events, keep reading and
            // discarding frames until the guest closes the channel. A
            // reader that stops here would leave the socket buffered full
            // and block the guest's own shutdown.
            deliver = false;
        }
    }
    if deliver {
        let _ = events.send(GuestEvent::Closed { connection });
    }
}

/// Writes host requests (power-off today, freeze/thaw with snapshots)
/// until the connection closes.
fn forward_requests(mut writer: UnixStream, outbox: &Outbox) {
    for request in &outbox.requests {
        if write_frame(&mut writer, &request).is_err() {
            return;
        }
        if matches!(request, Message::SyncChunk { .. }) {
            outbox.backlog.written();
        }
    }
}

/// Sets the handshake deadlines, runs the handshake and clears the read
/// deadline for the long-lived loop.
fn connect_and_handshake(
    reader: &mut BufReader<UnixStream>,
    writer: &UnixStream,
    setup: &GuestSetup,
) -> Result<()> {
    // The timeouts live on the socket, not on the duplicated handle, so
    // setting one through the reader or the writer affects both. The read
    // deadline covers the handshake only: afterwards the reader must wait
    // indefinitely for frames. The write deadline stays for the
    // connection's life, so a peer that stops reading cannot park the
    // writer thread forever.
    reader
        .get_ref()
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .context("cannot set the guest channel read timeout")?;
    writer
        .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .context("cannot set the guest channel write timeout")?;
    handshake(reader, writer, setup)?;
    reader
        .get_ref()
        .set_read_timeout(None)
        .context("cannot clear the guest channel read timeout")
}

/// Runs `Hello`/`Welcome`, sends the credentials and starts the agent.
///
/// The reader is passed in rather than created here so the connection
/// keeps one buffer for its whole life.
fn handshake(
    reader: &mut impl std::io::Read,
    writer: &UnixStream,
    setup: &GuestSetup,
) -> Result<()> {
    match read_frame::<Message>(reader)? {
        Some(Message::Hello { version, sandbox }) => {
            if version != PROTOCOL_VERSION {
                reject(
                    writer,
                    format!(
                        "protocol version mismatch: guest speaks {version}, supervisor speaks {PROTOCOL_VERSION}"
                    ),
                );
                bail!("the guest speaks protocol {version}, the supervisor {PROTOCOL_VERSION}");
            }
            if sandbox != setup.label {
                reject(
                    writer,
                    format!(
                        "this channel belongs to sandbox '{}', not '{sandbox}'",
                        setup.label
                    ),
                );
                bail!(
                    "the guest identifies as '{sandbox}' but this supervisor runs '{}'",
                    setup.label
                );
            }
        }
        Some(other) => {
            reject(writer, "expected Hello".to_owned());
            bail!("expected Hello from the guest, got {other:?}");
        }
        None => bail!("the guest closed the channel before Hello"),
    }

    let credential_paths = setup
        .credentials
        .iter()
        .map(|credential| credential.path.clone())
        .collect();
    send(
        writer,
        &Message::Welcome {
            version: PROTOCOL_VERSION,
            mode: GuestMode::Run,
            agent: setup.agent.clone(),
            workdirs: setup.workdirs.clone(),
            credential_paths,
        },
    )?;
    for credential in &setup.credentials {
        send(
            writer,
            &Message::Credential {
                path: credential.path.clone(),
                contents: credential.contents.clone(),
            },
        )?;
    }
    send(writer, &Message::StartAgent)?;
    Ok(())
}

fn send(stream: &UnixStream, message: &Message) -> Result<()> {
    let mut writer = stream;
    write_frame(&mut writer, message).context("cannot write to the guest channel")
}

fn reject(stream: &UnixStream, message: String) {
    // Best effort: the peer may already be gone.
    let _ = send(stream, &Message::Error { message });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    use crate::secrets::InMemorySecretStore;
    use crate::test_support::fixture_with_sandbox;

    fn setup() -> GuestSetup {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        let agent = fixture.ctx.config.agent("test").unwrap();
        GuestSetup::prepare(&sandbox, agent, &InMemorySecretStore::new()).unwrap()
    }

    #[test]
    fn the_sync_backlog_counts_queued_chunks_and_reports_a_closed_writer() {
        let backlog = Arc::new(SyncBacklog::default());
        let short = Duration::from_millis(10);
        assert_eq!(backlog.wait(0, short), BacklogWait::Ready);
        backlog.push();
        backlog.push();
        assert_eq!(backlog.wait(1, short), BacklogWait::Pending);
        assert_eq!(backlog.wait(2, short), BacklogWait::Ready);

        // A write on another thread wakes the waiter.
        let writer = Arc::clone(&backlog);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            writer.written();
            writer.written();
        });
        assert_eq!(backlog.wait(0, Duration::from_secs(5)), BacklogWait::Ready);
        handle.join().unwrap();

        // Dropping the writer's end closes the backlog, whatever is queued.
        backlog.push();
        let (_sender, requests) = std::sync::mpsc::channel();
        drop(Outbox {
            requests,
            backlog: Arc::clone(&backlog),
        });
        assert_eq!(backlog.wait(0, Duration::from_secs(5)), BacklogWait::Closed);
    }

    /// The guest's half of a socket pair, with its own writer.
    fn peer() -> (UnixStream, UnixStream) {
        UnixStream::pair().unwrap()
    }

    #[test]
    fn the_setup_carries_the_agent_the_targets_and_the_secrets() {
        let setup = setup();
        assert_eq!(setup.agent.command, vec!["agent".to_owned()]);
        assert_eq!(setup.agent.cwd, "/work/src");
        assert_eq!(setup.workdirs, vec!["/work/src".to_owned()]);
        assert_eq!(setup.credentials, Vec::new());
    }

    #[test]
    fn a_missing_secret_names_the_variable() {
        let fixture = fixture_with_sandbox("demo");
        let mut sandbox = fixture.ctx.store.load("demo").unwrap();
        sandbox.secrets.env.push(crate::state::EnvSecret {
            key: "ANTHROPIC_API_KEY".to_owned(),
            store_key: "sandbox/demo/env/ANTHROPIC_API_KEY".to_owned(),
        });
        let agent = fixture.ctx.config.agent("test").unwrap();
        let error = GuestSetup::prepare(&sandbox, agent, &InMemorySecretStore::new()).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("ANTHROPIC_API_KEY"), "{text}");
    }

    #[test]
    fn an_empty_agent_command_is_refused() {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        let mut agent = fixture.ctx.config.agent("test").unwrap().clone();
        agent.command.clear();
        let error = GuestSetup::prepare(&sandbox, &agent, &InMemorySecretStore::new()).unwrap_err();
        assert!(error.to_string().contains("empty command"), "{error}");
    }

    #[test]
    fn the_handshake_sends_the_boot_configuration_in_order() {
        let (supervisor, guest) = peer();
        let writer = supervisor.try_clone().unwrap();
        let setup = setup();
        let label = setup.label.clone();
        let worker = std::thread::spawn(move || {
            let mut reader = BufReader::new(supervisor);
            handshake(&mut reader, &writer, &setup)
        });

        let mut writer = guest.try_clone().unwrap();
        write_frame(
            &mut writer,
            &Message::Hello {
                version: PROTOCOL_VERSION,
                sandbox: label,
            },
        )
        .unwrap();
        let mut reader = BufReader::new(guest);
        match read_frame::<Message>(&mut reader).unwrap().unwrap() {
            Message::Welcome {
                version,
                mode,
                agent,
                workdirs,
                ..
            } => {
                assert_eq!(version, PROTOCOL_VERSION);
                assert_eq!(mode, GuestMode::Run);
                assert_eq!(agent.cwd, "/work/src");
                assert_eq!(workdirs, vec!["/work/src".to_owned()]);
            }
            other => panic!("expected Welcome, got {other:?}"),
        }
        assert_eq!(
            read_frame::<Message>(&mut reader).unwrap(),
            Some(Message::StartAgent)
        );
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn the_injected_values_are_available_to_the_secret_scan() {
        use crate::state::{CredentialRef, EnvSecret};
        let fixture = fixture_with_sandbox("demo");
        let mut sandbox = fixture.ctx.store.load("demo").unwrap();
        sandbox.secrets.env.push(EnvSecret {
            key: "API_KEY".to_owned(),
            store_key: "sandbox/demo/env/API_KEY".to_owned(),
        });
        let store = InMemorySecretStore::new();
        store
            .put("sandbox/demo/env/API_KEY", b"value-1234")
            .unwrap();
        let temp = tempfile::TempDir::new().unwrap();
        let credential = temp.path().join("credentials.json");
        std::fs::write(&credential, b"{\"token\":\"abc\"}").unwrap();
        sandbox.secrets.credentials.push(CredentialRef {
            host: crate::util::normalize_host_path(&credential).unwrap(),
            guest: "/run/sluice/claude/.credentials.json".to_owned(),
        });

        let agent = fixture.ctx.config.agent("test").unwrap();
        let setup = GuestSetup::prepare(&sandbox, agent, &store).unwrap();
        let values = setup.secret_values();
        assert_eq!(values.len(), 2);
        assert!(
            values
                .iter()
                .any(|value| { value.label == "API_KEY" && value.value == b"value-1234" })
        );
        assert!(
            values
                .iter()
                .any(|value| value.label.ends_with(".credentials.json"))
        );
    }

    #[test]
    fn a_credential_trailing_newline_is_scanned_both_ways() {
        use crate::state::CredentialRef;
        let fixture = fixture_with_sandbox("demo");
        let mut sandbox = fixture.ctx.store.load("demo").unwrap();
        let store = InMemorySecretStore::new();
        let temp = tempfile::TempDir::new().unwrap();
        let credential = temp.path().join("token");
        // A shell's `$(cat token)` drops the trailing newline, so the
        // trimmed form must be scanned as well.
        std::fs::write(&credential, b"token-value-123\n").unwrap();
        sandbox.secrets.credentials.push(CredentialRef {
            host: crate::util::normalize_host_path(&credential).unwrap(),
            guest: "/run/sluice/token".to_owned(),
        });

        let agent = fixture.ctx.config.agent("test").unwrap();
        let setup = GuestSetup::prepare(&sandbox, agent, &store).unwrap();
        let values = setup.secret_values();
        assert!(
            values
                .iter()
                .any(|value| value.value == b"token-value-123\n"),
            "{values:?}"
        );
        assert!(
            values.iter().any(|value| value.value == b"token-value-123"),
            "{values:?}"
        );
    }

    #[test]
    fn a_guest_for_another_sandbox_is_rejected() {
        let (supervisor, guest) = peer();
        let writer = supervisor.try_clone().unwrap();
        let setup = setup();
        let worker = std::thread::spawn(move || {
            let mut reader = BufReader::new(supervisor);
            handshake(&mut reader, &writer, &setup)
        });

        let mut writer = guest.try_clone().unwrap();
        write_frame(
            &mut writer,
            &Message::Hello {
                version: PROTOCOL_VERSION,
                sandbox: "someone-else".to_owned(),
            },
        )
        .unwrap();
        let mut reader = BufReader::new(guest);
        assert!(matches!(
            read_frame::<Message>(&mut reader).unwrap(),
            Some(Message::Error { .. })
        ));
        assert!(worker.join().unwrap().is_err());
    }

    #[test]
    fn a_dropped_event_consumer_keeps_draining_the_channel() {
        let (supervisor, guest) = peer();
        let setup = Arc::new(setup());
        let label = setup.label.clone();
        let (events, received) = std::sync::mpsc::sync_channel(1);
        let link = serve(1, supervisor, setup, events);

        let mut writer = guest.try_clone().unwrap();
        let mut reader = BufReader::new(guest);
        write_frame(
            &mut writer,
            &Message::Hello {
                version: PROTOCOL_VERSION,
                sandbox: label,
            },
        )
        .unwrap();
        assert!(matches!(
            read_frame::<Message>(&mut reader).unwrap(),
            Some(Message::Welcome { .. })
        ));
        assert_eq!(
            read_frame::<Message>(&mut reader).unwrap(),
            Some(Message::StartAgent)
        );

        // Simulate the supervisor's shutdown: it stops consuming events
        // while the guest is still flushing output before unmounting.
        drop(received);
        let chunk = vec![b'x'; 16 * 1024];
        for _ in 0..512 {
            // 8 MiB: more than the socket buffer, so a reader that stopped
            // draining would make these writes time out.
            write_frame(
                &mut writer,
                &Message::Log {
                    stream: LogStream::Stdout,
                    data: chunk.clone(),
                },
            )
            .unwrap();
        }

        // The writer thread still delivers the power-off request.
        assert!(link.power_off());
        assert_eq!(
            read_frame::<Message>(&mut reader).unwrap(),
            Some(Message::PowerOff)
        );
    }

    #[test]
    fn the_final_snapshot_collects_values_leniently() {
        use crate::state::{CredentialRef, EnvSecret};
        let fixture = fixture_with_sandbox("demo");
        let mut sandbox = fixture.ctx.store.load("demo").unwrap();
        sandbox.secrets.env.push(EnvSecret {
            key: "PRESENT".to_owned(),
            store_key: "sandbox/demo/env/PRESENT".to_owned(),
        });
        sandbox.secrets.env.push(EnvSecret {
            key: "MISSING".to_owned(),
            store_key: "sandbox/demo/env/MISSING".to_owned(),
        });
        let store = InMemorySecretStore::new();
        store
            .put("sandbox/demo/env/PRESENT", b"value-1234")
            .unwrap();

        let temp = tempfile::TempDir::new().unwrap();
        let credential = temp.path().join("credentials.json");
        std::fs::write(&credential, b"{\"token\":\"abc\"}\r\n").unwrap();
        sandbox.secrets.credentials.push(CredentialRef {
            host: crate::util::normalize_host_path(&credential).unwrap(),
            guest: "/run/sluice/claude/.credentials.json".to_owned(),
        });
        sandbox.secrets.credentials.push(CredentialRef {
            host: crate::util::normalize_host_path(&temp.path().join("gone.json")).unwrap(),
            guest: "/run/sluice/claude/gone.json".to_owned(),
        });

        let (values, warnings) = stored_secret_values(&sandbox, &store);
        assert!(
            values
                .iter()
                .any(|value| value.label == "PRESENT" && value.value == b"value-1234")
        );
        // The credential is scanned verbatim and with its line ending
        // trimmed; the unreadable file is skipped.
        assert_eq!(
            values
                .iter()
                .filter(|value| value.label.ends_with(".credentials.json"))
                .count(),
            2
        );
        assert_eq!(values.len(), 3);
        assert!(
            warnings.iter().any(|w| w.contains("MISSING")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("gone.json")),
            "{warnings:?}"
        );
    }

    #[test]
    fn a_connection_forwards_logs_and_reports_a_close() {
        let (supervisor, guest) = peer();
        let setup = Arc::new(setup());
        let label = setup.label.clone();
        let (events, received) = std::sync::mpsc::sync_channel(64);
        let link = serve(1, supervisor, setup, events);
        assert_eq!(link.connection(), 1);

        let mut writer = guest.try_clone().unwrap();
        write_frame(
            &mut writer,
            &Message::Hello {
                version: PROTOCOL_VERSION,
                sandbox: label,
            },
        )
        .unwrap();
        let mut reader = BufReader::new(guest);
        assert!(matches!(
            read_frame::<Message>(&mut reader).unwrap(),
            Some(Message::Welcome { .. })
        ));
        assert_eq!(
            read_frame::<Message>(&mut reader).unwrap(),
            Some(Message::StartAgent)
        );
        assert_eq!(
            received.recv_timeout(Duration::from_secs(5)).unwrap(),
            GuestEvent::Ready { connection: 1 }
        );

        write_frame(
            &mut writer,
            &Message::Log {
                stream: LogStream::Stdout,
                data: b"hello".to_vec(),
            },
        )
        .unwrap();
        assert_eq!(
            received.recv_timeout(Duration::from_secs(5)).unwrap(),
            GuestEvent::Log {
                connection: 1,
                stream: LogStream::Stdout,
                data: b"hello".to_vec(),
            }
        );

        link.power_off();
        assert_eq!(
            read_frame::<Message>(&mut reader).unwrap(),
            Some(Message::PowerOff)
        );

        // Closing the guest's end makes the supervisor's reader see EOF;
        // dropping only the writer clone would leave the socket open.
        let _ = reader.get_ref().shutdown(std::net::Shutdown::Both);
        // A shutdown can surface as EOF or as an error (which adds a
        // warning first); either way the connection ends with `Closed`.
        loop {
            match received.recv_timeout(Duration::from_secs(5)).unwrap() {
                GuestEvent::Closed { connection: 1 } => break,
                GuestEvent::Warning { .. } => {}
                other => panic!("unexpected event before Closed: {other:?}"),
            }
        }
    }
}
