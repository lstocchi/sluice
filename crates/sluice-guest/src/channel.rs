//! The guest side of the supervisor channel: transport abstraction,
//! framed I/O and the versioned handshake.
//!
//! The transport is a trait so the handshake is unit-tested in memory on
//! every platform; the real one is `AF_VSOCK` on Linux.

use anyhow::{Context as _, Result, bail};
use std::io::{self, BufReader, Read, Write};
use std::sync::{Arc, Mutex};

use sluice_proto::{AgentSpec, GuestMode, Message, PROTOCOL_VERSION, read_frame, write_frame};

/// A bidirectional byte stream that can be split into a reader and a
/// writer.
pub trait Transport: Read + Write + Send {
    fn try_clone(&self) -> io::Result<Self>
    where
        Self: Sized;
}

/// The write half, shared with log and watchdog threads.
pub struct Sender<S> {
    writer: Arc<Mutex<S>>,
}

impl<S> Clone for Sender<S> {
    fn clone(&self) -> Self {
        Self {
            writer: self.writer.clone(),
        }
    }
}

impl<S: Write> Sender<S> {
    pub fn send(&self, message: &Message) -> Result<()> {
        let mut writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        write_frame(&mut *writer, message).context("cannot write to the supervisor channel")
    }
}

/// The read half. Only one thread reads; it forwards messages to the
/// session loop.
pub struct Reader<S> {
    reader: BufReader<S>,
}

impl<S: Read> Reader<S> {
    pub fn recv(&mut self) -> Result<Option<Message>> {
        read_frame(&mut self.reader).context("cannot read from the supervisor channel")
    }
}

/// A connected, framed channel.
pub struct Connection<S: Transport> {
    reader: Reader<S>,
    sender: Sender<S>,
}

impl<S: Transport> Connection<S> {
    pub fn new(transport: S) -> Result<Self> {
        let reader = transport
            .try_clone()
            .context("cannot duplicate the supervisor channel")?;
        Ok(Self {
            reader: Reader {
                reader: BufReader::new(reader),
            },
            sender: Sender {
                writer: Arc::new(Mutex::new(transport)),
            },
        })
    }

    pub fn send(&self, message: &Message) -> Result<()> {
        self.sender.send(message)
    }

    pub fn recv(&mut self) -> Result<Option<Message>> {
        self.reader.recv()
    }

    /// Splits the channel so a reader thread can forward host messages
    /// while other threads write logs and watchdog events.
    pub fn split(self) -> (Sender<S>, Reader<S>) {
        (self.sender, self.reader)
    }
}

/// What the host said in its `Welcome`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WelcomeInfo {
    pub mode: GuestMode,
    pub agent: AgentSpec,
    pub workdirs: Vec<String>,
    pub credential_paths: Vec<String>,
}

/// Sends `Hello` and validates the host's `Welcome`.
pub fn handshake<S: Transport>(
    connection: &mut Connection<S>,
    sandbox: &str,
    expected_mode: GuestMode,
) -> Result<WelcomeInfo> {
    connection.send(&Message::Hello {
        version: PROTOCOL_VERSION,
        sandbox: sandbox.to_owned(),
    })?;
    match connection.recv()? {
        Some(Message::Welcome {
            version,
            mode,
            agent,
            workdirs,
            credential_paths,
        }) => {
            if version != PROTOCOL_VERSION {
                bail!(
                    "protocol version mismatch: guest speaks {PROTOCOL_VERSION}, supervisor speaks {version}"
                );
            }
            if mode != expected_mode {
                bail!("supervisor asked for {mode:?} but this boot is {expected_mode:?}");
            }
            if agent.command.is_empty() {
                bail!("the supervisor sent an empty agent command");
            }
            Ok(WelcomeInfo {
                mode,
                agent,
                workdirs,
                credential_paths,
            })
        }
        Some(Message::Error { message }) => bail!("supervisor rejected the guest: {message}"),
        Some(other) => bail!("expected Welcome, got {other:?}"),
        None => bail!("supervisor closed the channel during the handshake"),
    }
}

/// The `AF_VSOCK` transport: the guest connects to the host CID on the port
/// the kernel command line names.
#[cfg(target_os = "linux")]
pub struct VsockStream {
    file: std::fs::File,
}

#[cfg(target_os = "linux")]
impl VsockStream {
    // Each unsafe block below is a libc call or a raw-fd adoption; the
    // safety argument sits with each one.
    #[allow(unsafe_code)]
    pub fn connect(port: u32) -> io::Result<Self> {
        use std::os::fd::FromRawFd as _;
        // SAFETY: a plain socket(2) call with constant arguments; the fd
        // is checked before it is adopted.
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: sockaddr_vm is a plain C struct; zeroing is its valid
        // empty state and every field used below is then assigned.
        let mut address: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        address.svm_family = libc::sa_family_t::try_from(libc::AF_VSOCK)
            .map_err(|_| io::Error::other("AF_VSOCK does not fit in sa_family_t"))?;
        address.svm_cid = libc::VMADDR_CID_HOST;
        address.svm_port = port;
        // SAFETY: `address` is a fully initialized sockaddr_vm and its
        // size is passed exactly; `fd` is open and owned by this function.
        let result = unsafe {
            libc::connect(
                fd,
                (&raw const address).cast(),
                libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_vm>())
                    .map_err(|_| io::Error::other("sockaddr_vm is larger than socklen_t"))?,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: `fd` is still owned here because the File was not
            // constructed; closing it releases the socket.
            unsafe { libc::close(fd) };
            return Err(error);
        }
        // SAFETY: `fd` is an open socket and ownership moves into File.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        Ok(Self { file })
    }
}

#[cfg(target_os = "linux")]
impl Read for VsockStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file.read(buffer)
    }
}

#[cfg(target_os = "linux")]
impl Write for VsockStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.file.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(target_os = "linux")]
impl Transport for VsockStream {
    fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Two in-memory directions: `input` is what the host sent, `output`
    /// is what the guest wrote.
    struct MemoryTransport {
        input: Arc<Mutex<Vec<u8>>>,
        offset: usize,
        output: Arc<Mutex<Vec<u8>>>,
    }

    impl MemoryTransport {
        fn with_host_messages(messages: &[Message]) -> (Self, Arc<Mutex<Vec<u8>>>) {
            let mut input = Vec::new();
            for message in messages {
                write_frame(&mut input, message).unwrap();
            }
            let output = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    input: Arc::new(Mutex::new(input)),
                    offset: 0,
                    output: output.clone(),
                },
                output,
            )
        }
    }

    impl Read for MemoryTransport {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let input = self.input.lock().unwrap();
            if self.offset >= input.len() {
                return Ok(0);
            }
            let available = &input[self.offset..];
            let take = available.len().min(buffer.len());
            buffer[..take].copy_from_slice(&available[..take]);
            self.offset += take;
            Ok(take)
        }
    }

    impl Write for MemoryTransport {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.output.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Transport for MemoryTransport {
        fn try_clone(&self) -> io::Result<Self> {
            Ok(Self {
                input: self.input.clone(),
                offset: self.offset,
                output: self.output.clone(),
            })
        }
    }

    fn welcome(mode: GuestMode, version: u32) -> Message {
        Message::Welcome {
            version,
            mode,
            agent: AgentSpec {
                command: vec!["claude".to_owned()],
                cwd: "/work/src".to_owned(),
                env: Vec::new(),
            },
            workdirs: vec!["/work/src".to_owned()],
            credential_paths: Vec::new(),
        }
    }

    fn run_handshake(host_messages: &[Message]) -> (Result<WelcomeInfo>, Arc<Mutex<Vec<u8>>>) {
        let (transport, output) = MemoryTransport::with_host_messages(host_messages);
        let mut connection = Connection::new(transport).unwrap();
        let result = handshake(&mut connection, "demo-3f9a1c", GuestMode::Run);
        (result, output)
    }

    #[test]
    fn handshake_sends_hello_and_accepts_welcome() {
        let (result, output) = run_handshake(&[welcome(GuestMode::Run, PROTOCOL_VERSION)]);
        let info = result.unwrap();
        assert_eq!(info.mode, GuestMode::Run);
        assert_eq!(info.agent.command, ["claude"]);

        let bytes = output.lock().unwrap().clone();
        let hello = read_frame::<Message>(&mut bytes.as_slice())
            .unwrap()
            .unwrap();
        assert_eq!(
            hello,
            Message::Hello {
                version: PROTOCOL_VERSION,
                sandbox: "demo-3f9a1c".to_owned()
            }
        );
    }

    #[test]
    fn version_and_mode_mismatches_are_refused() {
        let (result, _) = run_handshake(&[welcome(GuestMode::Run, PROTOCOL_VERSION + 1)]);
        assert!(result.unwrap_err().to_string().contains("version mismatch"));
        // A version-2 guest predates the sync frames.
        let (result, _) = run_handshake(&[welcome(GuestMode::Run, 2)]);
        assert!(result.unwrap_err().to_string().contains("version mismatch"));
        let (result, _) = run_handshake(&[welcome(GuestMode::Recover, PROTOCOL_VERSION)]);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("asked for Recover")
        );
    }

    #[test]
    fn an_error_message_or_unexpected_message_fails_the_handshake() {
        let (result, _) = run_handshake(&[Message::Error {
            message: "unknown sandbox".to_owned(),
        }]);
        assert!(result.unwrap_err().to_string().contains("unknown sandbox"));
        let (result, _) = run_handshake(&[Message::PowerOff]);
        assert!(result.unwrap_err().to_string().contains("expected Welcome"));
        let (result, _) = run_handshake(&[]);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("closed the channel")
        );
    }

    #[test]
    fn an_empty_command_is_refused() {
        let mut message = welcome(GuestMode::Run, PROTOCOL_VERSION);
        if let Message::Welcome { agent, .. } = &mut message {
            agent.command.clear();
        }
        let (result, _) = run_handshake(&[message]);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("empty agent command")
        );
    }

    #[test]
    fn split_keeps_both_halves_on_the_same_transport() {
        let (transport, output) =
            MemoryTransport::with_host_messages(&[welcome(GuestMode::Run, PROTOCOL_VERSION)]);
        let mut connection = Connection::new(transport).unwrap();
        handshake(&mut connection, "demo-3f9a1c", GuestMode::Run).unwrap();
        let (sender, mut reader) = connection.split();
        sender.send(&Message::AgentStarted { pid: 7 }).unwrap();
        assert_eq!(reader.recv().unwrap(), None);

        let bytes = output.lock().unwrap().clone();
        let mut cursor = bytes.as_slice();
        assert!(matches!(
            read_frame(&mut cursor).unwrap(),
            Some(Message::Hello { .. })
        ));
        assert_eq!(
            read_frame(&mut cursor).unwrap(),
            Some(Message::AgentStarted { pid: 7 })
        );
    }
}
