//! The length-prefixed JSON protocol between the supervisor and
//! `sluice-guest`, versioned with an explicit handshake.
//!
//! A frame is a 4-byte big-endian length followed by that many bytes of
//! UTF-8 JSON. The length is capped before allocation, so a hostile or
//! desynchronized peer cannot make the reader reserve arbitrary memory.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

use crate::{AgentState, VmState};

/// The protocol version exchanged in [`Message::Hello`] and
/// [`Message::Welcome`]. Bump it for any incompatible change.
///
/// Version 2 runs the agent on a pseudo-terminal and adds
/// [`Message::Console`], [`Message::AgentInput`] and
/// [`Message::AgentResize`]; a version-1 guest has no terminal to attach
/// to, so the handshake refuses the mismatch instead of half-working.
///
/// Version 3 adds the sync frames (`SyncBegin`, `SyncChunk`, `SyncEnd`,
/// `SyncDone`, `SyncFailed`); a version-2 guest does not know them.
pub const PROTOCOL_VERSION: u32 = 3;

/// The largest accepted frame. Credential files, log chunks and terminal
/// chunks are small; anything larger is a bug or an attack.
pub const MAX_FRAME_LEN: u32 = 8 * 1024 * 1024;

/// The largest [`Message::SyncChunk`] payload. A frame also carries the
/// JSON encoding of the bytes (an array of numbers, up to four characters
/// per byte), so this stays well below [`MAX_FRAME_LEN`].
pub const SYNC_CHUNK_BYTES: usize = 1024 * 1024;

/// The largest bundle a guest accepts. It is a sanity bound, not a budget:
/// the host already limits a capture to the image's size.
pub const MAX_SYNC_BUNDLE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// The guest branch a sync checks out. It is fixed and reset on every
/// sync, never named after the host branch.
pub const SYNC_BRANCH: &str = "sluice-sync";

/// The ref namespace a sync's temporary ref lives in; the full ref is
/// `refs/sluice/sync/<label>`.
pub const SYNC_REF_PREFIX: &str = "refs/sluice/sync/";

/// Where the guest is in its lifecycle.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestMode {
    /// Mount the work disk and run the agent.
    Run,
    /// Mount the work disk, let the kernel replay the journal, unmount
    /// and power off. Used by `sluice rm` after a crash.
    Recover,
}

/// Which stream a log chunk came from.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    Stdout,
    Stderr,
    Console,
}

/// Why the guest could not apply a sync.
///
/// The host branches on the kind; `error` is only ever shown to the user,
/// after the host has capped and stripped it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncFailureKind {
    /// The bundle was thin and the guest lacks the prerequisite commit;
    /// the host retries once with a full bundle.
    MissingPrerequisite,
    /// A git command failed, or git is not installed in the agent image.
    GitFailed,
    /// The request itself was malformed: a bad id, workdir, ref, commit
    /// id, bundle length or chunk sequence.
    BadRequest,
    /// Writing the bundle to a temporary file failed.
    Io,
}

/// The agent command and its working directory inside the work disk.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AgentSpec {
    pub command: Vec<String>,
    /// Absolute guest path under `/work`, e.g. `/work/src`.
    pub cwd: String,
    pub env: Vec<(String, String)>,
}

/// One message in either direction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    /// Guest → host, first message on the channel.
    Hello {
        version: u32,
        /// The sandbox label from the kernel command line.
        sandbox: String,
    },
    /// Host → guest, the reply to [`Message::Hello`].
    Welcome {
        version: u32,
        mode: GuestMode,
        agent: AgentSpec,
        /// Every mapped target inside the work disk.
        workdirs: Vec<String>,
        /// tmpfs paths that will receive [`Message::Credential`] frames.
        credential_paths: Vec<String>,
    },
    /// Host → guest, one credential file for the tmpfs.
    Credential { path: String, contents: Vec<u8> },
    /// Guest → host, the credential was written with 0600.
    CredentialStored { path: String },
    /// Host → guest: start the agent now.
    StartAgent,
    /// Guest → host: the agent process exists.
    AgentStarted { pid: u32 },
    /// Guest → host: the agent exited. The code is the numeric exit status,
    /// or `128 + signal` when a signal killed it; `None` when no status
    /// could be observed.
    AgentExited { code: Option<i32> },
    /// Guest → host: a chunk of agent output from the pre-PTY pipes.
    ///
    /// A version-2 guest never sends it: the agent writes to a
    /// pseudo-terminal and the guest reports that through
    /// [`Message::Console`]. The supervisor still parses this frame, and
    /// its tests still drive the reader with it, so the variant stays until
    /// those move to `Console`.
    Log { stream: LogStream, data: Vec<u8> },
    /// Guest → host: bytes read from the agent's terminal. The guest emits
    /// at most 16 KiB of raw output per frame.
    Console { data: Vec<u8> },
    /// Host → guest: bytes typed into the agent's terminal.
    AgentInput { data: Vec<u8> },
    /// Host → guest: resize the agent's terminal. Both dimensions are
    /// non-zero; the CLI substitutes a default when its console reports 0.
    AgentResize { cols: u16, rows: u16 },
    /// Host → guest: freeze /work. `deadline_ms` is relative to receipt.
    Freeze { lease: u64, deadline_ms: u64 },
    /// Guest → host: /work is frozen under `lease`.
    Frozen { lease: u64 },
    /// Guest → host: the freeze failed (for example EBUSY).
    FreezeFailed { lease: u64, error: String },
    /// Host → guest: thaw /work.
    Thaw { lease: u64 },
    /// Guest → host: /work is thawed. Sent even when the watchdog already
    /// thawed that lease, so a late host thaw is idempotent.
    Thawed { lease: u64 },
    /// Guest → host: the thaw failed; the host raises its alarm.
    ThawFailed { lease: u64, error: String },
    /// Guest → host: current state, in reply to a status request.
    Status { vm: VmState, agent: AgentState },
    /// Host → guest: start a sync. `head` is the host's current branch tip
    /// (`None` for an unborn HEAD), `wip` is the captured commit whose tree
    /// becomes the working tree, and `bundle_len` is the exact number of
    /// bytes the following [`Message::SyncChunk`] frames carry.
    SyncBegin {
        id: u64,
        workdir: String,
        sync_ref: String,
        head: Option<String>,
        wip: String,
        bundle_len: u64,
    },
    /// Host → guest: the next slice of the bundle, at most
    /// [`SYNC_CHUNK_BYTES`] long.
    SyncChunk { id: u64, data: Vec<u8> },
    /// Host → guest: the bundle is complete; apply it.
    SyncEnd { id: u64 },
    /// Guest → host: the sync was applied.
    SyncDone { id: u64 },
    /// Guest → host: the sync failed. `error` is untrusted text for the
    /// user; the host caps it and strips control sequences.
    SyncFailed {
        id: u64,
        kind: SyncFailureKind,
        error: String,
    },
    /// Host → guest: unmount /work, stop the agent and power off.
    PowerOff,
    /// Either direction: a non-fatal error worth logging.
    Error { message: String },
}

/// Writes one frame and flushes it.
pub fn write_frame<T: Serialize>(writer: &mut impl Write, message: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(message)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let length = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame is longer than u32"))?;
    if length > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame of {length} bytes exceeds the {MAX_FRAME_LEN} byte cap"),
        ));
    }
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

/// Reads one frame. `Ok(None)` means a clean end of stream before a new
/// frame; a partial header or payload is an error.
pub fn read_frame<T: DeserializeOwned>(reader: &mut impl Read) -> io::Result<Option<T>> {
    let Some(header) = read_header(reader)? else {
        return Ok(None);
    };
    let length = u32::from_be_bytes(header);
    if length > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {length} bytes exceeds the {MAX_FRAME_LEN} byte cap"),
        ));
    }
    let mut payload = vec![0u8; length as usize];
    reader.read_exact(&mut payload)?;
    let message = serde_json::from_slice(&payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(Some(message))
}

fn read_header(reader: &mut impl Read) -> io::Result<Option<[u8; 4]>> {
    let mut header = [0u8; 4];
    // `read_exact` cannot tell "clean EOF" from "EOF in the middle of the
    // header"; read the first byte separately.
    if reader.read(&mut header[..1])? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..])?;
    Ok(Some(header))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples() -> Vec<Message> {
        vec![
            Message::Hello {
                version: PROTOCOL_VERSION,
                sandbox: "demo-3f9a1c".to_owned(),
            },
            Message::Welcome {
                version: PROTOCOL_VERSION,
                mode: GuestMode::Run,
                agent: AgentSpec {
                    command: vec!["claude".to_owned()],
                    cwd: "/work/src".to_owned(),
                    env: vec![("HOME".to_owned(), "/root".to_owned())],
                },
                workdirs: vec!["/work/src".to_owned()],
                credential_paths: vec!["/run/sluice/claude/.credentials.json".to_owned()],
            },
            Message::Credential {
                path: "/run/sluice/claude/.credentials.json".to_owned(),
                contents: b"{\"token\":\"x\"}".to_vec(),
            },
            Message::CredentialStored {
                path: "/run/sluice/claude/.credentials.json".to_owned(),
            },
            Message::StartAgent,
            Message::AgentStarted { pid: 42 },
            Message::AgentExited { code: Some(0) },
            Message::AgentExited { code: None },
            Message::Log {
                stream: LogStream::Stderr,
                data: b"warning\n".to_vec(),
            },
            Message::Console {
                data: b"hello\n".to_vec(),
            },
            Message::AgentInput {
                data: b"ls\r".to_vec(),
            },
            Message::AgentResize {
                cols: 120,
                rows: 40,
            },
            Message::Freeze {
                lease: 7,
                deadline_ms: 45_000,
            },
            Message::Frozen { lease: 7 },
            Message::FreezeFailed {
                lease: 7,
                error: "EBUSY".to_owned(),
            },
            Message::Thaw { lease: 7 },
            Message::Thawed { lease: 7 },
            Message::ThawFailed {
                lease: 7,
                error: "EIO".to_owned(),
            },
            Message::Status {
                vm: VmState::Running,
                agent: AgentState::Exited { code: Some(1) },
            },
            Message::SyncBegin {
                id: 9,
                workdir: "/work/src".to_owned(),
                sync_ref: "refs/sluice/sync/demo-3f9a1c".to_owned(),
                head: Some("0".repeat(40)),
                wip: "1".repeat(40),
                bundle_len: 12_345,
            },
            Message::SyncBegin {
                id: 9,
                workdir: "/work/src".to_owned(),
                sync_ref: "refs/sluice/sync/demo-3f9a1c".to_owned(),
                head: None,
                wip: "1".repeat(64),
                bundle_len: 0,
            },
            Message::SyncChunk {
                id: 9,
                data: b"bundle".to_vec(),
            },
            Message::SyncEnd { id: 9 },
            Message::SyncDone { id: 9 },
            Message::SyncFailed {
                id: 9,
                kind: SyncFailureKind::MissingPrerequisite,
                error: "the base is missing".to_owned(),
            },
            Message::PowerOff,
            Message::Error {
                message: "oops".to_owned(),
            },
        ]
    }

    #[test]
    fn every_message_round_trips() {
        for message in samples() {
            let mut bytes = Vec::new();
            write_frame(&mut bytes, &message).unwrap();
            let decoded = read_frame::<Message>(&mut bytes.as_slice())
                .unwrap()
                .unwrap();
            assert_eq!(decoded, message);
        }
    }

    #[test]
    fn several_frames_read_back_in_order_then_eof() {
        let messages = samples();
        let mut bytes = Vec::new();
        for message in &messages {
            write_frame(&mut bytes, message).unwrap();
        }
        let mut cursor = bytes.as_slice();
        for expected in &messages {
            assert_eq!(
                read_frame::<Message>(&mut cursor).unwrap().as_ref(),
                Some(expected)
            );
        }
        assert_eq!(read_frame::<Message>(&mut cursor).unwrap(), None);
        // A clean EOF stays clean on repeated reads.
        assert_eq!(read_frame::<Message>(&mut cursor).unwrap(), None);
    }

    #[test]
    fn an_oversized_length_is_refused_before_allocating() {
        let mut bytes = (MAX_FRAME_LEN + 1).to_be_bytes().to_vec();
        bytes.extend_from_slice(b"{}");
        let error = read_frame::<Message>(&mut bytes.as_slice()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("exceeds"), "{error}");
    }

    #[test]
    fn a_truncated_payload_is_an_error() {
        let mut bytes = 10u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(b"abc");
        let error = read_frame::<Message>(&mut bytes.as_slice()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_truncated_header_is_an_error_not_eof() {
        let error = read_frame::<Message>(&mut [0u8, 0].as_slice()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn malformed_json_is_invalid_data() {
        let payload = b"{}";
        let mut bytes = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(payload);
        let error = read_frame::<Message>(&mut bytes.as_slice()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn the_length_prefix_is_big_endian() {
        let message = Message::PowerOff;
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &message).unwrap();
        let expected = u32::try_from(bytes.len() - 4).unwrap();
        assert_eq!(&bytes[..4], &expected.to_be_bytes());
    }

    #[test]
    fn a_full_sync_chunk_still_fits_in_one_frame() {
        // Every byte serializes as a JSON number, so 0xff is the widest
        // spelling ("255,"). The chunk size must leave room for the rest
        // of the frame.
        let message = Message::SyncChunk {
            id: u64::MAX,
            data: vec![0xff; SYNC_CHUNK_BYTES],
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &message).unwrap();
        assert!(
            bytes.len() <= MAX_FRAME_LEN as usize + 4,
            "{} bytes",
            bytes.len()
        );
    }

    #[test]
    fn the_sync_bundle_cap_is_above_one_chunk() {
        assert!(MAX_SYNC_BUNDLE_BYTES >= SYNC_CHUNK_BYTES as u64);
    }
}
