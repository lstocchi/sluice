//! The framed control protocol between `sluice attach` and a sandbox
//! supervisor.
//!
//! It reuses the same 4-byte length-prefixed JSON framing as the guest
//! channel ([`crate::read_frame`] and [`crate::write_frame`]). Terminal
//! bytes travel inside JSON as byte arrays, which `serde_json` writes as
//! an array of numbers (roughly 3.5x larger than the raw bytes). Both ends
//! therefore chunk what they send — the guest reads its PTY in 16 KiB
//! reads and the CLI reads the local terminal in 4 KiB reads — so a burst
//! of output arrives as many small frames and no frame comes near
//! [`crate::MAX_FRAME_LEN`]. Keeping one framing also makes the attach
//! connection as testable as the rest of the protocol.

use serde::{Deserialize, Serialize};

/// What the CLI sends after the supervisor accepted the attach request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Client {
    /// Bytes typed on the local terminal, forwarded to the guest PTY.
    /// The CLI sends at most one 4 KiB read per frame.
    Input { data: Vec<u8> },
    /// The local terminal was resized.
    ///
    /// Both dimensions are non-zero: when the terminal reports 0 the CLI
    /// substitutes its default size, so the guest never applies a 0x0
    /// window (`TIOCSWINSZ` accepts it, but TUIs divide by the columns).
    Resize { cols: u16, rows: u16 },
    /// The user pressed the detach key. The agent keeps running.
    ///
    /// There is no acknowledgement. The supervisor ends the session as soon
    /// as it reads this frame (or a clean end of stream) and closes the
    /// connection, dropping output it had not written yet; the client may
    /// send this frame and close immediately. [`crate::read_frame`] returns
    /// `Ok(None)` only for a clean end of stream, so the client can tell an
    /// orderly close from a truncated frame, which is an error.
    Detach,
}

/// What the supervisor sends back.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Server {
    /// Bytes read from the guest PTY. The guest frames at most 16 KiB of
    /// raw output per message.
    Output { data: Vec<u8> },
    /// The agent process exited; the attach session is over.
    ///
    /// `code` follows the [`crate::Message::AgentExited`] convention: a
    /// numeric exit is `Some(code)`, a signal death is `Some(128 + signal)`
    /// (so the signal is not lost), and `None` means no status could be
    /// observed.
    Exit { code: Option<i32> },
    /// The sandbox was stopped through `sluice stop`; the attach session is
    /// over and this is not an error. The client ends cleanly, so a console
    /// window opened by `start` closes instead of waiting on
    /// `--hold-on-error`, which exists for failures the user did not ask
    /// for.
    Stopped,
    /// The channel or the VM went away.
    Error { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_frame, write_frame};

    #[test]
    fn every_attach_message_round_trips() {
        let clients = [
            Client::Input {
                data: b"ls\r".to_vec(),
            },
            Client::Resize {
                cols: 120,
                rows: 40,
            },
            Client::Detach,
        ];
        for client in clients {
            let mut bytes = Vec::new();
            write_frame(&mut bytes, &client).unwrap();
            assert_eq!(
                read_frame::<Client>(&mut bytes.as_slice()).unwrap(),
                Some(client)
            );
        }

        let servers = [
            Server::Output {
                data: b"hello\n".to_vec(),
            },
            Server::Exit { code: Some(0) },
            Server::Exit { code: None },
            Server::Stopped,
            Server::Error {
                message: "the VM stopped".to_owned(),
            },
        ];
        for server in servers {
            let mut bytes = Vec::new();
            write_frame(&mut bytes, &server).unwrap();
            assert_eq!(
                read_frame::<Server>(&mut bytes.as_slice()).unwrap(),
                Some(server)
            );
        }
    }
}
