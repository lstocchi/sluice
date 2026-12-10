//! One `sluice attach` session.
//!
//! After the supervisor accepts `Request::Attach`, this module owns the
//! CLI connection: it writes the `Response::Ok` frame, forwards typed bytes
//! to the guest through [`GuestControl`], and streams the guest PTY's
//! output back. Output arrives from the supervisor's event loop over a
//! bounded channel; a slow client loses terminal output rather than
//! stalling the VM.

use sluice_proto::attach::{Client, Server};
use sluice_proto::rpc::Response;
use sluice_proto::{read_frame, write_frame};
use std::io::BufReader;
use std::net::Shutdown;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use super::guest::GuestControl;
use super::socket::UnixStream;

/// How often the writer checks whether the client went away while no
/// output is queued.
const WRITE_POLL: Duration = Duration::from_millis(50);

/// Runs one attach session on its own thread. `finished` is set when the
/// session ends, so the event loop can accept a new client without waiting
/// for the next console chunk.
pub fn spawn(
    stream: UnixStream,
    control: GuestControl,
    output: Receiver<Server>,
    ending: Arc<OnceLock<Server>>,
    finished: Arc<AtomicBool>,
    cols: u16,
    rows: u16,
) {
    std::thread::spawn(move || {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let Ok(reader_stream) = stream.try_clone() else {
            finished.store(true, Ordering::Release);
            return;
        };
        let mut writer = stream;
        if write_frame(&mut writer, &Response::ok("attached to the agent console")).is_err() {
            finished.store(true, Ordering::Release);
            return;
        }
        // A resize right after attach wakes a full-screen TUI and makes it
        // redraw at the client's size.
        if cols > 0 && rows > 0 {
            control.resize(cols, rows);
        }

        let reader_stopped = Arc::new(AtomicBool::new(false));
        let reader_done = Arc::clone(&reader_stopped);
        let reader_control = control.clone();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(reader_stream);
            loop {
                match read_frame::<Client>(&mut reader) {
                    Ok(Some(Client::Input { data })) => {
                        if !reader_control.input(data) {
                            break;
                        }
                    }
                    Ok(Some(Client::Resize { cols, rows })) if cols > 0 && rows > 0 => {
                        reader_control.resize(cols, rows);
                    }
                    // A 0x0 window would make a TUI divide by zero; the
                    // protocol says sizes are non-zero, so drop it.
                    Ok(Some(Client::Resize { .. })) => {}
                    Ok(Some(Client::Detach) | None) | Err(_) => break,
                }
            }
            reader_done.store(true, Ordering::Release);
        });

        pump_output(&mut writer, &output, &ending, &reader_stopped);
        finished.store(true, Ordering::Release);
        // Wake the reader thread, which may be blocked waiting for input.
        let _ = writer.shutdown(Shutdown::Both);
    });
}

/// Writes queued console output until the supervisor ends the session or
/// the client goes away. Output is best-effort — a slow client loses it
/// rather than stalling the VM — but the terminal frame is not: it lives in
/// `ending` rather than the bounded queue, so a saturated queue delays it
/// until the queued output drains instead of dropping it.
fn pump_output(
    writer: &mut UnixStream,
    output: &Receiver<Server>,
    ending: &OnceLock<Server>,
    reader_stopped: &AtomicBool,
) {
    while !reader_stopped.load(Ordering::Acquire) {
        match output.recv_timeout(WRITE_POLL) {
            Ok(message) => {
                if write_frame(writer, &message).is_err() {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                // Every queued frame has been written; the sender is dropped
                // only after the supervisor records the terminal frame.
                if let Some(message) = ending.get() {
                    let _ = write_frame(writer, message);
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn the_terminal_frame_survives_a_full_output_queue() {
        let (server, client) = UnixStream::pair().unwrap();
        let (sender, receiver) = mpsc::sync_channel(1);
        // A burst that fills the bounded queue right before the exit.
        sender
            .try_send(Server::Output {
                data: b"burst".to_vec(),
            })
            .unwrap();
        let ending = OnceLock::new();
        ending.set(Server::Exit { code: Some(7) }).unwrap();
        drop(sender);

        let stopped = AtomicBool::new(false);
        let handle = std::thread::spawn(move || {
            let mut writer = server;
            pump_output(&mut writer, &receiver, &ending, &stopped);
        });

        let mut reader = client;
        assert_eq!(
            read_frame::<Server>(&mut reader).unwrap(),
            Some(Server::Output {
                data: b"burst".to_vec(),
            })
        );
        assert_eq!(
            read_frame::<Server>(&mut reader).unwrap(),
            Some(Server::Exit { code: Some(7) })
        );
        assert_eq!(read_frame::<Server>(&mut reader).unwrap(), None);
        handle.join().unwrap();
    }
}
