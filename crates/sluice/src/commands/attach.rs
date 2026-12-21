//! `sluice attach`: an interactive terminal on the running agent.
//!
//! The supervisor owns the guest PTY, so this command only bridges the
//! local terminal to it: raw keystrokes go out, terminal output comes back.
//! Ctrl-] detaches without stopping the VM.

use anyhow::{Context as _, Result, bail};
use sluice_proto::attach::{Client, Server};
use sluice_proto::rpc::{Request, Response};
use sluice_proto::{read_frame, write_frame};
use std::io::{BufReader, Read};
use std::net::Shutdown;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use crate::context::Context;
use crate::supervisor::socket;
use crate::terminal;

/// The byte that detaches the client: Ctrl-] is the traditional telnet
/// escape and is rarely needed by an interactive agent.
const DETACH_KEY: u8 = 0x1d;

/// How often the local terminal size is checked while attached.
const RESIZE_POLL: Duration = Duration::from_millis(250);

/// The writer thread's queue. Keeping one owner for the socket's write side
/// means stdin and resize frames can never interleave inside a frame.
enum Outgoing {
    Client(Client),
    Detach,
}

/// Attaches the local terminal to `name`'s running agent.
///
/// A session that ends normally returns `Ok` even when the agent's own exit
/// code was non-zero: the code is in the closing banner, and this command's
/// status describes the attach session, not a command it ran.
pub fn run(ctx: &Context, name: &str) -> Result<()> {
    ctx.store.load(name)?;
    let socket_path = ctx.home.supervisor_socket(name);
    let (cols, rows) = terminal::size().unwrap_or(terminal::DEFAULT_SIZE);

    // No read timeout: an idle console waits for the agent indefinitely.
    let stream = socket::UnixStream::connect(&socket_path)
        .with_context(|| format!("cannot connect to {}", socket_path.display()))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut writer_stream = stream
        .try_clone()
        .context("cannot duplicate the supervisor connection")?;
    let mut reader = BufReader::new(stream);
    request_attach(&mut writer_stream, &mut reader, cols, rows)?;

    let raw: Option<terminal::RawMode> = terminal::enable()?;
    let detached = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let (outgoing, outgoing_rx) = mpsc::channel::<Outgoing>();
    spawn_writer(writer_stream, outgoing_rx);
    spawn_stdin(outgoing.clone(), Arc::clone(&detached));
    spawn_resize(outgoing.clone(), Arc::clone(&stop), (cols, rows));

    let outcome = pump(&mut reader, &mut std::io::stdout());
    let was_detached = detached.load(Ordering::Acquire);
    stop.store(true, Ordering::Release);
    // The writer exits when the channel closes; the stdin thread may still
    // be blocked on a terminal read, so it is left to process exit.
    drop(outgoing);

    // Print while the terminal is still raw so the line ending is written
    // literally, and on stderr so a redirected stdout carries the agent's
    // bytes only.
    match &outcome {
        Ok(Outcome::Exited(code)) => eprintln!(
            "\r\n[agent exited with {}]",
            (*code).map_or_else(|| "no status".to_owned(), |code| format!("code {code}"))
        ),
        // A deliberate `sluice stop` is not an error: exiting cleanly (and
        // with status 0) lets a Windows console window opened by `start`
        // close on its own instead of holding on `--hold-on-error`.
        Ok(Outcome::Stopped) => eprintln!("\r\n[sandbox stopped]"),
        // Detaching shuts the socket down locally; Windows reports the
        // reader's aborted connection as an error rather than EOF.
        Ok(Outcome::Closed) | Err(_) if was_detached => {
            eprintln!("\r\n[detached; the agent keeps running]");
        }
        Ok(Outcome::Closed) => eprintln!("\r\n[console closed]"),
        Err(_) => {}
    }
    drop(raw);
    outcome?;
    Ok(())
}

/// Sends the attach request and checks the supervisor accepted it.
fn request_attach(
    writer: &mut impl std::io::Write,
    reader: &mut impl Read,
    cols: u16,
    rows: u16,
) -> Result<()> {
    write_frame(writer, &Request::Attach { cols, rows })
        .context("cannot send the attach request to the supervisor")?;
    match read_frame::<Response>(reader).context("cannot read the supervisor's reply")? {
        Some(Response::Ok { .. }) => Ok(()),
        Some(Response::Error { message }) => bail!("{message}"),
        Some(Response::Status(_)) => bail!("unexpected status reply to an attach request"),
        None => bail!("the supervisor closed the connection before replying"),
    }
}

/// Owns the socket's write side for stdin and resize frames.
fn spawn_writer(mut writer: socket::UnixStream, outgoing: Receiver<Outgoing>) {
    std::thread::spawn(move || {
        while let Ok(item) = outgoing.recv() {
            match item {
                Outgoing::Client(message) => {
                    if write_frame(&mut writer, &message).is_err() {
                        break;
                    }
                }
                Outgoing::Detach => {
                    // Tell the supervisor this is an intentional detach
                    // rather than a dropped connection before closing.
                    let _ = write_frame(&mut writer, &Client::Detach);
                    let _ = writer.shutdown(Shutdown::Both);
                    break;
                }
            }
        }
    });
}

/// Reads the local terminal and forwards it to the guest. Ctrl-] ends the
/// session without touching the agent.
fn spawn_stdin(outgoing: Sender<Outgoing>, detached: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buffer = [0u8; 4096];
        loop {
            match stdin.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    let data = &buffer[..read];
                    if let Some(index) = data.iter().position(|byte| *byte == DETACH_KEY) {
                        if index > 0 {
                            let _ = outgoing.send(Outgoing::Client(Client::Input {
                                data: data[..index].to_vec(),
                            }));
                        }
                        detached.store(true, Ordering::Release);
                        let _ = outgoing.send(Outgoing::Detach);
                        break;
                    }
                    let _ = outgoing.send(Outgoing::Client(Client::Input {
                        data: data.to_vec(),
                    }));
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    });
}

/// Reports local terminal resizes to the guest.
fn spawn_resize(outgoing: Sender<Outgoing>, stop: Arc<AtomicBool>, initial: (u16, u16)) {
    std::thread::spawn(move || {
        let mut last = initial;
        while !stop.load(Ordering::Acquire) {
            std::thread::sleep(RESIZE_POLL);
            if let Some(size) = terminal::size()
                && size != last
            {
                last = size;
                let _ = outgoing.send(Outgoing::Client(Client::Resize {
                    cols: size.0,
                    rows: size.1,
                }));
            }
        }
    });
}

/// How an attached session ended.
#[derive(Debug)]
enum Outcome {
    Exited(Option<i32>),
    /// The sandbox was stopped through `sluice stop`.
    Stopped,
    Closed,
}

/// Copies the agent's terminal output to `output` until the session ends.
fn pump(reader: &mut impl Read, output: &mut impl std::io::Write) -> Result<Outcome> {
    loop {
        match read_frame::<Server>(reader) {
            Ok(Some(Server::Output { data })) => {
                output
                    .write_all(&data)
                    .context("cannot write to the terminal")?;
                output.flush().context("cannot flush the terminal")?;
            }
            Ok(Some(Server::Exit { code })) => return Ok(Outcome::Exited(code)),
            Ok(Some(Server::Stopped)) => return Ok(Outcome::Stopped),
            Ok(Some(Server::Error { message })) => bail!("{message}"),
            Ok(None) => return Ok(Outcome::Closed),
            Err(error) => return Err(error).context("cannot read the agent console"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_attach_accepts_ok_and_reports_refusals() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &Response::ok("attached")).unwrap();
        let mut writer = Vec::new();
        request_attach(&mut writer, &mut wire.as_slice(), 80, 24).unwrap();
        assert_eq!(
            read_frame::<Request>(&mut writer.as_slice()).unwrap(),
            Some(Request::Attach { cols: 80, rows: 24 })
        );

        let mut wire = Vec::new();
        write_frame(&mut wire, &Response::error("another client is attached")).unwrap();
        let error = request_attach(&mut Vec::new(), &mut wire.as_slice(), 80, 24).unwrap_err();
        assert!(
            error.to_string().contains("another client is attached"),
            "{error}"
        );

        let error = request_attach(&mut Vec::new(), &mut [].as_slice(), 80, 24).unwrap_err();
        assert!(
            error.to_string().contains("closed the connection"),
            "{error}"
        );
    }

    #[test]
    fn pump_copies_output_and_reports_exit_closed_and_error() {
        let mut wire = Vec::new();
        write_frame(
            &mut wire,
            &Server::Output {
                data: b"hello".to_vec(),
            },
        )
        .unwrap();
        write_frame(&mut wire, &Server::Exit { code: Some(3) }).unwrap();
        let mut output = Vec::new();
        let outcome = pump(&mut wire.as_slice(), &mut output).unwrap();
        assert!(matches!(outcome, Outcome::Exited(Some(3))));
        assert_eq!(output, b"hello");

        let mut wire = Vec::new();
        write_frame(&mut wire, &Server::Stopped).unwrap();
        let outcome = pump(&mut wire.as_slice(), &mut Vec::new()).unwrap();
        assert!(matches!(outcome, Outcome::Stopped));

        let mut wire = Vec::new();
        write_frame(
            &mut wire,
            &Server::Error {
                message: "the VM stopped".to_owned(),
            },
        )
        .unwrap();
        let error = pump(&mut wire.as_slice(), &mut Vec::new()).unwrap_err();
        assert!(error.to_string().contains("the VM stopped"), "{error}");

        let outcome = pump(&mut [].as_slice(), &mut Vec::new()).unwrap();
        assert!(matches!(outcome, Outcome::Closed));
    }
}
