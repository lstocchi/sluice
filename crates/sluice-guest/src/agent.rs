//! Starting the agent as a supervised child on a pseudo-terminal.
//!
//! The agent runs as root inside its own VM; sluice-guest gives it a clean
//! environment, a working directory inside `/work`, a terminal the host can
//! attach to, and a way for the supervisor to see its output and exit code.
//! A PTY (rather than pipes) is what makes an interactive agent such as
//! Claude Code believe it is talking to a terminal, and it is the path
//! `sluice attach` writes keystrokes into.

use anyhow::{Context as _, Result, bail};
use sluice_proto::AgentSpec;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::paths;

const LOG_CHUNK: usize = 16 * 1024;

/// The largest chunk queued for the PTY writer. The line discipline's input
/// buffer is 4 KiB, so a larger write would simply block inside the writer
/// thread.
const INPUT_CHUNK: usize = 4 * 1024;
/// How many input chunks may wait for a busy agent before input is dropped
/// rather than stalling the session.
const INPUT_QUEUE: usize = 64;

/// The agent's terminal and the threads that pump it. The child becomes
/// waitable the instant it exits, but the terminal may still hold output;
/// the session drains the reader before it reports the exit so no final
/// console chunk is sent after `AgentExited`.
pub struct Logs {
    /// The PTY master, kept for resizes. The reader thread owns a clone for
    /// output and the writer thread owns another for input.
    master: Option<Arc<File>>,
    /// Chunks of typed bytes waiting for the writer thread. Bounded, so a
    /// paste that outruns a busy agent cannot grow without limit.
    input: Option<mpsc::SyncSender<Vec<u8>>>,
    done: mpsc::Receiver<()>,
    pending: usize,
    /// Set by [`Logs::drain`] once the exit report is about to go out. The
    /// reader thread emits each chunk under this lock, so output that
    /// arrives after `AgentExited` cannot be mistaken for the next agent
    /// run's.
    closed: Arc<Mutex<bool>>,
}

impl Logs {
    /// A handle with no terminal, for tests that do not start a process.
    #[cfg(test)]
    pub fn empty() -> Self {
        let (_done, done) = mpsc::channel();
        Self {
            master: None,
            input: None,
            done,
            pending: 0,
            closed: Arc::new(Mutex::new(false)),
        }
    }

    /// Queues typed bytes for the agent's terminal. The writer thread does
    /// the blocking `write_all`, so a paste that outruns a busy agent
    /// cannot stall the session's event loop (and the freeze leases it
    /// services). A full queue drops the rest of `data`.
    pub fn write(&self, data: &[u8]) -> std::io::Result<()> {
        let Some(input) = &self.input else {
            return Ok(());
        };
        for chunk in data.chunks(INPUT_CHUNK) {
            match input.try_send(chunk.to_vec()) {
                Ok(()) => {}
                // No writer means the agent's terminal is gone; the agent
                // exited, so there is nothing left to type into.
                Err(mpsc::TrySendError::Disconnected(_)) => return Ok(()),
                Err(mpsc::TrySendError::Full(_)) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "the agent is not reading its terminal",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Resizes the agent's terminal, which also sends `SIGWINCH` so a TUI
    /// redraws at the new size.
    #[allow(unsafe_code)] // one TIOCSWINSZ ioctl, argued inline
    pub fn resize(&self, cols: u16, rows: u16) -> std::io::Result<()> {
        let Some(master) = &self.master else {
            return Ok(());
        };
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: TIOCSWINSZ reads the `winsize` behind the pointer, which
        // is valid for the whole call; the fd is open for `self`'s life.
        let result = unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &raw const size) };
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Waits up to `grace` for the reader thread to reach EOF. A grandchild
    /// that inherited the terminal can hold it open after the agent exits,
    /// so the wait is bounded rather than an unbounded join.
    pub fn drain(&mut self, grace: Duration) {
        let deadline = Instant::now() + grace;
        while self.pending > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match self.done.recv_timeout(remaining) {
                Ok(()) => self.pending -= 1,
                Err(_) => break,
            }
        }
        // Fence off the reader still running: it checks this flag under the
        // same lock before emitting, so once this returns no console chunk
        // can follow `AgentExited`.
        *self
            .closed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    }
}

/// Spawns the agent on a pseudo-terminal and returns its pid and the
/// terminal handle. The `output` callback receives bytes read from the
/// terminal; typed input and resizes travel the other way through
/// [`Logs::write`] and [`Logs::resize`]. The session reaps the child (and
/// any orphan reparented to PID 1) through its own `waitpid` loop.
#[allow(unsafe_code)] // setsid/TIOCSCTTY in the child, argued inline
pub fn start<L>(spec: &AgentSpec, output: L) -> Result<(u32, Logs)>
where
    L: Fn(Vec<u8>) + Send + Sync + 'static,
{
    if spec.command.is_empty() {
        bail!("agent command is empty");
    }
    let cwd = Path::new(&spec.cwd);
    // `Path::starts_with` is lexical and would accept `/work/../etc`, so
    // reuse the component-aware check the boot path validation uses.
    if !paths::is_work_path(&spec.cwd) || !cwd.is_dir() {
        bail!(
            "agent working directory is not a directory under {}: {}",
            sluice_proto::WORK_MOUNT_POINT,
            spec.cwd
        );
    }

    let (master, slave) = open_pty()?;
    let slave_stdin = slave
        .try_clone()
        .context("cannot duplicate the agent's terminal")?;
    let slave_stdout = slave
        .try_clone()
        .context("cannot duplicate the agent's terminal")?;

    let mut command = Command::new(&spec.command[0]);
    command.args(&spec.command[1..]);
    command.current_dir(cwd);
    command.env_clear();
    command
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", "/root")
        // The agent is on a real PTY; a TUI needs a capable TERM to draw
        // and to emit colour.
        .env("TERM", "xterm-256color");
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    command
        .stdin(Stdio::from(slave_stdin))
        .stdout(Stdio::from(slave_stdout))
        .stderr(Stdio::from(slave));
    // Make the PTY the agent's controlling terminal so a TUI sees a TTY
    // and Ctrl-C reaches its foreground process group. `setsid` also makes
    // the agent a new session and process-group leader, which is what
    // `terminate` signals with `kill(-pid)`; it replaces `process_group(0)`
    // because a process-group leader cannot call setsid.
    // SAFETY: setsid(2) and one TIOCSCTTY ioctl(2) are async-signal-safe
    // and touch no Rust state.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = command
        .spawn()
        .with_context(|| format!("cannot start the agent: {:?}", spec.command))?;
    let pid = child.id();

    let master = Arc::new(master);
    let output = Arc::new(output);
    // Input gets its own thread: `write_all` to a PTY blocks once the line
    // discipline's buffer is full, and blocking here would starve the
    // session's event loop (freezes, thaws and power-off included).
    let (input, input_rx) = mpsc::sync_channel::<Vec<u8>>(INPUT_QUEUE);
    spawn_writer(Arc::clone(&master), input_rx);
    let (done, done_rx) = mpsc::channel();
    let closed = Arc::new(Mutex::new(false));
    let reader_master = Arc::clone(&master);
    let reader_closed = Arc::clone(&closed);
    thread::spawn(move || {
        let mut buffer = vec![0u8; LOG_CHUNK];
        let mut reader: &File = &reader_master;
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    // Emit under the lock so `Logs::drain` can fence off a
                    // chunk that would otherwise arrive after the exit report.
                    let closed = reader_closed
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if *closed {
                        break;
                    }
                    output(buffer[..read].to_vec());
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                // Linux reports EIO once the last copy of the slave closes,
                // which is when the agent and everything it spawned exit.
                Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                Err(error) => {
                    eprintln!("sluice-guest: cannot read the agent terminal: {error}");
                    break;
                }
            }
        }
        let _ = done.send(());
    });
    // `child` is not waited on here: the session's reaper owns waitpid, so
    // it could otherwise race that call and lose the exit status. Dropping
    // `Child` neither waits nor kills.
    Ok((
        pid,
        Logs {
            master: Some(master),
            input: Some(input),
            done: done_rx,
            pending: 1,
            closed,
        },
    ))
}

/// Owns the blocking writes to the terminal, so the session's event loop
/// only ever queues a chunk.
fn spawn_writer(master: Arc<File>, input: mpsc::Receiver<Vec<u8>>) {
    thread::spawn(move || {
        let mut writer: &File = &master;
        while let Ok(data) = input.recv() {
            if let Err(error) = writer.write_all(&data) {
                // EIO means every copy of the slave closed: the agent
                // exited. Anything else is worth a line in the guest log.
                if error.raw_os_error() != Some(libc::EIO) {
                    eprintln!("sluice-guest: cannot write to the agent terminal: {error}");
                }
                break;
            }
        }
    });
}

/// Opens a pseudo-terminal sized 80x24. The attach client sends the real
/// size as soon as it connects.
#[allow(unsafe_code)] // openpty, two from_raw_fd and two fcntl calls, argued inline
fn open_pty() -> Result<(File, File)> {
    let mut master = -1;
    let mut slave = -1;
    let size = libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: openpty writes the two fds and reads the winsize; the name
    // and termios pointers are null, which openpty allows.
    let result = unsafe {
        libc::openpty(
            &raw mut master,
            &raw mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &raw const size,
        )
    };
    if result < 0 {
        bail!(
            "cannot open a pseudo-terminal: {}",
            std::io::Error::last_os_error()
        );
    }
    // SAFETY: on success openpty returned two open fds that this process
    // owns; nothing else holds them.
    let master = unsafe { File::from_raw_fd(master) };
    let slave = unsafe { File::from_raw_fd(slave) };
    // openpty does not set close-on-exec. Without it the agent inherits the
    // master (and the originals of its stdio fds) across `execve`, giving it
    // a handle on its own terminal. `try_clone` duplicates with
    // F_DUPFD_CLOEXEC, and `dup2` onto 0/1/2 clears the flag there, which is
    // exactly what the child needs.
    for file in [&master, &slave] {
        // SAFETY: F_SETFD only writes this descriptor's flag word; each fd
        // stays open for as long as its `File`.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            bail!(
                "cannot set close-on-exec on the pseudo-terminal: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    Ok((master, slave))
}

/// Asks the agent's whole process group to terminate. The session waits
/// briefly, then kills whatever is left and powers off regardless: a stuck
/// agent must not keep the VM alive.
#[allow(unsafe_code)] // one kill(2) call, with its safety argument below
pub fn terminate(pid: u32) {
    let Ok(group) = i32::try_from(pid) else {
        return;
    };
    // SAFETY: kill(2) with a negated pid signals the process group led by
    // `pid` (the agent is a session leader from `setsid` in `start`); a
    // stale id simply fails with ESRCH.
    unsafe { libc::kill(-group, libc::SIGTERM) };
}

/// Kills every process left in the guest. Only safe when this process is
/// PID 1 of its PID namespace, which the caller checks: elsewhere the
/// signal would reach unrelated processes.
#[allow(unsafe_code)] // one kill(2) call, with its safety argument below
pub fn kill_all() {
    // SAFETY: kill(-1, SIGKILL) signals every process the caller may signal,
    // except PID 1 (the caller itself), so it cannot kill the guest. Kernel
    // threads ignore SIGKILL.
    unsafe { libc::kill(-1, libc::SIGKILL) };
}

/// Reaps the children killed by [`kill_all`], including grandchildren that
/// were reparented to this process, until none is left or `timeout` passes.
/// As PID 1 nothing else reaps them.
#[allow(unsafe_code)] // one waitpid(2) call, with its safety argument below
pub fn reap_until_gone(timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        // Drain every child that has already exited. WNOHANG returns 0 while
        // live children remain, and -1 with ECHILD once none is left. That
        // is the only reliable liveness check: `kill(-1, 0)` succeeds as
        // long as any process exists, and inside the VM the kernel threads
        // are not our children (they belong to kthreadd, PID 2), so it
        // would never report a childless PID 1.
        let mut no_children = false;
        loop {
            // SAFETY: waitpid(2) with WNOHANG never blocks; a null status
            // pointer asks the kernel to discard the exit status.
            let pid = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
            if pid > 0 {
                continue;
            }
            if pid == 0 {
                break; // children remain, but none has exited yet
            }
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ECHILD) => no_children = true,
                _ => return,
            }
            break;
        }
        if no_children || Instant::now() >= deadline {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
}
