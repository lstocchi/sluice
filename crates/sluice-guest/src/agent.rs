//! Starting the agent as a supervised child and streaming its output.
//!
//! The agent runs as root inside its own VM; sluice-guest only gives it a
//! clean environment, a working directory inside `/work`, and a way for
//! the supervisor to see its output and exit code.

use anyhow::{Context as _, Result, bail};
use sluice_proto::{AgentSpec, LogStream};
use std::io::Read;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::paths;

const LOG_CHUNK: usize = 16 * 1024;

/// Completion handles for the agent's two output pumps. The child becomes
/// waitable the instant it exits, but its pipe buffers may still hold
/// output; the session drains these before it reports the exit so no final
/// log line is sent after `AgentExited`.
pub struct Logs {
    done: mpsc::Receiver<()>,
    pending: usize,
    /// Set by [`Logs::drain`] once the exit report is about to go out. A
    /// pump emits each chunk under this lock, so a pipe held open by a
    /// lingering grandchild cannot inject stale output after `AgentExited`
    /// or into the next agent run.
    closed: Arc<Mutex<bool>>,
}

impl Logs {
    /// A handle with no pumps, for tests that do not start a process.
    #[cfg(test)]
    pub fn empty() -> Self {
        let (_done, done) = mpsc::channel();
        Self {
            done,
            pending: 0,
            closed: Arc::new(Mutex::new(false)),
        }
    }

    /// Waits up to `grace` for every pump to reach EOF. A grandchild that
    /// inherited stdout/stderr can hold a pipe open after the agent exits,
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
        // Fence off any pump still reading: it checks this flag under the
        // same lock before emitting, so once this returns no `Log` frame can
        // follow `AgentExited`.
        *self
            .closed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    }
}

/// Spawns the agent and returns its pid and output-pump handles. The `log`
/// callback receives stdout/stderr chunks. The session reaps the child (and
/// any orphan reparented to PID 1) through its own `waitpid` loop.
pub fn start<L>(spec: &AgentSpec, log: L) -> Result<(u32, Logs)>
where
    L: Fn(LogStream, Vec<u8>) + Send + Sync + 'static,
{
    if spec.command.is_empty() {
        bail!("agent command is empty");
    }
    let cwd = Path::new(&spec.cwd);
    // `Path::starts_with` is lexical and would accept `/work/../etc`, so
    // reuse the component-aware check the boot path validation uses.
    if !paths::is_work_path(&spec.cwd) || !cwd.is_dir() {
        bail!(
            "agent working directory is not a directory under /work: {}",
            spec.cwd
        );
    }

    let mut command = Command::new(&spec.command[0]);
    command.args(&spec.command[1..]);
    command.current_dir(cwd);
    command.env_clear();
    command
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", "/root")
        .env("TERM", "dumb");
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Put the agent in its own process group so terminate() can signal the
    // shells and language servers it spawns, not just the agent itself.
    command.process_group(0);

    let mut child = command
        .spawn()
        .with_context(|| format!("cannot start the agent: {:?}", spec.command))?;
    let pid = child.id();

    let log = Arc::new(log);
    let (done, done_rx) = mpsc::channel();
    let closed = Arc::new(Mutex::new(false));
    let mut pending = 0;
    if let Some(stdout) = child.stdout.take() {
        spawn_pump(
            stdout,
            LogStream::Stdout,
            log.clone(),
            done.clone(),
            closed.clone(),
        );
        pending += 1;
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_pump(stderr, LogStream::Stderr, log, done.clone(), closed.clone());
        pending += 1;
    }
    // Dropping the original sender lets `recv_timeout` see a disconnect if a
    // pump thread somehow never signals completion.
    drop(done);
    // `child` is not waited on here: the session's reaper owns waitpid, so
    // it could otherwise race that call and lose the exit status. Dropping
    // `Child` neither waits nor kills.
    Ok((
        pid,
        Logs {
            done: done_rx,
            pending,
            closed,
        },
    ))
}

fn spawn_pump<R: Read + Send + 'static>(
    mut reader: R,
    stream: LogStream,
    log: Arc<impl Fn(LogStream, Vec<u8>) + Send + Sync + 'static>,
    done: mpsc::Sender<()>,
    closed: Arc<Mutex<bool>>,
) {
    thread::spawn(move || {
        let mut buffer = vec![0u8; LOG_CHUNK];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    // Emit under the lock so `Logs::drain` can fence off a
                    // chunk that would otherwise arrive after the exit report.
                    let closed = closed
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if *closed {
                        break;
                    }
                    log(stream, buffer[..read].to_vec());
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => {
                    eprintln!("sluice-guest: cannot read agent output: {error}");
                    break;
                }
            }
        }
        let _ = done.send(());
    });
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
    // `pid` (the agent was started with process_group(0)); a stale id simply
    // fails with ESRCH.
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
