//! Running a short-lived child to completion while PID 1's reaper is active.
//!
//! As PID 1, the session's reaper thread blocks in `waitpid(-1)` and so
//! collects *every* child that exits. [`Command::output`] waits on its own
//! child's pid, and loses the race whenever the reaper gets there first:
//! the exit status is gone and `waitpid(pid)` fails with `ECHILD`.
//!
//! [`output`] avoids the race by never calling `waitpid` itself. It
//! registers the child's pid before the reaper can look it up, and the
//! reaper hands the status back through [`deliver`]. Until the reaper has
//! started (and on a non-Linux test host, where there is none) [`output`]
//! is plain [`Command::output`].

use std::io;
use std::process::{Command, Output};

#[cfg(target_os = "linux")]
use std::sync::Mutex;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::mpsc::{self, Sender};

/// Whether the reaper is running, so a child's status reaches [`deliver`].
#[cfg(target_os = "linux")]
static REAPER_ACTIVE: AtomicBool = AtomicBool::new(false);

/// The pids [`output`] waits on, with where their raw wait status goes.
///
/// [`output`] holds the lock from `spawn` until the pid is registered, and
/// the reaper takes it before looking a reaped pid up, so a child that
/// exits immediately is still found.
#[cfg(target_os = "linux")]
static WAITERS: Mutex<Vec<(u32, Sender<i32>)>> = Mutex::new(Vec::new());

/// Called by the reaper once, before its first `waitpid`.
#[cfg(target_os = "linux")]
pub fn reaper_started() {
    REAPER_ACTIVE.store(true, Ordering::SeqCst);
}

/// Called when the reaper stops. Every pending [`output`] fails rather than
/// waiting for a status that will never come, and later calls wait on
/// their own child again.
#[cfg(target_os = "linux")]
pub fn reaper_stopped() {
    REAPER_ACTIVE.store(false, Ordering::SeqCst);
    WAITERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

/// Called by the reaper for every reaped pid. Returns `true` when an
/// [`output`] call owned the child and now has its raw wait status.
#[cfg(target_os = "linux")]
pub fn deliver(pid: u32, status: i32) -> bool {
    let mut waiters = WAITERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(index) = waiters.iter().position(|(waiting, _)| *waiting == pid) else {
        return false;
    };
    let (_, sender) = waiters.swap_remove(index);
    // A waiter that gave up has nothing left to tell; the child is reaped
    // either way.
    let _ = sender.send(status);
    true
}

/// [`Command::output`], safe to call while the reaper runs. Standard input
/// is always the null device; standard output and error are captured.
#[cfg(target_os = "linux")]
pub fn output(command: &mut Command) -> io::Result<Output> {
    use std::io::Read as _;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{ExitStatus, Stdio};

    if !REAPER_ACTIVE.load(Ordering::SeqCst) {
        return command.output();
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (status_tx, status_rx) = mpsc::channel();
    let mut child = {
        let mut waiters = WAITERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let child = command.spawn()?;
        waiters.push((child.id(), status_tx));
        child
    };

    // Both pipes are drained at once, or a child filling one while this
    // thread blocks on the other would never exit.
    let stderr = child.stderr.take();
    let stderr_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut stderr) = stderr {
            let _ = stderr.read_to_end(&mut bytes);
        }
        bytes
    });
    let mut stdout = Vec::new();
    let stdout_result = match child.stdout.take() {
        Some(mut pipe) => pipe.read_to_end(&mut stdout).map(|_| ()),
        None => Ok(()),
    };
    let stderr = stderr_reader.join().unwrap_or_default();

    // The pid stays registered until the reaper delivers it, so this
    // always returns once the child has exited.
    let raw = status_rx
        .recv()
        .map_err(|_| io::Error::other("the reaper stopped before the child's exit was reported"))?;
    stdout_result?;
    Ok(Output {
        status: ExitStatus::from_raw(raw),
        stdout,
        stderr,
    })
}

/// Without a PID 1 reaper there is no race.
#[cfg(not(target_os = "linux"))]
pub fn output(command: &mut Command) -> io::Result<Output> {
    command.output()
}
