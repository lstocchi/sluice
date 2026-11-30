//! The VMM child boundary and the exit-code table from D7.
//!
//! A VM is a separate process because libkrun's `run` takes over its
//! process. The supervisor reads the child's exit status to tell power-off,
//! reboot and a crash apart.
//!
//! The libkrun 2.0 binding itself is the next change. Until it lands the
//! child reports what it would configure and exits non-zero, which the
//! table correctly classifies as a crash.

use anyhow::{Context as _, Result, bail};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::sync::mpsc::Sender;

use crate::paths::SluiceHome;
use crate::state::Sandbox;

/// The exit code a guest reboot produces. Chosen inside the u8 range
/// `krun_set_reset_exit_code` accepts and outside 0 and 1.
pub const RESET_EXIT_CODE: i32 = 75;

/// What a VMM child exit means (the D7 table).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitKind {
    /// Clean guest power-off.
    PowerOff,
    /// The guest reset; restart on the same disks.
    Reboot,
    /// Anything else, including a signal or an unreadable status.
    Crash,
}

/// Classifies a child exit code. `None` is a signal or an unavailable
/// status on platforms that cannot report one.
#[must_use]
pub fn classify_exit(code: Option<i32>) -> ExitKind {
    match code {
        Some(0) => ExitKind::PowerOff,
        Some(RESET_EXIT_CODE) => ExitKind::Reboot,
        _ => ExitKind::Crash,
    }
}

/// One running VMM child.
pub struct VmmProcess {
    stopper: Box<dyn Fn() + Send + Sync>,
    killer: Box<dyn Fn() + Send + Sync>,
}

impl VmmProcess {
    /// Asks the child to stop. Power-off through the guest channel lands
    /// with the libkrun binding; until then this terminates the child.
    pub fn stop(&self) {
        (self.stopper)();
    }

    /// Kills the child outright. The supervisor uses it when a stop does
    /// not produce an exit within the grace period.
    pub fn kill(&self) {
        (self.killer)();
    }
}

/// Starts VMM children and reports their exit codes on `events`.
pub trait VmmRunner: Send + Sync {
    fn start(
        &self,
        home: &SluiceHome,
        sandbox: &Sandbox,
        events: Sender<Option<i32>>,
    ) -> Result<VmmProcess>;
}

impl<T: VmmRunner + ?Sized> VmmRunner for Arc<T> {
    fn start(
        &self,
        home: &SluiceHome,
        sandbox: &Sandbox,
        events: Sender<Option<i32>>,
    ) -> Result<VmmProcess> {
        (**self).start(home, sandbox, events)
    }
}

/// Spawns `sluice __vmm`, or `$SLUICE_VMM` for a manual fake.
pub struct ExternalVmm {
    program: Option<PathBuf>,
}

impl ExternalVmm {
    /// Uses `$SLUICE_VMM` when set, otherwise this binary's hidden
    /// `__vmm` subcommand.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            program: std::env::var_os("SLUICE_VMM")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
        }
    }
}

impl VmmRunner for ExternalVmm {
    fn start(
        &self,
        home: &SluiceHome,
        sandbox: &Sandbox,
        events: Sender<Option<i32>>,
    ) -> Result<VmmProcess> {
        let name = &sandbox.name;
        let (program, args): (PathBuf, Vec<OsString>) = if let Some(program) = &self.program {
            (
                program.clone(),
                vec![
                    OsString::from(name.as_str()),
                    home.root_image(name).into_os_string(),
                    home.work_image(name).into_os_string(),
                    OsString::from(sandbox.label.as_str()),
                ],
            )
        } else {
            let exe = std::env::current_exe().context("cannot find the sluice executable")?;
            let mut args = Vec::new();
            // The supervisor may have been started with an explicit
            // `--home` that is not in the environment; without forwarding
            // it, the child resolves the default layout instead and cannot
            // find the sandbox.
            if let Some(root) = home.root_override() {
                args.push(OsString::from("--home"));
                args.push(root.as_os_str().to_os_string());
            }
            args.push(OsString::from("__vmm"));
            args.push(OsString::from(name.as_str()));
            (exe, args)
        };
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(home.vmm_log(name))
            .context("cannot open the VMM log")?;
        let mut child = Command::new(&program)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(log.try_clone().context("cannot clone the VMM log")?)
            .stderr(log)
            .spawn()
            .with_context(|| format!("cannot start the VMM child {}", program.display()))?;
        let pid = child.id();
        std::thread::spawn(move || {
            let code = child.wait().ok().and_then(|status| status.code());
            let _ = events.send(code);
        });
        Ok(VmmProcess {
            stopper: Box::new(move || super::socket::terminate(pid)),
            killer: Box::new(move || super::socket::kill(pid)),
        })
    }
}

/// The hidden `__vmm` child. The libkrun binding is the next change, so
/// this reports the planned configuration and fails.
pub fn run(home: &SluiceHome, sandbox: &Sandbox) -> Result<()> {
    let root = home.root_image(&sandbox.name);
    let work = home.work_image(&sandbox.name);
    let qemu = home.gvproxy_qemu_socket(&sandbox.name);
    bail!(
        "the libkrun 2.0 VMM child is not wired yet (next change). \
         Planned configuration: root disk {} (raw, read sharing), work disk {} (raw, never an overlay), \
         vsock TSI off, one virtio-net on unix stream {}, reset exit code {}, \
         disks and resources from sandbox.toml",
        root.display(),
        work.display(),
        qemu.display(),
        RESET_EXIT_CODE
    )
}

/// A VMM runner for runtime tests: records starts and lets the test raise
/// exit codes.
#[cfg(test)]
#[derive(Default)]
pub struct FakeVmm {
    events: Mutex<Vec<Sender<Option<i32>>>>,
    starts: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl FakeVmm {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn starts(&self) -> usize {
        self.starts.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Sends an exit code as the most recently started child.
    pub fn exit(&self, code: Option<i32>) -> bool {
        let events = self.events.lock().unwrap();
        events
            .last()
            .is_some_and(|sender| sender.send(code).is_ok())
    }
}

#[cfg(test)]
impl VmmRunner for FakeVmm {
    fn start(
        &self,
        _home: &SluiceHome,
        _sandbox: &Sandbox,
        events: Sender<Option<i32>>,
    ) -> Result<VmmProcess> {
        self.starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.events.lock().unwrap().push(events.clone());
        // Both a stop and a kill produce a power-off exit, so the
        // supervisor's wait for the child does not block the tests, even
        // through the kill escalation.
        let stop_events = events.clone();
        Ok(VmmProcess {
            stopper: Box::new(move || {
                let _ = stop_events.send(Some(0));
            }),
            killer: Box::new(move || {
                let _ = events.send(Some(0));
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exit_code_table_matches_d7() {
        assert_eq!(classify_exit(Some(0)), ExitKind::PowerOff);
        assert_eq!(classify_exit(Some(RESET_EXIT_CODE)), ExitKind::Reboot);
        assert_eq!(classify_exit(Some(1)), ExitKind::Crash);
        assert_eq!(classify_exit(None), ExitKind::Crash);
        assert_eq!(classify_exit(Some(0x4000_0000 + 9)), ExitKind::Crash);
    }

    #[test]
    fn the_reset_code_is_inside_the_uint8_range() {
        assert!(u8::try_from(RESET_EXIT_CODE).is_ok());
        assert_ne!(RESET_EXIT_CODE, 0);
    }
}
