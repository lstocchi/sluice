//! Starting gvproxy per sandbox and stopping it on shutdown.
//!
//! The policy is rendered into a YAML file beside the sandbox; gvproxy is
//! started with `-config`. A start that never creates the qemu socket (the
//! endpoint libkrun connects to) is a failure, not a silent VM without
//! networking.

use anyhow::{Context as _, Result, bail};
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::egress::{GvproxyPaths, Policy, render_config};
use crate::paths::SluiceHome;
use crate::state::Sandbox;
use crate::util::atomic_write;

/// A running network backend.
pub trait NetworkProcess: Send {
    /// Stops the backend and releases its sockets.
    fn stop(&mut self);
}

/// Starts the network for one sandbox.
pub trait NetworkLauncher: Send + Sync {
    fn start(
        &self,
        home: &SluiceHome,
        sandbox: &Sandbox,
        policy: &Policy,
    ) -> Result<Box<dyn NetworkProcess>>;
}

impl<T: NetworkLauncher + ?Sized> NetworkLauncher for std::sync::Arc<T> {
    fn start(
        &self,
        home: &SluiceHome,
        sandbox: &Sandbox,
        policy: &Policy,
    ) -> Result<Box<dyn NetworkProcess>> {
        (**self).start(home, sandbox, policy)
    }
}

/// The real launcher.
pub struct GvproxyLauncher {
    program: PathBuf,
    startup_timeout: Duration,
}

impl GvproxyLauncher {
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            startup_timeout: Duration::from_secs(5),
        }
    }

    /// Uses `$SLUICE_GVPROXY` when set, otherwise `gvproxy` from `PATH`.
    #[must_use]
    pub fn from_env() -> Self {
        let program = std::env::var_os("SLUICE_GVPROXY")
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from("gvproxy"), PathBuf::from);
        Self::new(program)
    }
}

impl NetworkLauncher for GvproxyLauncher {
    fn start(
        &self,
        home: &SluiceHome,
        sandbox: &Sandbox,
        policy: &Policy,
    ) -> Result<Box<dyn NetworkProcess>> {
        let name = &sandbox.name;
        let paths = GvproxyPaths {
            qemu_socket: home.gvproxy_qemu_socket(name),
            services_socket: home.gvproxy_services_socket(name),
        };
        let config = render_config(&paths, policy);
        atomic_write(&home.gvproxy_config(name), config.as_bytes())?;
        super::socket::remove(&paths.qemu_socket)?;
        super::socket::remove(&paths.services_socket)?;

        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(home.gvproxy_log(name))
            .context("cannot open the gvproxy log")?;
        let mut child = Command::new(&self.program)
            .arg("-config")
            .arg(home.gvproxy_config(name))
            .stdin(Stdio::null())
            .stdout(log.try_clone().context("cannot clone the gvproxy log")?)
            .stderr(log)
            .spawn()
            .with_context(|| {
                format!(
                    "cannot run gvproxy ({}); install a #687 build or set SLUICE_GVPROXY",
                    self.program.display()
                )
            })?;

        let deadline = Instant::now() + self.startup_timeout;
        loop {
            if paths.qemu_socket.exists() {
                return Ok(Box::new(GvproxyProcess {
                    child,
                    socket: paths.qemu_socket,
                    services: paths.services_socket,
                }));
            }
            if let Some(status) = child
                .try_wait()
                .context("cannot check the gvproxy process")?
            {
                return Err(anyhow::anyhow!(
                    "gvproxy exited with {status} before creating {}; see {}",
                    paths.qemu_socket.display(),
                    home.gvproxy_log(name).display()
                ));
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!(
                    "gvproxy did not create {} within {:?}; see {}",
                    paths.qemu_socket.display(),
                    self.startup_timeout,
                    home.gvproxy_log(name).display()
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

struct GvproxyProcess {
    child: Child,
    socket: PathBuf,
    services: PathBuf,
}

impl NetworkProcess for GvproxyProcess {
    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = super::socket::remove(&self.socket);
        let _ = super::socket::remove(&self.services);
    }
}

/// A launcher for tests and for running without networking.
#[cfg(test)]
pub struct NoopLauncher {
    pub starts: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl Default for NoopLauncher {
    fn default() -> Self {
        Self {
            starts: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

#[cfg(test)]
impl NetworkLauncher for NoopLauncher {
    fn start(
        &self,
        _home: &SluiceHome,
        _sandbox: &Sandbox,
        _policy: &Policy,
    ) -> Result<Box<dyn NetworkProcess>> {
        self.starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Box::new(NoopProcess))
    }
}

#[cfg(test)]
struct NoopProcess;

#[cfg(test)]
impl NetworkProcess for NoopProcess {
    fn stop(&mut self) {}
}
