//! Starting gvproxy per sandbox and stopping it on shutdown.
//!
//! The policy is rendered into a YAML file beside the sandbox; gvproxy is
//! started with `-config`. A start that never creates the qemu socket (the
//! endpoint libkrun connects to) is a failure, not a silent VM without
//! networking.

use anyhow::{Context as _, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::egress::{GvproxyPaths, Policy, render_config};
use crate::gvproxy_api::{EgressAdmin as _, FilterApi};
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

        let mut child = spawn_gvproxy(&self.program, home, name)?;

        let deadline = Instant::now() + self.startup_timeout;
        // A probe that failed because gvproxy had not reached `listen`
        // yet is retried; keeping the last error lets the timeout report
        // the real reason instead of a missing socket.
        let mut last_probe_error = None;
        loop {
            if paths.qemu_socket.exists() {
                if policy.is_disabled() {
                    return Ok(Box::new(GvproxyProcess {
                        child,
                        socket: paths.qemu_socket,
                        services: paths.services_socket,
                    }));
                }
                // The services socket appears when gvproxy binds it, which
                // can be later than the qemu socket, and a connect can be
                // refused between bind and listen. Only probe once it
                // exists, and retry a transient failure while the launch
                // window is open, so a loaded machine does not turn a slow
                // start into a failed boot.
                if paths.services_socket.exists() {
                    // A gvproxy without #687 would accept the config,
                    // ignore `outboundAllow` and give the agent
                    // unrestricted egress. Prove the filter API is there
                    // before the VM starts.
                    match FilterApi::new(&paths.services_socket)
                        .with_timeout(Duration::from_secs(2))
                        .allowlist()
                    {
                        Ok(_) => {
                            return Ok(Box::new(GvproxyProcess {
                                child,
                                socket: paths.qemu_socket,
                                services: paths.services_socket,
                            }));
                        }
                        Err(error) if transient_start_error(&error) => {
                            last_probe_error = Some(error);
                        }
                        Err(error) => {
                            // A child that accepted the connection and
                            // then died can leave a truncated reply, which
                            // looks like a protocol error. The exit status
                            // is the real diagnosis, so prefer it over
                            // blaming a pre-#687 build.
                            if let Some(status) = child
                                .try_wait()
                                .context("cannot check the gvproxy process")?
                            {
                                let error =
                                    exited_before_ready(status, &paths, &home.gvproxy_log(name));
                                remove_sockets(&paths);
                                return Err(error);
                            }
                            stop_failed_start(&mut child, &paths);
                            return Err(error).context(format!(
                                "the gvproxy at {} has no outbound filter; install a #687 \
                                 build or set SLUICE_GVPROXY",
                                self.program.display()
                            ));
                        }
                    }
                }
            }
            if let Some(status) = child
                .try_wait()
                .context("cannot check the gvproxy process")?
            {
                // Build the diagnosis while the sockets are still on
                // disk: removing them first would hide whether the qemu
                // socket ever appeared.
                let error = exited_before_ready(status, &paths, &home.gvproxy_log(name));
                remove_sockets(&paths);
                return Err(error);
            }
            if Instant::now() >= deadline {
                stop_failed_start(&mut child, &paths);
                if let Some(error) = last_probe_error {
                    return Err(error).context(format!(
                        "gvproxy's services socket at {} did not answer within {:?}; see {}",
                        paths.services_socket.display(),
                        self.startup_timeout,
                        home.gvproxy_log(name).display()
                    ));
                }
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

/// Starts the gvproxy child with its output in `gvproxy.log`. It is spawned
/// by the supervisor, so on Windows it gets its own headless console rather
/// than ever showing a window.
fn spawn_gvproxy(program: &Path, home: &SluiceHome, name: &str) -> Result<Child> {
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(home.gvproxy_log(name))
        .context("cannot open the gvproxy log")?;
    let mut command = Command::new(program);
    command
        .arg("-config")
        .arg(home.gvproxy_config(name))
        .stdin(Stdio::null())
        .stdout(log.try_clone().context("cannot clone the gvproxy log")?)
        .stderr(log);
    // Give gvproxy its own headless console, so Windows never creates a
    // window for it.
    super::socket::hide_console_window(&mut command);
    command.spawn().with_context(|| {
        format!(
            "cannot run gvproxy ({}); install a #687 build or set SLUICE_GVPROXY",
            program.display()
        )
    })
}

/// Stops a child whose start failed and removes the sockets it created, so
/// the next start begins from a clean state. `GvproxyProcess` does this on
/// a normal stop, but it does not exist yet on these paths.
fn stop_failed_start(child: &mut Child, paths: &GvproxyPaths) {
    let _ = child.kill();
    let _ = child.wait();
    remove_sockets(paths);
}

/// The point a child died at, for the start-up error: once the qemu socket
/// exists, the missing piece is the services socket the filter probe needs,
/// not the endpoint libkrun waits for.
fn exit_stage(paths: &GvproxyPaths) -> String {
    if paths.qemu_socket.exists() {
        format!("before serving {}", paths.services_socket.display())
    } else {
        format!("before creating {}", paths.qemu_socket.display())
    }
}

fn exited_before_ready(status: ExitStatus, paths: &GvproxyPaths, log: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "gvproxy exited with {status} {}; see {}",
        exit_stage(paths),
        log.display()
    )
}

fn remove_sockets(paths: &GvproxyPaths) {
    let _ = super::socket::remove(&paths.qemu_socket);
    let _ = super::socket::remove(&paths.services_socket);
}

/// Connection failures that mean "gvproxy has not finished listening",
/// not "this build has no filter". A 404 or a malformed reply carries no
/// [`std::io::Error`] at its root and is therefore terminal.
fn transient_start_error(error: &anyhow::Error) -> bool {
    error
        .root_cause()
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
            )
        })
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

/// The exit diagnosis names the socket the child never reached, so a
/// gvproxy that created its qemu endpoint before dying does not get a
/// "never created the qemu socket" hint.
#[cfg(test)]
mod stage_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn an_early_exit_names_the_socket_it_never_reached() {
        let temp = TempDir::new().unwrap();
        let paths = GvproxyPaths {
            qemu_socket: temp.path().join("qemu.sock"),
            services_socket: temp.path().join("services.sock"),
        };
        let before = exit_stage(&paths);
        assert!(before.contains("before creating"), "{before}");
        assert!(before.contains("qemu.sock"), "{before}");

        fs::write(&paths.qemu_socket, b"").unwrap();
        let after = exit_stage(&paths);
        assert!(after.contains("before serving"), "{after}");
        assert!(after.contains("services.sock"), "{after}");
    }
}

/// The pre-#687 probe needs a real child process and a unix socket, so the
/// test runs only on Unix. The invariant it covers (a gvproxy without the
/// filter is stopped before the VM starts) is the security boundary of
/// runtime egress management.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::state::{Resources, Sandbox, StoredSecrets};
    use std::path::Path;
    use tempfile::TempDir;

    fn sandbox() -> Sandbox {
        Sandbox {
            name: "demo".to_owned(),
            label: "demo-3f9a1c".to_owned(),
            agent: "test".to_owned(),
            agent_tag: None,
            image: "example.invalid/test:1".to_owned(),
            work_uuid: "0123456789abcdef0123456789abcdef".to_owned(),
            created_unix: 0,
            include_ignored: false,
            resources: Resources {
                cpu: 1,
                mem_mib: 256,
                size_mib: 16,
            },
            folders: Vec::new(),
            secrets: StoredSecrets::default(),
        }
    }

    fn wait_for(path: &Path) {
        for _ in 0..250 {
            if path.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("{} never appeared", path.display());
    }

    #[test]
    fn a_gvproxy_without_the_filter_is_stopped_and_its_sockets_removed() {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = TempDir::new().unwrap();
        let home = SluiceHome::new(temp.path().join("state"));
        fs::create_dir_all(home.sandbox_dir("demo")).unwrap();
        fs::create_dir_all(home.logs_dir("demo")).unwrap();
        let qemu = home.gvproxy_qemu_socket("demo");
        let services = home.gvproxy_services_socket("demo");

        // A stand-in gvproxy: creates the qemu socket and then idles until
        // the launcher kills it. The test serves the 404 from this
        // process, like a build without #687.
        let script = temp.path().join("gvproxy");
        let qemu_text = qemu.to_string_lossy().replace('\'', r"'\''");
        fs::write(
            &script,
            format!("#!/bin/sh\n: > '{qemu_text}'\nwhile :; do sleep 1; done\n"),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let server_qemu = qemu.clone();
        let server = std::thread::spawn(move || {
            // The launcher removes stale sockets before spawning, so bind
            // only after the child has created its qemu socket.
            wait_for(&server_qemu);
            let listener = super::super::socket::bind(&services).unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let _ = std::io::Read::read(&mut stream, &mut request);
            std::io::Write::write_all(
                &mut stream,
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Both);
        });

        let policy = Policy::parse(&["api.anthropic.com".to_owned()]).unwrap();
        let Err(error) = GvproxyLauncher::new(script).start(&home, &sandbox(), &policy) else {
            panic!("start succeeded without the outbound filter");
        };
        let text = format!("{error:#}");
        assert!(text.contains("no outbound filter"), "{text}");
        assert!(text.contains("#687"), "{text}");

        server.join().unwrap();
        assert!(!qemu.exists(), "the qemu socket was left behind");
        assert!(
            !home.gvproxy_services_socket("demo").exists(),
            "the services socket was left behind"
        );
    }
}
