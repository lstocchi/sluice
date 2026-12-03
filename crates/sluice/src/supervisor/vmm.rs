//! The VMM child and the exit-code table from D7.
//!
//! A VM is a separate process because libkrun's `run` takes over its
//! process and exits it when the guest stops. The supervisor reads the
//! child's exit status to tell power-off, reboot and a crash apart.
//!
//! The child configures libkrun from `sandbox.toml` and boots the two raw
//! disks: the untracked root disk the agent's runtime lives on and the
//! ext4kit-tracked work disk at `/work`. The disks are attached directly,
//! never behind an overlay, and libkrun's TSI stays off so gvproxy is the
//! only network path. The guest finds the work disk by the UUID the
//! tracking sidecar records, not by device order.

use anyhow::{Context as _, Result, bail};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::sync::mpsc::Sender;

use sluice_proto::GUEST_VSOCK_PORT;

use crate::ext4kit::tracked_image_uuid;
use crate::paths::SluiceHome;
use crate::state::Sandbox;

/// The exit code a guest reboot produces. Chosen inside the u8 range
/// `krun_set_reset_exit_code` accepts and outside 0 and 1.
pub const RESET_EXIT_CODE: i32 = 75;

/// The guest's own vsock CID; the host is CID 2 (`VSOCK_HOST_CID`).
const GUEST_CID: u64 = 3;

/// The virtio-net MAC. Every sandbox has its own gvproxy, so one fixed
/// locally administered address is enough.
const GUEST_MAC: [u8; 6] = [0x5a, 0x94, 0xef, 0x51, 0x0c, 0x01];

/// Where sluice-guest is installed in the root disk image. The base image
/// spec makes it the guest's init, so the kernel runs it as PID 1.
const GUEST_INIT: &str = "/sbin/init";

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

/// Why a VMM child boots the guest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootMode {
    /// The normal boot: sluice-guest connects to the supervisor, places
    /// credentials and starts the agent.
    Run,
    /// `sluice rm`'s recovery boot after a crash: the kernel replays the
    /// work disk's journal on mount, sluice-guest unmounts it and powers
    /// off. No agent, and no network or guest channel, is needed.
    Recover,
}

/// Everything the VMM child will hand to libkrun, derived from
/// `sandbox.toml` and the state layout. Kept separate from the libkrun
/// calls so the configuration is unit-tested without a VM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmPlan {
    pub root_disk: PathBuf,
    pub work_disk: PathBuf,
    /// The gvproxy qemu-protocol endpoint the virtio-net device uses.
    /// `None` in a recovery boot, which attaches no network device.
    pub net_socket: Option<PathBuf>,
    /// Where the supervisor listens for the guest channel. `None` in a
    /// recovery boot, which attaches no vsock device.
    pub guest_socket: Option<PathBuf>,
    pub console_log: PathBuf,
    pub vcpus: u8,
    pub memory_mib: u32,
    pub mode: BootMode,
    /// Appended to libkrunfw's default command line.
    pub cmdline: String,
}

impl VmPlan {
    /// Builds the plan for `sandbox`. The work disk's UUID comes from the
    /// ext4kit tracking sidecar, because `sluice new` creates every work
    /// disk with `--track`.
    pub fn build(home: &SluiceHome, sandbox: &Sandbox, mode: BootMode) -> Result<Self> {
        // The label is interpolated into the kernel command line, whose
        // parser splits on whitespace: anything outside the ref-safe set
        // could add arguments such as a different `init=`. `Sandbox::load`
        // already rejects such a label, but this is the point where it
        // reaches the kernel.
        crate::state::validate_label(&sandbox.label)
            .with_context(|| format!("sandbox '{}' has an unusable label", sandbox.name))?;
        let work_disk = home.work_image(&sandbox.name);
        let uuid = tracked_image_uuid(&home.work_sidecar(&sandbox.name)).with_context(|| {
            format!(
                "the work disk of sandbox '{}' cannot be identified",
                sandbox.name
            )
        })?;
        // The ext4kit records a UUID but no volume label yet, so the guest
        // is told the UUID. `root=` and `rootfstype=` are appended after
        // libkrunfw's virtiofs defaults and win as the later values.
        // `sluice.vsock_port` stays in both modes: sluice-guest's parser
        // requires it before it branches on `sluice.mode`, and the recover
        // path powers off before it would open a vsock connection.
        let cmdline = format!(
            "root=/dev/vda rootfstype=ext4 rw init={GUEST_INIT} \
             sluice.sandbox={} sluice.vsock_port={GUEST_VSOCK_PORT} sluice.work_uuid={uuid}{}",
            sandbox.label,
            match mode {
                BootMode::Run => "",
                BootMode::Recover => " sluice.mode=recover",
            }
        );
        // A recovery boot runs no agent and needs neither gvproxy nor a
        // supervisor listener, so it attaches neither device.
        let (net_socket, guest_socket) = match mode {
            BootMode::Run => (
                Some(home.gvproxy_qemu_socket(&sandbox.name)),
                Some(home.guest_socket(&sandbox.name)),
            ),
            BootMode::Recover => (None, None),
        };
        Ok(Self {
            root_disk: home.root_image(&sandbox.name),
            work_disk,
            net_socket,
            guest_socket,
            console_log: home.console_log(&sandbox.name),
            vcpus: sandbox.resources.cpu,
            memory_mib: sandbox.resources.mem_mib,
            mode,
            cmdline,
        })
    }
}

/// The hidden `__vmm` child: configures libkrun, boots the guest and never
/// returns. libkrun exits the process when the guest powers off (0) or
/// resets (`RESET_EXIT_CODE`), which is the supervisor's whole interface.
pub fn run(home: &SluiceHome, sandbox: &Sandbox, mode: BootMode) -> Result<()> {
    // libkrun logs through the `log` crate; warnings go to stderr, which
    // the supervisor captures in vmm.log (RUST_LOG does not override it).
    let _ = krun::init_log(
        None,
        krun::LogLevel::Warn,
        krun::LogStyle::Auto,
        krun::LogOptions::NO_ENV,
    );
    let plan = VmPlan::build(home, sandbox, mode)?;
    eprintln!(
        "sluice: booting sandbox '{}' in {} mode: root {}, work {}, {} vCPU, {} MiB",
        sandbox.name,
        match plan.mode {
            BootMode::Run => "run",
            BootMode::Recover => "recover",
        },
        plan.root_disk.display(),
        plan.work_disk.display(),
        plan.vcpus,
        plan.memory_mib
    );

    let mut payload = krun::Payload::load_krunfw().map_err(|error| {
        anyhow::anyhow!(
            "cannot load libkrunfw (libkrunfw.dll/libkrunfw.so.6, ABI 6): {error}; \
             install libkrunfw for the host"
        )
    })?;
    payload.append_cmdline(&plan.cmdline);

    let mut root = krun::BlockDevice::new("root", utf8(&plan.root_disk)?, krun::DiskFormat::Raw)
        .map_err(|error| anyhow::anyhow!("cannot attach {}: {error}", plan.root_disk.display()))?;
    root.set_read_only(false);
    let mut work = krun::BlockDevice::new("work", utf8(&plan.work_disk)?, krun::DiskFormat::Raw)
        .map_err(|error| anyhow::anyhow!("cannot attach {}: {error}", plan.work_disk.display()))?;
    work.set_read_only(false);

    // No TSI: guest INET sockets must go through gvproxy and its filter.
    let vsock = if let Some(guest_socket) = &plan.guest_socket {
        let mut vsock = krun::VsockDevice::new(GUEST_CID, krun::TsiFlags::empty())
            .map_err(|error| anyhow::anyhow!("cannot create the vsock device: {error}"))?;
        // `false`: the guest connects out, and libkrun dials the
        // supervisor's unix socket at this path.
        vsock.add_unix_port(GUEST_VSOCK_PORT, utf8(guest_socket)?, false);
        Some(vsock)
    } else {
        None
    };

    let net = if let Some(net_socket) = &plan.net_socket {
        Some(
            krun::NetDevice::new_unixstream_path(
                "net0",
                utf8(net_socket)?,
                &GUEST_MAC,
                0,
                krun::NetFlags::empty(),
            )
            .map_err(|error| {
                anyhow::anyhow!(
                    "cannot attach the gvproxy endpoint {}: {error}",
                    net_socket.display()
                )
            })?,
        )
    } else {
        None
    };

    // The console descriptors are borrowed by libkrun and must stay open
    // for the VM's lifetime, so the files live here until `run` exits the
    // process. The supervisor creates `logs/` before it spawns this child,
    // but a recovery boot can start from `rm` without one, so the parent
    // directory is created here rather than assumed.
    if let Some(parent) = plan.console_log.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let console_log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&plan.console_log)
        .with_context(|| format!("cannot open the console log {}", plan.console_log.display()))?;
    let console_errors = console_log.try_clone().with_context(|| {
        format!(
            "cannot duplicate the console log {}",
            plan.console_log.display()
        )
    })?;
    let console = console_device(&console_log, &console_errors)?;

    let mut devices = krun::MmioDeviceManager::new();
    devices.add(root);
    devices.add(work);
    if let Some(vsock) = vsock {
        devices.add(vsock);
    }
    if let Some(net) = net {
        devices.add(net);
    }
    devices.add(console);

    let builder = krun::VmmBuilder::new()
        .vcpus(plan.vcpus)
        .map_err(|error| anyhow::anyhow!("cannot set {} vCPUs: {error}", plan.vcpus))?
        .ram_mib(plan.memory_mib)
        .map_err(|error| anyhow::anyhow!("cannot set {} MiB of RAM: {error}", plan.memory_mib))?;
    let reset = u8::try_from(RESET_EXIT_CODE).expect("the reset code fits in a u8");
    let vmm = builder
        .payload(payload)
        .devices(devices)
        .reset_exit_code(reset)
        .build()
        .map_err(|error| anyhow::anyhow!("cannot build the VM: {error}"))?;

    // Only a guest power-off or reset returns from libkrun, and both exit
    // the process. A return here means the event loop died.
    vmm.run();
    bail!("libkrun's event loop stopped before the guest powered off")
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .with_context(|| format!("{} is not valid UTF-8", path.display()))
}

/// Builds the console device around the open console log. The descriptors
/// are borrowed; the caller keeps the files alive for the VM's lifetime.
fn console_device<'a>(
    log: &'a std::fs::File,
    errors: &'a std::fs::File,
) -> Result<krun::ConsoleDevice<'a>> {
    let mut console = krun::ConsoleDevice::builder();
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;
        console
            .add_default_console(None, Some(log.as_fd()), Some(errors.as_fd()))
            .map_err(|error| anyhow::anyhow!("cannot attach the console: {error}"))?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle as _;
        console
            .add_default_console(None, Some(log.as_handle()), Some(errors.as_handle()))
            .map_err(|error| anyhow::anyhow!("cannot attach the console: {error}"))?;
    }
    console
        .build()
        .map_err(|error| anyhow::anyhow!("cannot build the console: {error}"))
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
    use crate::test_support::fixture_with_sandbox;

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

    #[test]
    fn the_plan_names_both_disks_the_network_and_the_guest_channel() {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        let uuid = "6f1c2a3b4c5d6e7f8091a2b3c4d5e6f7";
        std::fs::write(
            fixture.home.work_sidecar("demo"),
            format!(r#"{{"version":1,"image_uuid":"{uuid}"}}"#),
        )
        .unwrap();

        let plan = VmPlan::build(&fixture.home, &sandbox, BootMode::Run).unwrap();
        assert_eq!(plan.root_disk, fixture.home.root_image("demo"));
        assert_eq!(plan.work_disk, fixture.home.work_image("demo"));
        assert_eq!(
            plan.net_socket,
            Some(fixture.home.gvproxy_qemu_socket("demo"))
        );
        assert_eq!(plan.guest_socket, Some(fixture.home.guest_socket("demo")));
        assert_eq!(plan.console_log, fixture.home.console_log("demo"));
        assert_eq!(plan.vcpus, sandbox.resources.cpu);
        assert_eq!(plan.memory_mib, sandbox.resources.mem_mib);
        assert_eq!(plan.mode, BootMode::Run);
        for expected in [
            "root=/dev/vda",
            "rootfstype=ext4",
            "init=/sbin/init",
            &format!("sluice.sandbox={}", sandbox.label),
            &format!("sluice.vsock_port={GUEST_VSOCK_PORT}"),
            &format!("sluice.work_uuid={uuid}"),
        ] {
            assert!(plan.cmdline.contains(expected), "{}", plan.cmdline);
        }
        assert!(!plan.cmdline.contains("sluice.mode="), "{}", plan.cmdline);
    }

    #[test]
    fn a_recovery_plan_asks_the_guest_for_recover_mode() {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        std::fs::write(
            fixture.home.work_sidecar("demo"),
            r#"{"version":1,"image_uuid":"6f1c2a3b4c5d6e7f8091a2b3c4d5e6f7"}"#,
        )
        .unwrap();

        let plan = VmPlan::build(&fixture.home, &sandbox, BootMode::Recover).unwrap();
        assert_eq!(plan.mode, BootMode::Recover);
        // Neither device is attached, so neither endpoint is planned.
        assert_eq!(plan.net_socket, None);
        assert_eq!(plan.guest_socket, None);
        assert!(
            plan.cmdline.contains("sluice.mode=recover"),
            "{}",
            plan.cmdline
        );
        // The agent's boot configuration is still there; the guest parses
        // it (including `sluice.vsock_port`) but powers off before
        // connecting.
        assert!(
            plan.cmdline.contains("sluice.work_uuid="),
            "{}",
            plan.cmdline
        );
    }

    #[test]
    fn a_label_that_could_split_the_kernel_command_line_is_refused() {
        let fixture = fixture_with_sandbox("demo");
        let mut sandbox = fixture.ctx.store.load("demo").unwrap();
        // A hand-edited sandbox.toml could carry this; the kernel parser
        // would otherwise see `sluice.sandbox=demo` and an `init=` override.
        sandbox.label = "demo 3f9a1c init=/bin/sh".to_owned();
        let error = VmPlan::build(&fixture.home, &sandbox, BootMode::Run).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("unusable label"), "{text}");
    }

    #[test]
    fn a_plan_without_a_sidecar_says_how_to_fix_it() {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        let error = VmPlan::build(&fixture.home, &sandbox, BootMode::Recover).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("--track"), "{text}");
    }
}
