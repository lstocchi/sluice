//! `sluice-guest` is PID 1 inside a sluice microVM.
//!
//! On Linux it mounts the pseudo-filesystems and the work disk, connects
//! to the supervisor over `AF_VSOCK`, runs the agent and freezes `/work` on
//! request. Everywhere else the binary only explains that it is meant for
//! the guest; the pure parts (protocol, command line, superblock parsing,
//! leases) still build and are tested on the host.

#[cfg(any(test, target_os = "linux"))]
mod channel;
#[cfg(any(test, target_os = "linux"))]
mod children;
#[cfg(any(test, target_os = "linux"))]
mod cmdline;
#[cfg(any(test, target_os = "linux"))]
mod credentials;
#[cfg(any(test, target_os = "linux"))]
mod freeze;
#[cfg(any(test, target_os = "linux"))]
mod paths;
#[cfg(any(test, target_os = "linux"))]
mod superblock;
#[cfg(any(test, target_os = "linux"))]
mod sync;

#[cfg(target_os = "linux")]
mod agent;
#[cfg(target_os = "linux")]
mod init;
#[cfg(target_os = "linux")]
mod mount;
#[cfg(target_os = "linux")]
mod network;
#[cfg(target_os = "linux")]
mod session;

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    match session::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sluice-guest: {error:#}");
            // PID 1 must never return: exiting for any reason panics the
            // kernel. Power the VM off instead. Anywhere else (a test
            // harness) a plain failure exit is correct.
            if std::process::id() == 1 {
                init::power_off();
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    let error = anyhow::anyhow!(
        "sluice-guest is the PID 1 of a Linux microVM (channel protocol v{}); it cannot run on this host",
        sluice_proto::PROTOCOL_VERSION
    );
    eprintln!("{error:#}");
    ExitCode::FAILURE
}
