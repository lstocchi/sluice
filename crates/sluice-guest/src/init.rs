//! Early PID-1 setup: the pseudo-filesystems the agent expects and the
//! tmpfs that receives credentials.
//!
//! This runs before the work disk is mounted, so a failure here can still
//! power the VM off without touching tracked content.

use anyhow::{Context as _, Result, bail};
use std::ffi::CString;
use std::fs;
use std::path::Path;

/// Mounts `/proc`, `/sys`, `/dev` and the `/run` tmpfs, then creates the
/// credential root.
pub fn early_init() -> Result<()> {
    mount_filesystem("proc", Path::new("/proc"), "proc", None, 0)?;
    mount_filesystem("sysfs", Path::new("/sys"), "sysfs", None, 0)?;
    mount_filesystem("devtmpfs", Path::new("/dev"), "devtmpfs", None, 0)?;
    // The agent runs on a PTY (so `sluice attach` can drive it), and the
    // slave side of a PTY lives on a devpts instance. Without this mount
    // openpty fails with ENOENT even though /dev/ptmx exists. As with /run,
    // nosuid and noexec are VFS mount flags, not devpts options.
    mount_filesystem(
        "devpts",
        Path::new("/dev/pts"),
        "devpts",
        Some("mode=0620,ptmxmode=0666"),
        libc::MS_NOSUID | libc::MS_NOEXEC,
    )?;
    // Credentials land here, so keep the tmpfs from ever being executable or
    // carrying device nodes (standard PID-1 hygiene). `nosuid`, `nodev` and
    // `noexec` are VFS mount flags, not tmpfs options: passing them as data
    // makes the kernel reject the mount with EINVAL.
    mount_filesystem(
        "tmpfs",
        Path::new("/run"),
        "tmpfs",
        Some("mode=0755"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
    )?;
    let credential_root = Path::new(crate::credentials::TMPFS_ROOT);
    fs::create_dir_all(credential_root)
        .with_context(|| format!("cannot create {}", credential_root.display()))?;
    Ok(())
}

/// Mounts one filesystem, treating EBUSY as success (libkrun or a previous
/// boot may have mounted it already).
#[allow(unsafe_code)] // one mount(2) call, with its safety argument below
pub fn mount_filesystem(
    source: &str,
    target: &Path,
    filesystem: &str,
    data: Option<&str>,
    flags: libc::c_ulong,
) -> Result<()> {
    fs::create_dir_all(target).with_context(|| format!("cannot create {}", target.display()))?;
    let source = CString::new(source).context("mount source contains a NUL")?;
    let target_string = target
        .to_str()
        .with_context(|| format!("{} is not UTF-8", target.display()))?;
    let target_c = CString::new(target_string).context("mount target contains a NUL")?;
    let filesystem = CString::new(filesystem).context("filesystem type contains a NUL")?;
    let data = data
        .map(CString::new)
        .transpose()
        .context("mount data contains a NUL")?;
    let data_ptr = data.as_ref().map_or(std::ptr::null(), |data| data.as_ptr());
    // SAFETY: every pointer is a live NUL-terminated C string for the whole
    // call; the target directory exists; mount(2) reads no Rust memory.
    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            filesystem.as_ptr(),
            flags,
            data_ptr.cast(),
        )
    };
    if result < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EBUSY) {
            return Ok(());
        }
        bail!("cannot mount {target_string}: {error}");
    }
    Ok(())
}

/// Flushes and powers the VM off. Called from PID 1, so it does not return.
#[allow(unsafe_code)]
pub fn power_off() -> ! {
    // SAFETY: sync(2) has no arguments; reboot(2) with
    // LINUX_REBOOT_CMD_POWER_OFF is the documented PID-1 power-off path.
    // If the kernel declines, fall into a sleep loop rather than return
    // into a half-shut-down guest.
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    eprintln!("sluice-guest: power-off syscall failed; halting");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
