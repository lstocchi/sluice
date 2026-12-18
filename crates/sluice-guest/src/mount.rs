//! Finding and mounting the work disk by volume label or UUID.
//!
//! `sluice-guest` never trusts a device index. It probes each virtio/scsi
//! block device's ext4 superblock and mounts the one the VMM's kernel
//! command line names.

use anyhow::{Context as _, Result, bail};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use sluice_proto::WORK_MOUNT_POINT;

use crate::cmdline::GuestConfig;
use crate::superblock::{
    SUPERBLOCK_OFFSET, SUPERBLOCK_READ_LEN, WorkVolume, is_disk_name, parse_superblock, pick_volume,
};

/// A mounted work disk. `Drop` unmounts as a last resort; the session
/// unmounts explicitly so it can report a failure before powering off.
pub struct Mount {
    mounted: bool,
}

impl Mount {
    /// Unmounts [`WORK_MOUNT_POINT`]. Unmounting something that is not
    /// mounted is treated as success.
    #[allow(unsafe_code)] // one umount2(2) call, with its safety argument below
    pub fn unmount(&mut self) -> Result<()> {
        if !self.mounted {
            return Ok(());
        }
        let target =
            CString::new(WORK_MOUNT_POINT).expect("the work mount point contains no NUL byte");
        // SAFETY: `target` is a NUL-terminated C string that outlives the
        // call, and umount2 reads only that string.
        let result = unsafe { libc::umount2(target.as_ptr(), 0) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) {
                bail!("cannot unmount {WORK_MOUNT_POINT}: {error}");
            }
        }
        self.mounted = false;
        Ok(())
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        if let Err(error) = self.unmount() {
            eprintln!("sluice-guest: {error}");
        }
    }
}

/// Scans block devices, picks the configured work volume and mounts it at
/// [`WORK_MOUNT_POINT`].
pub fn mount_work(config: &GuestConfig) -> Result<Mount> {
    let volumes = scan_volumes()?;
    let device = pick_volume(&volumes, config)?.to_path_buf();
    eprintln!(
        "sluice-guest: mounting {} at {WORK_MOUNT_POINT}",
        device.display()
    );
    crate::init::mount_filesystem(
        device
            .to_str()
            .with_context(|| format!("{} is not UTF-8", device.display()))?,
        Path::new(WORK_MOUNT_POINT),
        "ext4",
        None,
        0,
    )?;
    Ok(Mount { mounted: true })
}

fn scan_volumes() -> Result<Vec<(PathBuf, WorkVolume)>> {
    let entries = fs::read_dir("/sys/class/block")
        .context("cannot list /sys/class/block; is /sys mounted?")?;
    let mut volumes = Vec::new();
    for entry in entries {
        let entry = entry.context("cannot read /sys/class/block")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_disk_name(&name) {
            continue;
        }
        let device = PathBuf::from(format!("/dev/{name}"));
        if !device.exists() {
            continue;
        }
        match read_volume(&device) {
            Ok(volume) => volumes.push((device, volume)),
            Err(error) => eprintln!("sluice-guest: skipping {}: {error}", device.display()),
        }
    }
    Ok(volumes)
}

fn read_volume(device: &Path) -> Result<WorkVolume> {
    let mut file =
        File::open(device).with_context(|| format!("cannot open {}", device.display()))?;
    file.seek(SeekFrom::Start(SUPERBLOCK_OFFSET))
        .with_context(|| format!("cannot seek {}", device.display()))?;
    let mut bytes = vec![0u8; SUPERBLOCK_READ_LEN];
    file.read_exact(&mut bytes)
        .with_context(|| format!("cannot read the superblock of {}", device.display()))?;
    parse_superblock(&bytes)
}

/// Flushes filesystem caches before unmounting or powering off.
#[allow(unsafe_code)] // sync(2) takes no arguments
pub fn sync() {
    // SAFETY: sync(2) takes no arguments and reads no memory.
    unsafe { libc::sync() };
}
