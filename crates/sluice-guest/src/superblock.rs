//! Reading just enough of an ext4 superblock to identify a work disk by
//! volume label or UUID.
//!
//! The guest must not mount "the second virtio disk": device ordering is
//! not a contract. It reads the label and UUID from each block device's
//! superblock and mounts the one the configuration names.

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

use crate::cmdline::GuestConfig;

/// The superblock sits 1024 bytes into the filesystem, on every ext4 image
/// regardless of block size.
pub const SUPERBLOCK_OFFSET: u64 = 1024;
/// Bytes needed for the fields read here (the label ends at 0x88).
pub const SUPERBLOCK_READ_LEN: usize = 1024;

const MAGIC: u16 = 0xef53;
const MAGIC_OFFSET: usize = 0x38;
const UUID_OFFSET: usize = 0x68;
const LABEL_OFFSET: usize = 0x78;
const LABEL_LEN: usize = 16;

/// The identifying fields of one ext4 filesystem.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkVolume {
    /// The volume label, trimmed of NUL padding; `None` when empty.
    pub label: Option<String>,
    /// The UUID as 32 lower-case hex digits, in on-disk byte order.
    pub uuid: String,
}

impl WorkVolume {
    /// Whether this volume is the configured work disk. UUID wins when it
    /// is set, because ext4kit may not write a label on every path yet.
    #[must_use]
    pub fn matches(&self, config: &GuestConfig) -> bool {
        match &config.work_uuid {
            Some(uuid) => self.uuid == *uuid,
            None => self.label.as_deref() == Some(config.work_label.as_str()),
        }
    }
}

/// Parses the bytes starting at [`SUPERBLOCK_OFFSET`].
pub fn parse_superblock(bytes: &[u8]) -> Result<WorkVolume> {
    if bytes.len() < SUPERBLOCK_READ_LEN {
        bail!(
            "ext4 superblock is truncated: {} bytes, need {SUPERBLOCK_READ_LEN}",
            bytes.len()
        );
    }
    let magic = u16::from_le_bytes([bytes[MAGIC_OFFSET], bytes[MAGIC_OFFSET + 1]]);
    if magic != MAGIC {
        bail!("not an ext4 filesystem (bad superblock magic 0x{magic:04x})");
    }
    let uuid = hex(&bytes[UUID_OFFSET..UUID_OFFSET + 16]);
    let raw_label = &bytes[LABEL_OFFSET..LABEL_OFFSET + LABEL_LEN];
    let end = raw_label
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(LABEL_LEN);
    let label = std::str::from_utf8(&raw_label[..end])
        .ok()
        .filter(|label| !label.is_empty())
        .map(str::to_owned);
    Ok(WorkVolume { label, uuid })
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Picks the single device matching the configuration.
pub fn pick_volume<'a>(
    volumes: &'a [(PathBuf, WorkVolume)],
    config: &GuestConfig,
) -> Result<&'a Path> {
    let matches: Vec<&Path> = volumes
        .iter()
        .filter(|(_, volume)| volume.matches(config))
        .map(|(device, _)| device.as_path())
        .collect();
    match matches.as_slice() {
        [device] => Ok(device),
        [] => {
            let seen = volumes
                .iter()
                .map(|(device, volume)| {
                    format!(
                        "{} (label {:?}, uuid {})",
                        device.display(),
                        volume.label,
                        volume.uuid
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let wanted = config.work_uuid.as_deref().map_or_else(
                || format!("label {:?}", config.work_label),
                |uuid| format!("uuid {uuid}"),
            );
            bail!("no block device carries {wanted}; inspected: [{seen}]")
        }
        _ => bail!(
            "more than one block device matches the work disk: {}",
            matches
                .iter()
                .map(|device| device.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Matches the names the kernel gives whole disks and their partitions:
/// `vda`/`vda1`, `sda`/`sda1`, `nvme0n1`/`nvme0n1p1`, `mmcblk0`/`mmcblk0p1`.
/// Loops, ram and zram devices are not ext4 candidates and are refused.
///
/// This is pure string logic, so it lives here (compiled in tests on every
/// host) rather than in the Linux-only `mount` module.
pub(crate) fn is_disk_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("vd").or_else(|| name.strip_prefix("sd")) {
        return disk_letters_then_partition(rest);
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        return nvme_namespace(rest);
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return digits_then_optional_partition(rest);
    }
    false
}

/// `a`, `aa`, `a1`, `aa12`: at least one disk letter, then partition digits.
fn disk_letters_then_partition(rest: &str) -> bool {
    let mut letters = 0;
    let mut in_partition = false;
    for c in rest.chars() {
        if c.is_ascii_lowercase() && !in_partition {
            letters += 1;
        } else if c.is_ascii_digit() {
            in_partition = true;
        } else {
            return false;
        }
    }
    letters > 0
}

/// `0n1`, `0n1p2`: controller digits, `n`, namespace digits, optional `p`
/// partition digits.
fn nvme_namespace(rest: &str) -> bool {
    let Some((controller, tail)) = rest.split_once('n') else {
        return false;
    };
    if !all_digits(controller) {
        return false;
    }
    match tail.split_once('p') {
        Some((namespace, partition)) => all_digits(namespace) && all_digits(partition),
        None => all_digits(tail),
    }
}

/// `0`, `0p1`: device digits, optional `p` partition digits.
fn digits_then_optional_partition(rest: &str) -> bool {
    match rest.split_once('p') {
        Some((device, partition)) => all_digits(device) && all_digits(partition),
        None => all_digits(rest),
    }
}

fn all_digits(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn superblock(label: &str, uuid: [u8; 16]) -> Vec<u8> {
        let mut bytes = vec![0u8; SUPERBLOCK_READ_LEN];
        bytes[MAGIC_OFFSET..MAGIC_OFFSET + 2].copy_from_slice(&MAGIC.to_le_bytes());
        bytes[UUID_OFFSET..UUID_OFFSET + 16].copy_from_slice(&uuid);
        let label = label.as_bytes();
        bytes[LABEL_OFFSET..LABEL_OFFSET + label.len()].copy_from_slice(label);
        bytes
    }

    fn config(label: &str, uuid: Option<&str>) -> GuestConfig {
        GuestConfig {
            sandbox: "demo-3f9a1c".to_owned(),
            vsock_port: 1,
            mode: sluice_proto::GuestMode::Run,
            work_label: label.to_owned(),
            work_uuid: uuid.map(str::to_owned),
        }
    }

    #[test]
    fn label_and_uuid_are_read() {
        assert_eq!(SUPERBLOCK_OFFSET, 1024);
        let volume = parse_superblock(&superblock("sluice-work", [0xab; 16])).unwrap();
        assert_eq!(volume.label.as_deref(), Some("sluice-work"));
        assert_eq!(volume.uuid, "abababababababababababababababab");
    }

    #[test]
    fn an_unlabelled_image_has_no_label() {
        let volume = parse_superblock(&superblock("", [0; 16])).unwrap();
        assert_eq!(volume.label, None);
    }

    #[test]
    fn a_bad_magic_is_rejected() {
        let mut bytes = superblock("x", [0; 16]);
        bytes[MAGIC_OFFSET] = 0;
        let error = parse_superblock(&bytes).unwrap_err().to_string();
        assert!(error.contains("not an ext4"), "{error}");
    }

    #[test]
    fn a_short_read_is_rejected() {
        assert!(parse_superblock(&[0u8; 16]).is_err());
    }

    #[test]
    fn selection_prefers_the_only_match_and_reports_none() {
        let volumes = vec![
            (
                PathBuf::from("/dev/vda"),
                parse_superblock(&superblock("root", [1; 16])).unwrap(),
            ),
            (
                PathBuf::from("/dev/vdb"),
                parse_superblock(&superblock("sluice-work", [2; 16])).unwrap(),
            ),
        ];
        let chosen = pick_volume(&volumes, &config("sluice-work", None)).unwrap();
        assert_eq!(chosen, Path::new("/dev/vdb"));

        let by_uuid = pick_volume(
            &volumes,
            &config("ignored", Some("02020202020202020202020202020202")),
        )
        .unwrap();
        assert_eq!(by_uuid, Path::new("/dev/vdb"));

        let error = pick_volume(&volumes, &config("missing", None))
            .unwrap_err()
            .to_string();
        assert!(error.contains("inspected"), "{error}");
    }

    #[test]
    fn two_matches_are_ambiguous() {
        let volumes = vec![
            (
                PathBuf::from("/dev/vdb"),
                parse_superblock(&superblock("sluice-work", [2; 16])).unwrap(),
            ),
            (
                PathBuf::from("/dev/vdc"),
                parse_superblock(&superblock("sluice-work", [3; 16])).unwrap(),
            ),
        ];
        let error = pick_volume(&volumes, &config("sluice-work", None))
            .unwrap_err()
            .to_string();
        assert!(error.contains("more than one"), "{error}");
    }

    #[test]
    fn whole_disks_and_their_partitions_are_recognized() {
        for name in [
            "vda",
            "vdb",
            "vda1",
            "vdb12",
            "sda",
            "sda1",
            "nvme0n1",
            "nvme0n1p1",
            "mmcblk0",
            "mmcblk0p1",
        ] {
            assert!(is_disk_name(name), "{name} should be a disk");
        }
    }

    #[test]
    fn non_disk_block_devices_and_bad_names_are_refused() {
        for name in [
            "loop0",
            "ram0",
            "zram0",
            "sr0",
            "dm-0",
            "vd",
            "sd",
            "nvme",
            "mmcblk",
            "nvme0n1boot0",
            "mmcblk0boot0",
            "vd1",
            "nvme0n1p",
        ] {
            assert!(!is_disk_name(name), "{name} should not be a disk");
        }
    }
}
