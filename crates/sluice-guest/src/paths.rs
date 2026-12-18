//! Validation of the image-side paths the supervisor sends at boot.
//!
//! Mapped targets must be inside `/work`, and the agent's working
//! directory must be one of them. The rules are pure so they are tested
//! without a VM.

use anyhow::{Result, bail};
use sluice_proto::WORK_MOUNT_POINT;

/// Whether `path` is [`WORK_MOUNT_POINT`] or a descendant without
/// `.`/`..` components.
#[must_use]
pub fn is_work_path(path: &str) -> bool {
    let is_below = path
        .strip_prefix(WORK_MOUNT_POINT)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    if !is_below {
        return false;
    }
    !path
        .split('/')
        .any(|component| component == "." || component == "..")
}

/// Checks the mapped targets and the agent's working directory.
pub fn validate_boot_paths(workdirs: &[String], cwd: &str) -> Result<()> {
    if workdirs.is_empty() {
        bail!("the supervisor sent no mapped work directories");
    }
    for dir in workdirs {
        if !is_work_path(dir) {
            bail!("mapped target is not a safe {WORK_MOUNT_POINT} path: {dir}");
        }
    }
    if !is_work_path(cwd) {
        bail!("agent working directory is not a safe {WORK_MOUNT_POINT} path: {cwd}");
    }
    if !workdirs.iter().any(|dir| dir == cwd) {
        bail!("agent working directory {cwd} is not one of the mapped targets");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_paths_are_recognized() {
        for path in ["/work", "/work/src", "/work/a/b"] {
            assert!(is_work_path(path), "{path}");
        }
        for path in [
            "/",
            "/etc",
            "/workshop",
            "/work/../etc",
            "/work/a/./b",
            "work",
        ] {
            assert!(!is_work_path(path), "{path}");
        }
    }

    #[test]
    fn the_agent_cwd_must_be_a_mapped_target() {
        let dirs = vec!["/work/src".to_owned(), "/work/api".to_owned()];
        validate_boot_paths(&dirs, "/work/src").unwrap();
        assert!(validate_boot_paths(&dirs, "/work/other").is_err());
        assert!(validate_boot_paths(&dirs, "/work").is_err());
        assert!(validate_boot_paths(&[], "/work/src").is_err());
        assert!(validate_boot_paths(&["/etc".to_owned()], "/etc").is_err());
    }
}
