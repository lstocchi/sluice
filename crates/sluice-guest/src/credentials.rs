//! Credential files land on a tmpfs and nowhere else (D4).
//!
//! The supervisor sends the file contents over the channel; the guest
//! writes them under `/run/sluice/` with 0600. Paths from the host are
//! validated component by component, so a compromised supervisor cannot
//! write outside the tmpfs.

use anyhow::{Context as _, Result, bail};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// The only prefix credentials may be written under, and the mount point
/// of the guest tmpfs.
pub const TMPFS_ROOT: &str = "/run/sluice";

/// Validates a guest path and returns it relative to [`TMPFS_ROOT`].
pub fn validate_guest_path(guest: &str) -> Result<PathBuf> {
    let prefix = format!("{TMPFS_ROOT}/");
    let rest = guest
        .strip_prefix(&prefix)
        .with_context(|| format!("credential path must be under {prefix}: {guest}"))?;
    if rest.is_empty() || rest.ends_with('/') {
        bail!("credential path names the tmpfs root or a directory: {guest}");
    }
    let mut relative = PathBuf::new();
    for component in rest.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            bail!("credential path has an empty, '.' or '..' component: {guest}");
        }
        if component.contains('\\') || component.contains('\0') {
            bail!("credential path has an invalid character: {guest}");
        }
        relative.push(component);
    }
    Ok(relative)
}

/// Writes one credential file below `root`, which must be the tmpfs mount
/// (or a test directory).
pub fn write_credential(root: &Path, guest: &str, contents: &[u8]) -> Result<()> {
    let relative = validate_guest_path(guest)?;
    let path = root.join(relative);
    let parent = path
        .parent()
        .with_context(|| format!("credential path has no parent: {guest}"))?;
    fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    #[cfg(unix)]
    restrict_dir(parent)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(contents)
        .with_context(|| format!("cannot write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("cannot sync {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot restrict {}", path.display()))?;
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot restrict {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn paths_under_the_tmpfs_are_accepted() {
        assert_eq!(
            validate_guest_path("/run/sluice/claude/.credentials.json").unwrap(),
            PathBuf::from("claude/.credentials.json")
        );
        assert_eq!(
            validate_guest_path("/run/sluice/a/b/c").unwrap(),
            PathBuf::from("a/b/c")
        );
    }

    #[test]
    fn paths_outside_or_with_traversal_are_refused() {
        for path in [
            "/etc/passwd",
            "/run/sluice",
            "/run/sluice/",
            "/run/sluice/../etc/passwd",
            "/run/sluice/a/../../x",
            "/run/sluice/a//b",
            "/run/sluice/a/./b",
            "/run/sluice/a\\b",
            "/run/sluice/a\0b",
        ] {
            assert!(validate_guest_path(path).is_err(), "should reject {path}");
        }
    }

    #[test]
    fn writing_is_confined_to_the_root() {
        let temp = TempDir::new().unwrap();
        write_credential(temp.path(), "/run/sluice/claude/token", b"secret").unwrap();
        assert_eq!(
            fs::read(temp.path().join("claude/token")).unwrap(),
            b"secret"
        );
        assert!(write_credential(temp.path(), "/run/sluice/../escape", b"x").is_err());
        assert!(!temp.path().parent().unwrap().join("escape").exists());
    }

    #[cfg(unix)]
    #[test]
    fn files_are_0600_and_directories_0700() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = TempDir::new().unwrap();
        write_credential(temp.path(), "/run/sluice/agent/token", b"secret").unwrap();
        let file = temp.path().join("agent/token");
        let dir = temp.path().join("agent");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
