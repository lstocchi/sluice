//! Small helpers shared by the state, config and command modules.

use anyhow::{Context as _, Result, bail};
use sluice_proto::WORK_MOUNT_POINT;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The current time as Unix seconds, saturating at zero for clocks before
/// the epoch.
#[must_use]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Lower-case hexadecimal, as used by git and by ext4kit's sidecar.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Normalizes a host path the way ext4kit records it, so the same
/// directory always serializes to one string: on Windows, `/` separators,
/// an upper-case drive letter and no `\\?\` prefix; on every platform, no
/// trailing separator. Elsewhere `\` is a legal filename byte, so none of
/// the Windows rewriting may run there.
///
/// The path must be valid UTF-8. A lossy conversion would silently record
/// a path that cannot be opened again, so an exotic name is an error.
pub fn normalize_host_path(path: &Path) -> Result<String> {
    let mut text = path
        .to_str()
        .with_context(|| format!("{} is not valid UTF-8", path.display()))?
        .to_owned();
    #[cfg(windows)]
    {
        text = text.replace('\\', "/");
        if let Some(rest) = text
            .strip_prefix("//?/")
            .filter(|rest| rest.len() >= 2 && rest.as_bytes()[1] == b':')
        {
            text = rest.to_owned();
        }
        if text.len() >= 2 && text.as_bytes()[1] == b':' && text.as_bytes()[0].is_ascii_alphabetic()
        {
            let drive = text[..1].to_uppercase();
            text = format!("{drive}{}", &text[1..]);
        }
    }
    while text.len() > 3 && text.ends_with('/') {
        text.pop();
    }
    Ok(text)
}

/// Rejects an image path that is not absolute and slash-separated, and
/// returns its normalized form without `.` or `..` components.
pub fn normalize_image_path(path: &str) -> Result<String> {
    if !path.starts_with('/') {
        bail!("image path must be absolute: {path}");
    }
    let mut components: Vec<&str> = Vec::new();
    for component in path.split('/').filter(|part| !part.is_empty()) {
        match component {
            "." | ".." => bail!("image path cannot contain '.' or '..': {path}"),
            other => components.push(other),
        }
    }
    Ok(if components.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", components.join("/"))
    })
}

/// Maps the target the user gives on the command line to the path sluice
/// stores. Targets name guest paths without the work disk's mount point:
/// `/app` becomes `/work/app`, while a path that already names the disk
/// (`/work/app`) is kept as it is.
///
/// Returns `None` when the path names the disk root itself (`/` or
/// `/work`): that is the filesystem, which already holds `lost+found`, not
/// an entry a folder can become, so ext4kit's exact targets
/// (`HostPath::at`) cannot name it. The caller refuses it with a message
/// that names the offending `--folder`. A name that merely starts with the
/// mount point but is not below it (`/workspace`) is placed at
/// `/work/workspace`, like any other path.
pub fn work_target(guest_path: &str) -> Result<Option<String>> {
    let path = normalize_image_path(guest_path)?;
    if path == "/" || path == WORK_MOUNT_POINT {
        return Ok(None);
    }
    if path
        .strip_prefix(WORK_MOUNT_POINT)
        .is_some_and(|rest| rest.starts_with('/'))
    {
        Ok(Some(path))
    } else {
        Ok(Some(format!("{WORK_MOUNT_POINT}{path}")))
    }
}

/// The target a folder gets when `--folder` names none: its host name,
/// directly below the mount point. Unlike [`work_target`] it never strips
/// the mount point, so a host folder named `work` lands at `/work/work`
/// rather than being mistaken for the disk root.
pub fn default_work_target(name: &str) -> Result<String> {
    normalize_image_path(&format!("{WORK_MOUNT_POINT}/{name}"))
}

/// Rejects a stored, normalized image target that is not strictly below
/// [`WORK_MOUNT_POINT`], where the guest mounts the work disk.
/// `sandbox.toml` validation calls this after [`normalize_image_path`], so
/// a hand-edited state file cannot map a folder outside the work disk.
/// Targets typed on the command line never reach it unqualified:
/// [`work_target`] and [`default_work_target`] already place them below the
/// mount point, so the message speaks to someone editing the state file,
/// where targets are stored fully qualified.
///
/// The mount point itself is refused: it is the work image's root, which
/// holds `lost+found` and is the filesystem rather than an entry a folder
/// can become, so ext4kit's exact targets (`HostPath::at`) cannot name it.
pub fn require_work_target(target: &str) -> Result<()> {
    let below = target
        .strip_prefix(WORK_MOUNT_POINT)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|rest| !rest.is_empty());
    if !below {
        bail!(
            "stored folder target must be a path below {WORK_MOUNT_POINT}, \
             such as {WORK_MOUNT_POINT}/src: {target}"
        );
    }
    Ok(())
}

/// Normalizes a credential guest path and requires it to name a file under
/// `/run/sluice/`, the tmpfs the guest mounts the credentials into. Both
/// `new` and `sandbox.toml` validation call this, so a hand-edited state
/// file cannot point a credential somewhere else in the guest.
pub fn normalize_credential_guest(guest: &str) -> Result<String> {
    let normalized = normalize_image_path(guest)?;
    if normalized
        .strip_prefix("/run/sluice/")
        .is_none_or(str::is_empty)
    {
        bail!("credential guest path must name a file under /run/sluice/: {guest}");
    }
    Ok(normalized)
}

/// Whether one normalized image target is the other or an ancestor of it.
/// An ancestor is a string prefix followed by `/`; the root is an ancestor
/// of everything.
#[must_use]
pub fn targets_overlap(a: &str, b: &str) -> bool {
    fn contains(ancestor: &str, path: &str) -> bool {
        ancestor == "/"
            || path == ancestor
            || path
                .strip_prefix(ancestor)
                .is_some_and(|rest| rest.starts_with('/'))
    }
    contains(a, b) || contains(b, a)
}

/// The user's home directory, used for `~` in config paths.
pub fn user_home() -> Result<PathBuf> {
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let value: OsString = std::env::var_os(key)
        .with_context(|| format!("{key} is not set; cannot resolve the home directory"))?;
    let path = PathBuf::from(value);
    if path.as_os_str().is_empty() {
        bail!("{key} is empty; cannot resolve the home directory");
    }
    Ok(path)
}

/// Expands a leading `~` (or `~/`) using the user's home directory.
pub fn expand_tilde(input: &str) -> Result<PathBuf> {
    if input == "~" {
        return user_home();
    }
    if let Some(rest) = input
        .strip_prefix("~/")
        .or_else(|| input.strip_prefix("~\\"))
    {
        return Ok(user_home()?.join(rest));
    }
    Ok(PathBuf::from(input))
}

/// Writes `bytes` to `path` through a uniquely named temporary file in the
/// same directory. On Windows `rename` cannot replace an existing file, so
/// an old file is removed first; readers can therefore see either the old
/// or the new contents, never a partial write.
///
/// The temporary name carries fresh random bytes and is opened with
/// `create_new`, so two concurrent writers of the same file never share a
/// scratch file and cannot truncate each other's half-written contents. A
/// failed write removes the scratch file instead of leaving it behind.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    let file_name = path
        .file_name()
        .with_context(|| format!("{} has no file name", path.display()))?;
    let (temp, mut file) = create_temp_file(parent, file_name)?;

    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write {}", temp.display()));
    // Close the handle before renaming: Windows refuses to replace a path
    // while a handle to it is still open.
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }

    if let Err(error) = fs::rename(&temp, path) {
        if path.exists() {
            if let Err(error) = fs::remove_file(path) {
                let _ = fs::remove_file(&temp);
                return Err(error).with_context(|| format!("cannot replace {}", path.display()));
            }
            if let Err(error) = fs::rename(&temp, path) {
                let _ = fs::remove_file(&temp);
                return Err(error).with_context(|| {
                    format!("cannot rename {} to {}", temp.display(), path.display())
                });
            }
        } else {
            let _ = fs::remove_file(&temp);
            return Err(error).with_context(|| {
                format!("cannot rename {} to {}", temp.display(), path.display())
            });
        }
    }
    #[cfg(unix)]
    {
        // The rename is only durable once the directory entry itself is on
        // disk. Windows flushes the metadata as part of the rename.
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .with_context(|| format!("cannot sync {}", parent.display()))?;
    }
    Ok(())
}

/// Creates a fresh scratch file beside `file_name`, retrying the
/// vanishingly unlikely name collision instead of truncating an existing
/// file. The name starts with a dot so a listing hides it while a write is
/// in flight.
fn create_temp_file(parent: &Path, file_name: &OsStr) -> Result<(PathBuf, fs::File)> {
    for _ in 0..16 {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random)
            .map_err(|error| anyhow::anyhow!("cannot read random bytes: {error}"))?;
        let temp = parent.join(format!(
            ".{}.{}.tmp",
            file_name.to_string_lossy(),
            hex_encode(&random),
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        match options.open(&temp) {
            Ok(file) => return Ok((temp, file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error).with_context(|| format!("cannot create {}", temp.display()));
            }
        }
    }
    bail!(
        "cannot create a unique temporary file for {}",
        file_name.to_string_lossy()
    )
}

/// Splits `HOST[:/PATH]` at the last `:/` that is not a Windows drive
/// prefix, mirroring ext4kit's `--add` parser. With no target the second
/// element is `None`; the caller derives the default from the host name.
#[must_use]
pub fn split_folder_spec(spec: &str) -> (&str, Option<&str>) {
    match spec
        .rfind(":/")
        .filter(|&index| !is_windows_drive_separator(spec, index))
    {
        Some(separator) => (&spec[..separator], Some(&spec[separator + 1..])),
        None => (spec, None),
    }
}

/// Whether `index` is the `:/` of a Windows `C:/` prefix rather than a
/// host/target separator.
fn is_windows_drive_separator(value: &str, index: usize) -> bool {
    // The slice below would underflow; a `:/` at offset zero is never a
    // drive prefix anyway.
    if index == 0 {
        return false;
    }
    let Some(&drive) = value.as_bytes().get(index - 1) else {
        return false;
    };
    if !drive.is_ascii_alphabetic() {
        return false;
    }
    let prefix = &value[..index - 1];
    prefix.is_empty() || prefix.ends_with(r"\\?\") || prefix.ends_with("//?/")
}

/// Renders a MiB count as GiB with one decimal, for CLI output.
#[must_use]
pub fn format_mib(mib: u64) -> String {
    if mib < 1024 {
        format!("{mib} MiB")
    } else {
        // Integer tenths avoid a lossy float cast and keep 2.0 GiB exact.
        let whole = mib / 1024;
        let tenth = (mib % 1024) * 10 / 1024;
        format!("{whole}.{tenth} GiB")
    }
}

/// Quotes a path for the shell on the host rendering the report. The
/// supervisor and the CLI run on the same platform, so one form fits the
/// shell the user will paste into: Unix gets single quotes, which stop `$`,
/// backticks and `"` from expanding; Windows keeps double quotes, which
/// suit cmd.exe and PowerShell for ordinary paths. A Windows path
/// containing `$` or a backtick is still ambiguous under PowerShell, but
/// those are vanishingly rare in a repository path.
#[must_use]
pub fn shell_quote(path: &str) -> String {
    #[cfg(unix)]
    {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
    #[cfg(not(unix))]
    {
        format!("\"{}\"", path.replace('"', "\"\""))
    }
}

/// The final path component, normalized for use as an image target.
pub fn last_component(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("{} has no UTF-8 file name", path.display()))
}

/// Whether `path` is absolute on this platform. Kept here so path
/// validation reads the same in every command.
#[must_use]
pub fn is_absolute(path: &Path) -> bool {
    path.is_absolute() && path.components().next().is_some()
}

/// Rejects a relative host path, so a sandbox never depends on the CLI's
/// working directory.
pub fn require_absolute_host(path: &Path) -> Result<()> {
    if !is_absolute(path) || path.components().any(|part| part == Component::ParentDir) {
        bail!(
            "host folder must be an absolute path without '..': {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_is_lower_case_and_padded() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }

    #[test]
    fn folder_specs_split_like_ext4kit_add() {
        assert_eq!(split_folder_spec("/tmp/src"), ("/tmp/src", None));
        assert_eq!(
            split_folder_spec("/tmp/src:/work/src"),
            ("/tmp/src", Some("/work/src"))
        );
        #[cfg(windows)]
        {
            assert_eq!(split_folder_spec("C:/src"), ("C:/src", None));
            assert_eq!(
                split_folder_spec("C:/src:/work/src"),
                ("C:/src", Some("/work/src"))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_host_paths_are_refused_instead_of_lossily_rewritten() {
        use std::os::unix::ffi::OsStrExt as _;
        let path = PathBuf::from(OsStr::from_bytes(b"/tmp/\xff"));
        assert!(normalize_host_path(&path).is_err());
    }

    #[test]
    fn image_paths_normalize_and_reject_parent_components() {
        assert_eq!(normalize_image_path("/work/src/").unwrap(), "/work/src");
        assert_eq!(normalize_image_path("/").unwrap(), "/");
        assert_eq!(normalize_image_path("//work//src").unwrap(), "/work/src");
        assert!(normalize_image_path("work/src").is_err());
        assert!(normalize_image_path("/work/../etc").is_err());
    }

    #[test]
    fn work_targets_are_confined_to_slash_work() {
        assert!(require_work_target("/work/src").is_ok());
        assert!(require_work_target("/work/a/b").is_ok());
        // The mount point is the image root, not a folder target.
        for outside in ["/", "/work", "/work/", "/etc", "/workflow"] {
            assert!(require_work_target(outside).is_err(), "{outside}");
        }
    }

    #[test]
    fn guest_paths_are_placed_below_the_work_mount_point() {
        let mapped = |path: &str| work_target(path).unwrap();
        assert_eq!(mapped("/app").as_deref(), Some("/work/app"));
        assert_eq!(mapped("/app/sub").as_deref(), Some("/work/app/sub"));
        // A name that only shares the prefix is placed below the mount
        // point, not mistaken for an already-qualified target.
        assert_eq!(mapped("/workspace").as_deref(), Some("/work/workspace"));
        // An already-qualified target is kept.
        assert_eq!(mapped("/work/app").as_deref(), Some("/work/app"));
        // Normalization happens before mapping.
        assert_eq!(mapped("/app/").as_deref(), Some("/work/app"));
        assert_eq!(mapped("//app//sub").as_deref(), Some("/work/app/sub"));
        for root in ["/", "//", "/work", "/work/"] {
            assert_eq!(mapped(root), None, "{root} names the disk root");
        }
        assert!(work_target("app").is_err(), "a relative path is refused");
        assert!(
            work_target("/app/../etc").is_err(),
            "a path with '..' is refused"
        );
    }

    #[test]
    fn a_default_target_never_strips_the_mount_point() {
        assert_eq!(default_work_target("src").unwrap(), "/work/src");
        // A host folder named like the mount point is a name of its own.
        assert_eq!(default_work_target("work").unwrap(), "/work/work");
    }

    #[test]
    fn credential_guests_must_normalize_under_run_sluice() {
        assert_eq!(
            normalize_credential_guest("/run/sluice/claude/.credentials.json").unwrap(),
            "/run/sluice/claude/.credentials.json"
        );
        assert_eq!(
            normalize_credential_guest("//run//sluice//key").unwrap(),
            "/run/sluice/key"
        );
        for bad in [
            "/run/sluice/../etc/shadow",
            "/run/sluice/",
            "/run/sluice",
            "/etc/passwd",
        ] {
            assert!(normalize_credential_guest(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn targets_overlap_covers_the_root_and_component_boundaries() {
        assert!(targets_overlap("/", "/work/src"));
        assert!(targets_overlap("/work", "/work/src"));
        assert!(targets_overlap("/work/a", "/work/a/b"));
        assert!(!targets_overlap("/work/a", "/work/ab"));
        assert!(!targets_overlap("/work/a", "/work/b"));
    }

    #[test]
    fn atomic_writes_replace_contents_and_leave_no_scratch_file() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("config.toml");
        atomic_write(&path, b"one").unwrap();
        atomic_write(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        let leftovers: Vec<_> = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("config.toml")]);
    }

    #[test]
    fn mib_formatting_switches_at_a_gibibyte() {
        assert_eq!(format_mib(512), "512 MiB");
        assert_eq!(format_mib(1024), "1.0 GiB");
        assert_eq!(format_mib(2048), "2.0 GiB");
        assert_eq!(format_mib(1536), "1.5 GiB");
    }

    #[test]
    fn relative_host_paths_are_refused() {
        let absolute = std::env::temp_dir().join("sluice-host");
        assert!(require_absolute_host(&absolute).is_ok());
        assert!(require_absolute_host(&absolute.join("..")).is_err());
        assert!(require_absolute_host(Path::new("src")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn shell_quotes_single_quote_paths_on_unix() {
        assert_eq!(shell_quote("/src/$x"), "'/src/$x'");
        assert_eq!(shell_quote("/it's"), "'/it'\\''s'");
    }

    #[cfg(windows)]
    #[test]
    fn shell_quotes_double_quote_paths_on_windows() {
        assert_eq!(shell_quote("C:/src"), "\"C:/src\"");
        assert_eq!(shell_quote("C:/a\"b"), "\"C:/a\"\"b\"");
    }
}
