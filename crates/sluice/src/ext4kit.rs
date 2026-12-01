//! The ext4kit boundary.
//!
//! ext4kit is imported as a library: `ext4kit::tracked::create` and
//! `ext4kit::tracked::snapshot`. Neither entry point is available yet, so
//! `new` uses a temporary CLI adapter (plain `create`) until they land.
//! Snapshot support will go through the same trait.
//!
//! Sluice never reads the image, its sidecar, or the git refs through
//! this boundary; it only asks for the operation and surfaces the result.

use anyhow::{Context as _, Result, bail};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::state::Folder;

/// Everything `new` needs to build one work disk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkDiskSpec {
    /// Where ext4kit writes the image, and its sidecar beside it.
    pub image: PathBuf,
    /// The requested filesystem size, journal included.
    pub size_mib: u32,
    /// The unique ext4kit label for this sandbox incarnation.
    pub label: String,
    /// Whether gitignored files are part of the tracked baseline.
    pub include_ignored: bool,
    /// Host folders and their absolute image targets.
    pub folders: Vec<Folder>,
}

/// The work-disk operations sluice needs from ext4kit.
///
/// A trait rather than direct calls so every command can be exercised
/// against a fake without a filesystem image, and so the temporary CLI
/// adapter can be replaced by the library API without touching the
/// commands.
pub trait WorkDiskBuilder: Send + Sync {
    /// A cheap preflight before any state is created: can the builder run?
    fn check(&self) -> Result<()> {
        Ok(())
    }

    /// Creates the image, the tracked sidecar and the base refs.
    fn create(&self, spec: &WorkDiskSpec) -> Result<()>;
}

/// Lets tests keep a handle to a fake after it has been boxed as a trait
/// object.
impl<T: WorkDiskBuilder + ?Sized> WorkDiskBuilder for std::sync::Arc<T> {
    fn check(&self) -> Result<()> {
        (**self).check()
    }

    fn create(&self, spec: &WorkDiskSpec) -> Result<()> {
        (**self).create(spec)
    }
}

/// The temporary CLI adapter used until ext4kit's tracked API lands.
#[derive(Clone, Debug)]
pub struct Ext4kitCli {
    program: PathBuf,
}

impl Ext4kitCli {
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    /// Uses `$SLUICE_EXT4KIT` when set, otherwise `ext4kit` from `PATH`.
    #[must_use]
    pub fn from_env() -> Self {
        let program = std::env::var_os("SLUICE_EXT4KIT")
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from("ext4kit"), PathBuf::from);
        Self::new(program)
    }

    /// Runs `ext4kit create --help` as a preflight, so a missing or broken
    /// ext4kit fails before `new` creates any state.
    fn check_available(&self) -> Result<()> {
        check_program(&self.program)
    }
}

/// The preflight shared by the work-disk builder and the image puller.
fn check_program(program: &std::path::Path) -> Result<()> {
    let output = Command::new(program)
        .args(["create", "--help"])
        .stdin(Stdio::null())
        .output()
        .with_context(|| {
            format!(
                "cannot run ext4kit ({}); install it or set SLUICE_EXT4KIT",
                program.display()
            )
        })?;
    if !output.status.success() {
        bail!(
            "{} create --help failed with {}",
            program.display(),
            output.status
        );
    }
    Ok(())
}

/// The filesystem UUID written by `ext4kit create --track`, as the guest
/// needs it on the kernel command line.
///
/// It is 32 lower-case hex digits, the compact form `blkid` prints as
/// `8-4-4-4-12` after hyphenation. The guest's superblock reader produces
/// the same compact form and compares `sluice.work_uuid` against it after
/// stripping any hyphens, so no hyphenated form is passed around.
///
/// Sluice otherwise never reads the sidecar. When the ext4kit library
/// returns `fs_uuid` from `tracked::create`, this function goes away and
/// `new` records the value in `sandbox.toml`. Until then the sidecar is
/// the only place the UUID exists: the CLI does not print it, and reading
/// the image is ext4kit's job.
pub fn tracked_image_uuid(sidecar: &std::path::Path) -> Result<String> {
    let text = std::fs::read_to_string(sidecar).with_context(|| {
        format!(
            "cannot read {}; the work disk must be created with `ext4kit create --track`",
            sidecar.display()
        )
    })?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .with_context(|| format!("{} is not a valid tracking sidecar", sidecar.display()))?;
    let version = value
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    if version > 1 {
        bail!(
            "{} has sidecar version {version}; this sluice understands version 1",
            sidecar.display()
        );
    }
    let uuid = value
        .get("image_uuid")
        .and_then(serde_json::Value::as_str)
        .with_context(|| format!("{} has no image_uuid", sidecar.display()))?;
    let uuid = uuid.replace('-', "").to_ascii_lowercase();
    if uuid.len() != 32 || !uuid.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!(
            "{} records an invalid image_uuid: {uuid:?}",
            sidecar.display()
        );
    }
    Ok(uuid)
}

/// The image import sluice needs to populate the cache.
///
/// Like [`WorkDiskBuilder`], this is a trait so the commands can be tested
/// without a registry, a container engine or a real image.
pub trait ImagePuller: Send + Sync {
    /// A cheap preflight: can the OCI importer run?
    fn check(&self) -> Result<()>;

    /// Imports `image` into `output`, which must not exist yet.
    fn pull(&self, image: &str, output: &std::path::Path) -> Result<()>;
}

impl<T: ImagePuller + ?Sized> ImagePuller for std::sync::Arc<T> {
    fn check(&self) -> Result<()> {
        (**self).check()
    }

    fn pull(&self, image: &str, output: &std::path::Path) -> Result<()> {
        (**self).pull(image, output)
    }
}

/// The transitional CLI adapter for `ext4kit create --from`.
#[derive(Clone, Debug)]
pub struct Ext4kitImagePuller {
    program: PathBuf,
}

impl Ext4kitImagePuller {
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    /// Uses `$SLUICE_EXT4KIT` when set, otherwise `ext4kit` from `PATH`.
    #[must_use]
    pub fn from_env() -> Self {
        let program = std::env::var_os("SLUICE_EXT4KIT")
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from("ext4kit"), PathBuf::from);
        Self::new(program)
    }
}

impl ImagePuller for Ext4kitImagePuller {
    fn check(&self) -> Result<()> {
        check_program(&self.program)
    }

    fn pull(&self, image: &str, output: &std::path::Path) -> Result<()> {
        let status = Command::new(&self.program)
            .arg("create")
            .arg("--from")
            .arg(image)
            .arg(output)
            .stdin(Stdio::null())
            // The import can take minutes; its progress belongs on the
            // user's terminal rather than in a buffer.
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .with_context(|| {
                format!(
                    "cannot run ext4kit ({}); install it or set SLUICE_EXT4KIT",
                    self.program.display()
                )
            })?;
        if !status.success() {
            bail!("ext4kit create --from {image} failed with {status}");
        }
        Ok(())
    }
}

impl WorkDiskBuilder for Ext4kitCli {
    fn check(&self) -> Result<()> {
        self.check_available()
    }

    fn create(&self, spec: &WorkDiskSpec) -> Result<()> {
        let mut command = Command::new(&self.program);
        command.arg("create");
        for folder in &spec.folders {
            command
                .arg("--add")
                .arg(format!("{}:{}", folder.host, folder.target));
        }
        command
            .arg("--track")
            .arg("--label")
            .arg(&spec.label)
            .arg("--size")
            .arg(spec.size_mib.to_string());
        if spec.include_ignored {
            command.arg("--include-ignored");
        }
        command
            .arg(&spec.image)
            .stdin(Stdio::null())
            // Progress goes straight to the user's terminal; sluice adds
            // only the final summary.
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let status = command.status().with_context(|| {
            format!(
                "cannot run ext4kit ({}); install it or set SLUICE_EXT4KIT",
                self.program.display()
            )
        })?;
        if !status.success() {
            bail!("ext4kit create failed with {status}; the sandbox was not created");
        }
        Ok(())
    }
}

/// A builder that records requests and writes a placeholder image, so
/// command tests need neither ext4kit nor a real ext4 filesystem.
#[cfg(test)]
#[derive(Default)]
pub struct FakeWorkDiskBuilder {
    pub calls: std::sync::Mutex<Vec<WorkDiskSpec>>,
    pub fail_with: Option<String>,
}

#[cfg(test)]
impl FakeWorkDiskBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn failing(message: &str) -> Self {
        Self {
            fail_with: Some(message.to_owned()),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn calls(&self) -> Vec<WorkDiskSpec> {
        self.calls.lock().unwrap().clone()
    }
}

/// A puller that records requests and writes a placeholder image.
#[cfg(test)]
#[derive(Default)]
pub struct FakeImagePuller {
    pub calls: std::sync::Mutex<Vec<(String, PathBuf)>>,
    pub fail_with: Option<String>,
}

#[cfg(test)]
impl FakeImagePuller {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn failing(message: &str) -> Self {
        Self {
            fail_with: Some(message.to_owned()),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn calls(&self) -> Vec<(String, PathBuf)> {
        self.calls.lock().unwrap().clone()
    }
}

#[cfg(test)]
impl ImagePuller for FakeImagePuller {
    fn check(&self) -> Result<()> {
        if let Some(message) = &self.fail_with {
            bail!("{message}");
        }
        Ok(())
    }

    fn pull(&self, image: &str, output: &std::path::Path) -> Result<()> {
        if let Some(message) = &self.fail_with {
            bail!("{message}");
        }
        self.calls
            .lock()
            .unwrap()
            .push((image.to_owned(), output.to_path_buf()));
        std::fs::write(output, b"fake root image")
            .with_context(|| format!("cannot write {}", output.display()))?;
        Ok(())
    }
}

#[cfg(test)]
impl WorkDiskBuilder for FakeWorkDiskBuilder {
    fn create(&self, spec: &WorkDiskSpec) -> Result<()> {
        self.calls.lock().unwrap().push(spec.clone());
        if let Some(message) = &self.fail_with {
            bail!("{message}");
        }
        std::fs::write(&spec.image, b"fake ext4 image")
            .with_context(|| format!("cannot write {}", spec.image.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fake_records_the_spec_and_writes_the_image() {
        let temp = tempfile::TempDir::new().unwrap();
        let image = temp.path().join("work.img");
        let spec = WorkDiskSpec {
            image: image.clone(),
            size_mib: 2048,
            label: "demo-3f9a1c".to_owned(),
            include_ignored: true,
            folders: vec![Folder {
                host: "/src".to_owned(),
                target: "/work/src".to_owned(),
                repo: "/src".to_owned(),
            }],
        };
        let builder = FakeWorkDiskBuilder::new();
        builder.create(&spec).unwrap();
        assert_eq!(builder.calls(), vec![spec]);
        assert_eq!(std::fs::read(image).unwrap(), b"fake ext4 image");
    }

    #[test]
    fn a_missing_ext4kit_names_the_environment_variable() {
        let builder = Ext4kitCli::new("definitely-not-ext4kit");
        let error = builder.check_available().unwrap_err().to_string();
        assert!(error.contains("SLUICE_EXT4KIT"), "{error}");
    }

    #[test]
    fn the_tracked_uuid_is_normalized_and_validated() {
        let temp = tempfile::TempDir::new().unwrap();
        let sidecar = temp.path().join("work.img.ext4kit-tracked");
        std::fs::write(
            &sidecar,
            r#"{"version":1,"image_uuid":"6F1C-2A3B-4C5D-6E7F-8091-A2B3C4D5E6F7"}"#,
        )
        .unwrap();
        assert_eq!(
            tracked_image_uuid(&sidecar).unwrap(),
            "6f1c2a3b4c5d6e7f8091a2b3c4d5e6f7"
        );

        std::fs::write(&sidecar, r#"{"version":2,"image_uuid":"00"}"#).unwrap();
        let error = tracked_image_uuid(&sidecar).unwrap_err().to_string();
        assert!(error.contains("version 2"), "{error}");

        std::fs::write(&sidecar, r#"{"version":1}"#).unwrap();
        let error = tracked_image_uuid(&sidecar).unwrap_err().to_string();
        assert!(error.contains("no image_uuid"), "{error}");

        std::fs::remove_file(&sidecar).unwrap();
        let error = tracked_image_uuid(&sidecar).unwrap_err().to_string();
        assert!(error.contains("--track"), "{error}");
    }
}
