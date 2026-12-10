//! The ext4kit boundary.
//!
//! ext4kit is imported as a library. Snapshots run through
//! `ext4kit::tracked::snapshot` behind [`Snapshotter`], because the freeze
//! guard (`before_publish`) has to run in the same process between the last
//! image read and the ref update. `new` still shells out to `ext4kit create`
//! through [`Ext4kitCli`], and OCI images are still pulled through
//! [`Ext4kitImagePuller`], until those library entry points are ready; the
//! UUID is read from the sidecar for the same reason. These boundaries are
//! traits, so the commands do not change when the CLI adapters go away.
//!
//! Sluice never reads the image or its sidecar through this boundary; it
//! only asks for the operation and surfaces the result. The one exception
//! is the UUID pre-check in [`Ext4kitSnapshotter`], which opens the image
//! once to classify a mismatch with a typed reason before ext4kit opens
//! it again for the walk.

use anyhow::{Context as _, Result, bail};
use ext4kit::tracked::snapshot::Gate;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[cfg(test)]
use std::sync::Mutex;
#[cfg(test)]
use std::time::Duration;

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
    /// Host folders with their guest-rooted targets (`/work/...`), as
    /// stored in the sandbox state. Each builder maps them to its own
    /// path space: [`Ext4kitCli`] strips the `/work` mount point with
    /// [`image_target`] before handing a target to ext4kit.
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

/// Maps a [`Folder::target`](crate::state::Folder::target) guest path to the
/// path ext4kit writes into the work image.
///
/// The guest mounts the work image at `/work`, so the image root is that
/// mount point: a folder targeting `/work/src` lives at `/src` in the
/// image. Handing ext4kit the guest path unchanged would put it at
/// `/work/src` inside the image, i.e. `/work/work/src` in the guest, and
/// the agent's configured working directory would not exist.
///
/// A target outside `/work` is returned unchanged. The suffix must start
/// with `/` for the same reason: `"/workspace"` also begins with `"/work"`,
/// and stripping blindly would turn it into the relative path `"space"`.
#[must_use]
pub fn image_target(guest_target: &str) -> &str {
    match guest_target.strip_prefix("/work") {
        Some("") => "/",
        Some(rest) if rest.starts_with('/') => rest,
        _ => guest_target,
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

/// What one repository's snapshot did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RepoSnapshotOutcome {
    /// `head` moved to this commit.
    Published(String),
    /// The image held the same tree as the previous head.
    NoChanges,
    /// Another run moved `head` while this one was building.
    Concurrent,
    /// The snapshot was refused or failed; the message says why.
    Failed(String),
}

/// One repository's result, with the notes its build produced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepoSnapshot {
    pub root: String,
    pub outcome: RepoSnapshotOutcome,
    pub notes: Vec<String>,
}

/// A completed ext4kit snapshot run, in sluice's terms.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotReport {
    pub label: String,
    pub repos: Vec<RepoSnapshot>,
    /// Run-level notes: untracked mappings, the UUID override.
    pub notes: Vec<String>,
    /// The gates an `--allow-unstable` run published despite.
    pub gates: Vec<String>,
}

impl SnapshotReport {
    /// Whether any repository lost its compare-and-swap, which a retry can
    /// resolve.
    #[must_use]
    pub fn has_concurrent(&self) -> bool {
        self.repos
            .iter()
            .any(|repo| repo.outcome == RepoSnapshotOutcome::Concurrent)
    }
}

/// ext4kit's default per-blob limit for a snapshot, in bytes. `sluice
/// snapshot` uses it unless `--max-blob-size` overrides it, and `rm`'s
/// final snapshot always uses it.
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 100 * 1024 * 1024;

/// The categories sluice branches on when a snapshot fails as a whole.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotFailureKind {
    /// The stability check found writes during the run; retry once.
    Unstable,
    /// The freeze was lost before publication; retry once.
    FreezeLost,
    /// A repository's compare-and-swap lost the race; a retry is
    /// self-healing.
    Concurrent,
    /// The journal still holds transactions under a confirmed freeze;
    /// surface it, because this is a coherence bug or an agent fighting
    /// the freeze.
    JournalNotEmpty,
    /// The image UUID disagrees with the sidecar; the user decides with
    /// `--ignore-uuid`.
    UuidMismatch,
    /// The run would stream more than its budget; the user decides the
    /// limits.
    BudgetExceeded,
    /// The image could not be read at all.
    Reader,
    /// Anything else: a build error, a git error.
    Other,
}

impl SnapshotFailureKind {
    /// Whether a fresh freeze and run may succeed without user input.
    #[must_use]
    pub fn retryable(self) -> bool {
        matches!(self, Self::Unstable | Self::FreezeLost | Self::Concurrent)
    }
}

/// A run-level snapshot failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotFailure {
    pub kind: SnapshotFailureKind,
    pub message: String,
}

impl SnapshotFailure {
    #[must_use]
    pub fn new(kind: SnapshotFailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// Everything one snapshot run needs from ext4kit.
pub struct SnapshotSpec {
    pub image: PathBuf,
    pub allow_unstable: bool,
    pub ignore_uuid: bool,
    /// Per-blob limit; a larger file is reported and left out.
    pub max_blob_bytes: u64,
    /// Per-run budget; `None` uses the image's size.
    pub max_total_bytes: Option<u64>,
    /// A crash-recovered image (`needs_recovery` set, journal empty) is a
    /// crash marker rather than a lost freeze.
    pub crash_recovery_ok: bool,
    /// Checked immediately before the compare-and-swap; returning `false`
    /// refuses publication.
    pub before_publish: Box<dyn Fn() -> bool>,
}

/// The snapshot operation, behind a trait so the supervisor's freeze logic
/// is tested without an ext4 image or a git repository.
pub trait Snapshotter: Send + Sync {
    fn snapshot(&self, spec: SnapshotSpec) -> Result<SnapshotReport, SnapshotFailure>;
}

impl<T: Snapshotter + ?Sized> Snapshotter for std::sync::Arc<T> {
    fn snapshot(&self, spec: SnapshotSpec) -> Result<SnapshotReport, SnapshotFailure> {
        (**self).snapshot(spec)
    }
}

/// The library-backed snapshotter: the only implementation in production.
///
/// The image is opened once to classify the run-level refusals (UUID,
/// journal and freeze state) with their real reasons rather than by
/// matching ext4kit's error text; ext4kit then opens it again for the
/// walk.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ext4kitSnapshotter;

impl Ext4kitSnapshotter {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Snapshotter for Ext4kitSnapshotter {
    fn snapshot(&self, spec: SnapshotSpec) -> Result<SnapshotReport, SnapshotFailure> {
        use ext4kit::ext4::reader::ImageReader;
        use ext4kit::tracked::sidecar::{self, Sidecar};
        use ext4kit::tracked::snapshot::{self, RepoOutcome, SnapshotOptions};

        let (reader, state) = ImageReader::open(&spec.image).map_err(|error| {
            SnapshotFailure::new(
                SnapshotFailureKind::Reader,
                format!("cannot read {}: {error:#}", spec.image.display()),
            )
        })?;
        let sidecar = Sidecar::load(&spec.image).map_err(|error| {
            SnapshotFailure::new(
                SnapshotFailureKind::Reader,
                format!(
                    "cannot read the tracking sidecar of {}: {error:#}",
                    spec.image.display()
                ),
            )
        })?;
        let found = sidecar::uuid_hex(&reader.fs_uuid());
        if found != sidecar.image_uuid && !spec.ignore_uuid {
            return Err(SnapshotFailure::new(
                SnapshotFailureKind::UuidMismatch,
                format!(
                    "the image UUID {found} does not match the tracking sidecar's {}; \
                     pass --ignore-uuid to snapshot it anyway",
                    sidecar.image_uuid
                ),
            ));
        }

        // The same state gates ext4kit applies before its walk. Classifying
        // them here keeps the typed reason instead of ext4kit's prose.
        let gates = snapshot::state_gates(&state, spec.crash_recovery_ok);
        if !gates.is_empty() && !spec.allow_unstable {
            let kind = match gates.first() {
                Some(Gate::JournalNotEmpty) => SnapshotFailureKind::JournalNotEmpty,
                Some(Gate::FreezeLost | Gate::BeforePublish) => SnapshotFailureKind::FreezeLost,
                Some(Gate::Unstable) | None => SnapshotFailureKind::Unstable,
            };
            return Err(SnapshotFailure::new(
                kind,
                format!(
                    "refusing to snapshot {}: {}",
                    spec.image.display(),
                    gate_text(&gates)
                ),
            ));
        }

        let options = SnapshotOptions {
            max_blob_bytes: spec.max_blob_bytes,
            max_total_bytes: spec.max_total_bytes.unwrap_or_else(|| {
                std::fs::metadata(&spec.image).map_or(u64::MAX, |meta| meta.len())
            }),
            unix_time: crate::util::now_unix(),
            allow_unstable: spec.allow_unstable,
            ignore_uuid: spec.ignore_uuid,
            crash_recovery_ok: spec.crash_recovery_ok,
            before_publish: Some(spec.before_publish),
            after_build: None,
            dry_run: false,
        };
        let outcome =
            snapshot::snapshot(&spec.image, &options).map_err(|error| classify_error(&error))?;
        Ok(SnapshotReport {
            label: sidecar.label,
            repos: outcome
                .repos
                .into_iter()
                .map(|report| RepoSnapshot {
                    root: report.root,
                    outcome: match report.outcome {
                        RepoOutcome::Published(sha) => RepoSnapshotOutcome::Published(sha),
                        RepoOutcome::NoChanges => RepoSnapshotOutcome::NoChanges,
                        RepoOutcome::Concurrent => RepoSnapshotOutcome::Concurrent,
                        RepoOutcome::Failed(reason) => RepoSnapshotOutcome::Failed(reason),
                        RepoOutcome::Planned(_) => {
                            RepoSnapshotOutcome::Failed("unexpected dry-run plan".to_owned())
                        }
                    },
                    notes: report.notes,
                })
                .collect(),
            notes: outcome.notes,
            gates: outcome.gates.iter().map(ToString::to_string).collect(),
        })
    }
}

/// Joins the gate remedies for a refusal message.
fn gate_text(gates: &[Gate]) -> String {
    gates
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Whether `message` carries ext4kit's `Display` text for `gate`.
///
/// Matching the gate's own text (rather than a hand-copied fragment) keeps
/// the retry classification correct if ext4kit rewords a remedy.
fn mentions_gate(message: &str, gate: Gate) -> bool {
    message.contains(&gate.to_string())
}

/// Whether ext4kit refused a repository's publication because the
/// wrapper's `before_publish` hook said the freeze lease was gone.
#[must_use]
pub fn refused_before_publish(reason: &str) -> bool {
    mentions_gate(reason, Gate::BeforePublish)
}

/// Classifies a run-level ext4kit error for the retry policy.
///
/// Run-level state and UUID refusals are classified before the call; what
/// remains is a budget overrun (a typed error), a gate refusal (state or
/// `before_publish`), or a build or git failure.
fn classify_error(error: &anyhow::Error) -> SnapshotFailure {
    let message = format!("{error:#}");
    if error
        .downcast_ref::<ext4kit::tracked::commit::BudgetExceeded>()
        .is_some()
    {
        return SnapshotFailure::new(SnapshotFailureKind::BudgetExceeded, message);
    }
    let kind = if mentions_gate(&message, Gate::BeforePublish)
        || mentions_gate(&message, Gate::FreezeLost)
    {
        SnapshotFailureKind::FreezeLost
    } else if mentions_gate(&message, Gate::JournalNotEmpty) {
        SnapshotFailureKind::JournalNotEmpty
    } else if mentions_gate(&message, Gate::Unstable) {
        SnapshotFailureKind::Unstable
    } else {
        SnapshotFailureKind::Other
    };
    SnapshotFailure::new(kind, message)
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
                .arg(format!("{}:{}", folder.host, image_target(&folder.target)));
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

/// A snapshotter that answers with canned outcomes and records what the
/// caller checked, so the supervisor's freeze logic needs neither ext4kit
/// nor a git repository.
#[cfg(test)]
#[derive(Default)]
pub struct FakeSnapshotter {
    outcomes: Mutex<std::collections::VecDeque<Result<SnapshotReport, SnapshotFailure>>>,
    calls: Mutex<Vec<RecordedSnapshotCall>>,
    delay: Mutex<Duration>,
}

/// One call the fake saw, with the answer `before_publish` gave.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordedSnapshotCall {
    pub allow_unstable: bool,
    pub before_publish: bool,
}

#[cfg(test)]
impl FakeSnapshotter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Answers each call with the next outcome; the last one repeats.
    #[must_use]
    pub fn with_outcomes(outcomes: Vec<Result<SnapshotReport, SnapshotFailure>>) -> Self {
        Self {
            outcomes: Mutex::new(outcomes.into()),
            ..Self::default()
        }
    }

    /// Fails every call with `kind`.
    #[must_use]
    pub fn failing(kind: SnapshotFailureKind) -> Self {
        Self::with_outcomes(vec![Err(SnapshotFailure::new(kind, "canned failure"))])
    }

    /// Waits before checking `before_publish`, so a test can fire the host
    /// timeout mid-run.
    #[must_use]
    pub fn delaying(self, delay: Duration) -> Self {
        *self.delay.lock().unwrap() = delay;
        self
    }

    #[must_use]
    pub fn calls(&self) -> Vec<RecordedSnapshotCall> {
        self.calls.lock().unwrap().clone()
    }
}

/// A report with one published repository, for tests.
#[cfg(test)]
#[must_use]
pub fn fake_snapshot_report() -> SnapshotReport {
    SnapshotReport {
        label: "demo-3f9a1c".to_owned(),
        repos: vec![RepoSnapshot {
            root: "C:/src".to_owned(),
            outcome: RepoSnapshotOutcome::Published("abc1234".to_owned()),
            notes: Vec::new(),
        }],
        notes: Vec::new(),
        gates: Vec::new(),
    }
}

#[cfg(test)]
impl Snapshotter for FakeSnapshotter {
    fn snapshot(&self, spec: SnapshotSpec) -> Result<SnapshotReport, SnapshotFailure> {
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        let before_publish = (spec.before_publish)();
        self.calls.lock().unwrap().push(RecordedSnapshotCall {
            allow_unstable: spec.allow_unstable,
            before_publish,
        });
        // Mimic ext4kit: a refused hook aborts publication unless the run
        // was explicitly allowed to be unstable.
        if !before_publish && !spec.allow_unstable {
            return Err(SnapshotFailure::new(
                SnapshotFailureKind::FreezeLost,
                "before_publish refused publication",
            ));
        }
        let outcome = {
            let mut outcomes = self.outcomes.lock().unwrap();
            if outcomes.len() > 1 {
                outcomes.pop_front()
            } else {
                outcomes.front().cloned()
            }
        };
        match outcome {
            Some(outcome) => outcome,
            None => Ok(fake_snapshot_report()),
        }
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
    fn guest_targets_become_work_image_paths() {
        // The guest mounts the work image at /work; ext4kit paths are
        // relative to the image root.
        assert_eq!(image_target("/work/src"), "/src");
        assert_eq!(image_target("/work/a/b"), "/a/b");
        assert_eq!(image_target("/work"), "/");
        // Not validated targets, but the mapping must not invent a path:
        // "/workspace" shares the "/work" prefix yet is already the image
        // path, and stripping it blindly would yield the relative "space".
        assert_eq!(image_target("/other"), "/other");
        assert_eq!(image_target("/workspace"), "/workspace");
        assert_eq!(image_target("/workflow/src"), "/workflow/src");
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

    #[test]
    fn the_report_knows_which_repositories_did_not_publish() {
        let mut report = fake_snapshot_report();
        assert!(!report.has_concurrent());

        report.repos[0].outcome = RepoSnapshotOutcome::Concurrent;
        assert!(report.has_concurrent());

        report.repos[0].outcome = RepoSnapshotOutcome::Failed("boom".to_owned());
        assert!(!report.has_concurrent());
    }

    #[test]
    fn run_level_errors_are_classified_for_the_retry_policy() {
        // ext4kit wraps a fired gate in its own refusal text; the
        // classifier matches the gate's `Display` string, not prose that
        // happens to appear alongside it.
        let refusal = |gate: Gate| anyhow::anyhow!("refusing to snapshot work.img: {gate}");
        assert_eq!(
            classify_error(&refusal(Gate::BeforePublish)).kind,
            SnapshotFailureKind::FreezeLost
        );
        assert_eq!(
            classify_error(&refusal(Gate::JournalNotEmpty)).kind,
            SnapshotFailureKind::JournalNotEmpty
        );
        assert_eq!(
            classify_error(&refusal(Gate::FreezeLost)).kind,
            SnapshotFailureKind::FreezeLost
        );
        assert_eq!(
            classify_error(&refusal(Gate::Unstable)).kind,
            SnapshotFailureKind::Unstable
        );
        assert_eq!(
            classify_error(&anyhow::anyhow!("fast-import failed")).kind,
            SnapshotFailureKind::Other
        );
        // A bare fragment without the full gate text is not enough.
        assert_eq!(
            classify_error(&anyhow::anyhow!("before_publish refused publication")).kind,
            SnapshotFailureKind::Other
        );
    }

    #[test]
    fn only_freeze_and_stability_failures_are_retryable() {
        for kind in [
            SnapshotFailureKind::FreezeLost,
            SnapshotFailureKind::Unstable,
            SnapshotFailureKind::Concurrent,
        ] {
            assert!(kind.retryable(), "{kind:?}");
        }
        for kind in [
            SnapshotFailureKind::JournalNotEmpty,
            SnapshotFailureKind::UuidMismatch,
            SnapshotFailureKind::BudgetExceeded,
            SnapshotFailureKind::Reader,
            SnapshotFailureKind::Other,
        ] {
            assert!(!kind.retryable(), "{kind:?}");
        }
    }

    #[test]
    fn the_fake_honours_before_publish_and_records_the_answer() {
        let snapshotter = FakeSnapshotter::new();
        let image = PathBuf::from("work.img");
        let refused = snapshotter.snapshot(SnapshotSpec {
            image: image.clone(),
            allow_unstable: false,
            ignore_uuid: false,
            max_blob_bytes: 1,
            max_total_bytes: None,
            crash_recovery_ok: false,
            before_publish: Box::new(|| false),
        });
        assert_eq!(refused.unwrap_err().kind, SnapshotFailureKind::FreezeLost);

        let allowed = snapshotter.snapshot(SnapshotSpec {
            image,
            allow_unstable: false,
            ignore_uuid: false,
            max_blob_bytes: 1,
            max_total_bytes: None,
            crash_recovery_ok: false,
            before_publish: Box::new(|| true),
        });
        allowed.unwrap();
        assert_eq!(
            snapshotter.calls(),
            vec![
                RecordedSnapshotCall {
                    allow_unstable: false,
                    before_publish: false
                },
                RecordedSnapshotCall {
                    allow_unstable: false,
                    before_publish: true
                },
            ]
        );
    }
}
