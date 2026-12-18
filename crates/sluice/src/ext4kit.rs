//! The ext4kit boundary.
//!
//! ext4kit is imported as a library. Work disks are built through
//! `ext4kit::api::create` behind [`WorkDiskBuilder`] and snapshots run
//! through `ext4kit::api::snapshot` behind [`Snapshotter`], because the
//! freeze guard (`before_publish`) has to run in the same process between
//! the last image read and the ref update. OCI base images are still pulled
//! through [`Ext4kitImagePuller`], which shells out to `ext4kit create
//! --from`. These boundaries are traits, so the commands are tested against
//! fakes without an image or a repository.
//!
//! Sluice never reads the image or its sidecar through this boundary; it
//! only asks for the operation and classifies ext4kit's typed errors and
//! per-repository failures for the retry policy.

use anyhow::{Context as _, Result, bail};
use ext4kit::api::Gate;
use sluice_proto::WORK_MOUNT_POINT;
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
    /// path space: [`Ext4kitWorkDisk`] strips the `/work` mount point with
    /// [`image_target`] before handing a target to ext4kit.
    pub folders: Vec<Folder>,
}

/// What one work-disk build produced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreatedWorkDisk {
    /// The filesystem UUID, 32 lower-case hex digits: the form the guest
    /// compares against `sluice.work_uuid`.
    pub work_uuid: String,
}

/// The work-disk operations sluice needs from ext4kit.
///
/// A trait rather than direct calls so every command can be exercised
/// against a fake without a filesystem image.
pub trait WorkDiskBuilder: Send + Sync {
    /// A cheap preflight before any state is created: can the builder run?
    fn check(&self) -> Result<()> {
        Ok(())
    }

    /// Creates the image, the tracked sidecar and the base refs.
    fn create(&self, spec: &WorkDiskSpec) -> Result<CreatedWorkDisk>;
}

/// Lets tests keep a handle to a fake after it has been boxed as a trait
/// object.
impl<T: WorkDiskBuilder + ?Sized> WorkDiskBuilder for std::sync::Arc<T> {
    fn check(&self) -> Result<()> {
        (**self).check()
    }

    fn create(&self, spec: &WorkDiskSpec) -> Result<CreatedWorkDisk> {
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
/// A target outside [`WORK_MOUNT_POINT`] is returned unchanged. The suffix
/// must start with `/` for the same reason: `"/workspace"` also begins with
/// `"/work"`, and stripping blindly would turn it into the relative path
/// `"space"`.
///
/// Validated targets are strictly below the mount point
/// ([`require_work_target`](crate::util::require_work_target)), so the
/// result names an entry below the image root, as `HostPath::at` requires.
#[must_use]
pub fn image_target(guest_target: &str) -> &str {
    match guest_target.strip_prefix(WORK_MOUNT_POINT) {
        Some("") => "/",
        Some(rest) if rest.starts_with('/') => rest,
        _ => guest_target,
    }
}

/// The library-backed work-disk builder: `ext4kit::api::create` in this
/// process. It needs no ext4kit binary, and the filesystem UUID comes back
/// in the typed report instead of being read from the sidecar afterwards.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ext4kitWorkDisk;

impl Ext4kitWorkDisk {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl WorkDiskBuilder for Ext4kitWorkDisk {
    fn create(&self, spec: &WorkDiskSpec) -> Result<CreatedWorkDisk> {
        use ext4kit::api::{CreateOptions, HostPath, TrackingOptions};
        let options = CreateOptions {
            // Folder targets are final guest paths: the folder's contents,
            // its `.git` included, must sit *at* the target. `HostPath::at`
            // names exactly that path; `HostPath::new` would append the
            // host directory's basename one level below it.
            host_paths: spec
                .folders
                .iter()
                .map(|folder| {
                    HostPath::at(
                        std::path::Path::new(&folder.host),
                        image_target(&folder.target),
                    )
                })
                .collect(),
            size_mib: Some(u64::from(spec.size_mib)),
            tracking: Some(TrackingOptions {
                label: Some(spec.label.clone()),
                include_ignored: spec.include_ignored,
                allow_untracked: false,
            }),
            events: Some(std::sync::Arc::new(PrintWarnings)),
            ..CreateOptions::default()
        };
        // ext4kit keeps the typed error and its chain; sluice's commands
        // only print it, and `new` rules out the half-built image with its
        // rollback, so no extra classification is needed here.
        let report = ext4kit::api::create(&spec.image, &options)
            .map_err(|error| anyhow::anyhow!("{}", error.chain()))?;
        // `sandbox.toml` refuses a malformed UUID on save too; checking it
        // here names ext4kit as the side that broke the contract.
        let work_uuid = report.fs_uuid_hex();
        crate::state::validate_work_uuid(&work_uuid)
            .context("ext4kit returned an unexpected filesystem UUID")?;
        Ok(CreatedWorkDisk { work_uuid })
    }
}

/// Prints the warnings a work-disk create reports to stderr, as the
/// `ext4kit` CLI used to do. Some mean a folder is not tracked, which the
/// user has to know before relying on `sync` or snapshots. Phases are not
/// shown: the CLI shows them only with `--verbose`, apart from the base
/// image pull, which a work disk never does.
struct PrintWarnings;

impl ext4kit::api::Events for PrintWarnings {
    fn warning(&self, warning: &ext4kit::api::Warning) {
        eprintln!("warning: {warning}");
    }
}

/// The preflight the image puller uses before a registry or engine import.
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

/// What one repository's snapshot did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RepoSnapshotOutcome {
    /// `head` moved to this commit.
    Published(String),
    /// The image held the same tree as the previous head.
    NoChanges,
    /// Another run moved `head` while this one was building.
    Concurrent,
    /// The snapshot was refused or failed.
    Failed(RepoSnapshotFailure),
}

/// Why one repository did not publish, reduced to what sluice acts on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepoSnapshotFailure {
    /// ext4kit's description of the failure.
    pub reason: String,
    /// The retry category, classified from ext4kit's typed failure the
    /// same way as a run-level error, never from text.
    pub kind: SnapshotFailureKind,
}

impl RepoSnapshotFailure {
    /// A failure of kind [`SnapshotFailureKind::Other`], for tests.
    #[cfg(test)]
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            kind: SnapshotFailureKind::Other,
        }
    }
}

impl From<&ext4kit::api::RepoFailure> for RepoSnapshotFailure {
    fn from(failure: &ext4kit::api::RepoFailure) -> Self {
        use ext4kit::api::RepoFailure;
        // ext4kit re-runs the state gates per repository just before the
        // ref update, so a freeze lost mid-run or a journal that filled up
        // arrives here rather than as a run-level refusal.
        let kind = match failure {
            RepoFailure::Refused { gates, .. } => gates_kind(gates),
            RepoFailure::BudgetExceeded(_) => SnapshotFailureKind::BudgetExceeded,
            RepoFailure::Repository(_) | RepoFailure::Build(_) | RepoFailure::Git(_) => {
                SnapshotFailureKind::Other
            }
        };
        // ext4kit keeps the remedies out of the display text, as it does
        // for a run-level refusal, so they are added the same way.
        let reason = match failure {
            RepoFailure::Refused { gates, .. } => std::iter::once(failure.to_string())
                .chain(gates.iter().map(|gate| gate.remedy().to_owned()))
                .collect::<Vec<_>>()
                .join("; "),
            _ => failure.to_string(),
        };
        Self { reason, kind }
    }
}

/// The retry category of one fired gate.
fn gate_kind(gate: Gate) -> SnapshotFailureKind {
    match gate {
        Gate::JournalNotEmpty => SnapshotFailureKind::JournalNotEmpty,
        Gate::FreezeLost | Gate::BeforePublish => SnapshotFailureKind::FreezeLost,
        Gate::Unstable => SnapshotFailureKind::Unstable,
    }
}

/// The retry category of a set of fired gates: a non-retryable gate wins,
/// because a retry cannot clear it.
fn gates_kind(gates: &[Gate]) -> SnapshotFailureKind {
    let kinds = gates.iter().map(|gate| gate_kind(*gate));
    kinds
        .clone()
        .find(|kind| !kind.retryable())
        .or_else(|| kinds.clone().next())
        .unwrap_or(SnapshotFailureKind::Other)
}

impl std::fmt::Display for RepoSnapshotFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.reason)
    }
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
    pub before_publish: Box<dyn Fn() -> bool + Send + Sync>,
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

/// What kind of change one path is, as a sync reports it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
}

/// One path a capture changed relative to the host's HEAD.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangedPath {
    pub path: String,
    pub kind: ChangeKind,
    /// The blob the path holds after the capture; `None` for a deletion.
    pub blob: Option<String>,
}

/// A host working tree captured into one commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Wip {
    pub root: String,
    /// The host's `HEAD`, or `None` in an unborn repository.
    pub head: Option<String>,
    /// The capture commit: its tree is the working tree.
    pub commit: String,
    /// Whether the tree differs from `HEAD`'s.
    pub dirty: bool,
    pub changed: Vec<ChangedPath>,
    /// Oversized files whose current content was not captured.
    pub left_out: Vec<(String, u64)>,
    pub warnings: Vec<String>,
}

/// One repository's capture, plus the base the caller saw before it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Captured {
    pub wip: Wip,
    /// `refs/ext4kit/<label>/base` at capture time; the rebase's
    /// compare-and-swap checks it.
    pub expected_base: String,
}

/// Turns a host working tree into a commit without touching the host's
/// index, refs or files. A seam like [`Snapshotter`], so the supervisor's
/// sync flow is tested without git.
pub trait WorkingTreeCapture: Send + Sync {
    /// `repo` is a repository root. `max_total_bytes` is the run's budget,
    /// like `create`'s image size.
    fn capture(
        &self,
        repo: &str,
        label: &str,
        max_total_bytes: Option<u64>,
    ) -> Result<Captured, String>;

    /// The `--ref` counterpart of [`capture`](Self::capture): `commit`
    /// (a full id the CLI resolved) is both the guest's HEAD and its tree,
    /// so nothing is pending and the host's working tree is not read.
    fn capture_commit(&self, repo: &str, label: &str, commit: &str) -> Result<Captured, String>;
}

impl<T: WorkingTreeCapture + ?Sized> WorkingTreeCapture for std::sync::Arc<T> {
    fn capture(
        &self,
        repo: &str,
        label: &str,
        max_total_bytes: Option<u64>,
    ) -> Result<Captured, String> {
        (**self).capture(repo, label, max_total_bytes)
    }

    fn capture_commit(&self, repo: &str, label: &str, commit: &str) -> Result<Captured, String> {
        (**self).capture_commit(repo, label, commit)
    }
}

/// One repository's new baseline for a rebase.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RebaseTarget {
    pub root: String,
    pub new_base: String,
    pub dirty: bool,
    /// The base the caller saw; the rebase refuses if it moved.
    pub expected_base: String,
}

/// What one repository's rebase did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RebaseOutcome {
    /// The base moved; the old chain is recoverable under these
    /// `(ref, sha)` pairs.
    Rebased {
        previous: Vec<(String, String)>,
    },
    Failed(String),
}

/// One repository's rebase result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepoRebase {
    pub root: String,
    pub outcome: RebaseOutcome,
}

/// Makes each target's `new_base` the label's base and retires the old
/// chain, without opening the image. A seam like [`Snapshotter`].
pub trait Rebaser: Send + Sync {
    fn rebase(
        &self,
        image: &std::path::Path,
        label: &str,
        targets: &[RebaseTarget],
    ) -> Result<Vec<RepoRebase>, String>;
}

impl<T: Rebaser + ?Sized> Rebaser for std::sync::Arc<T> {
    fn rebase(
        &self,
        image: &std::path::Path,
        label: &str,
        targets: &[RebaseTarget],
    ) -> Result<Vec<RepoRebase>, String> {
        (**self).rebase(image, label, targets)
    }
}

/// The library-backed working-tree capture.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ext4kitCapture;

impl Ext4kitCapture {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl WorkingTreeCapture for Ext4kitCapture {
    fn capture(
        &self,
        repo: &str,
        label: &str,
        max_total_bytes: Option<u64>,
    ) -> Result<Captured, String> {
        use ext4kit::api::ChangeKind as ApiChangeKind;
        // Read the base first: a repository this sandbox never tracked
        // cannot be rebased, and the capture would be wasted work.
        let expected_base = crate::repo::base_for_label(std::path::Path::new(repo), label)
            .map_err(|error| format!("{error:#}"))?;
        let wip = ext4kit::api::capture_working_tree(
            std::path::Path::new(repo),
            &ext4kit::api::CaptureOptions {
                max_blob_bytes: None,
                max_total_bytes,
                unix_time: None,
                events: None,
            },
        )
        .map_err(|error| error.chain())?;
        Ok(Captured {
            wip: Wip {
                root: wip.root,
                head: wip.head,
                commit: wip.commit,
                dirty: wip.dirty,
                changed: wip
                    .changed
                    .into_iter()
                    .map(|change| ChangedPath {
                        path: change.path,
                        kind: match change.kind {
                            ApiChangeKind::Added => ChangeKind::Added,
                            ApiChangeKind::Modified => ChangeKind::Modified,
                            ApiChangeKind::Deleted => ChangeKind::Deleted,
                        },
                        blob: change.blob,
                    })
                    .collect(),
                left_out: wip.left_out,
                warnings: wip.warnings.iter().map(ToString::to_string).collect(),
            },
            expected_base,
        })
    }

    fn capture_commit(&self, repo: &str, label: &str, commit: &str) -> Result<Captured, String> {
        let root = std::path::Path::new(repo);
        let expected_base =
            crate::repo::base_for_label(root, label).map_err(|error| format!("{error:#}"))?;
        if !crate::repo::is_commit(root, commit).map_err(|error| format!("{error:#}"))? {
            return Err(format!("{commit} is not a commit in {repo}"));
        }
        Ok(commit_captured(repo, commit, expected_base))
    }
}

/// The [`Captured`] for a `--ref` sync: the commit is both HEAD and the
/// tree, so nothing is pending.
#[must_use]
pub fn commit_captured(repo: &str, commit: &str, expected_base: String) -> Captured {
    Captured {
        wip: Wip {
            root: repo.to_owned(),
            head: Some(commit.to_owned()),
            commit: commit.to_owned(),
            dirty: false,
            changed: Vec::new(),
            left_out: Vec::new(),
            warnings: Vec::new(),
        },
        expected_base,
    }
}

/// The library-backed tracking rebase.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ext4kitRebaser;

impl Ext4kitRebaser {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Rebaser for Ext4kitRebaser {
    fn rebase(
        &self,
        image: &std::path::Path,
        label: &str,
        targets: &[RebaseTarget],
    ) -> Result<Vec<RepoRebase>, String> {
        use ext4kit::api::{RebaseOptions, RebaseOutcome as ApiOutcome, RebaseTarget as ApiTarget};
        let options = RebaseOptions {
            label: label.to_owned(),
            targets: targets
                .iter()
                .map(|target| ApiTarget {
                    root: target.root.clone(),
                    new_base: target.new_base.clone(),
                    dirty: target.dirty,
                    expected_base: target.expected_base.clone(),
                })
                .collect(),
            unix_time: None,
            events: None,
        };
        let report = ext4kit::api::rebase(image, &options).map_err(|error| error.chain())?;
        Ok(report
            .repos
            .into_iter()
            .map(|repo| RepoRebase {
                root: repo.root,
                outcome: match repo.outcome {
                    ApiOutcome::Rebased { previous } => RebaseOutcome::Rebased { previous },
                    ApiOutcome::Failed(failure) => RebaseOutcome::Failed(failure.to_string()),
                },
            })
            .collect())
    }
}

/// A capture that answers with canned results, so the supervisor's sync
/// flow needs no git repository.
#[cfg(test)]
#[derive(Default)]
pub struct FakeCapture {
    results: Mutex<std::collections::VecDeque<Result<Captured, String>>>,
    calls: Mutex<Vec<String>>,
    commit_calls: Mutex<Vec<(String, String)>>,
}

#[cfg(test)]
impl FakeCapture {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Answers each call with the next result; the last one repeats.
    #[must_use]
    pub fn with_results(results: Vec<Result<Captured, String>>) -> Self {
        Self {
            results: Mutex::new(results.into()),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// The `(repo, commit)` pairs `capture_commit` was asked for.
    #[must_use]
    pub fn commit_calls(&self) -> Vec<(String, String)> {
        self.commit_calls.lock().unwrap().clone()
    }
}

#[cfg(test)]
impl WorkingTreeCapture for FakeCapture {
    fn capture(
        &self,
        repo: &str,
        _label: &str,
        _max_total_bytes: Option<u64>,
    ) -> Result<Captured, String> {
        self.calls.lock().unwrap().push(repo.to_owned());
        let result = {
            let mut results = self.results.lock().unwrap();
            if results.len() > 1 {
                results.pop_front()
            } else {
                results.front().cloned()
            }
        };
        result.unwrap_or_else(|| Ok(fake_captured(repo)))
    }

    fn capture_commit(&self, repo: &str, _label: &str, commit: &str) -> Result<Captured, String> {
        self.commit_calls
            .lock()
            .unwrap()
            .push((repo.to_owned(), commit.to_owned()));
        Ok(commit_captured(repo, commit, "c".repeat(40)))
    }
}

/// A captured tree for `repo`, with every commit id distinct.
#[cfg(test)]
#[must_use]
pub fn fake_captured(repo: &str) -> Captured {
    Captured {
        wip: Wip {
            root: repo.to_owned(),
            head: Some("a".repeat(40)),
            commit: "b".repeat(40),
            dirty: true,
            changed: vec![ChangedPath {
                path: "a.txt".to_owned(),
                kind: ChangeKind::Modified,
                blob: Some("d".repeat(40)),
            }],
            left_out: Vec::new(),
            warnings: Vec::new(),
        },
        expected_base: "c".repeat(40),
    }
}

/// A rebaser that records its targets and answers canned outcomes.
#[cfg(test)]
#[derive(Default)]
pub struct FakeRebaser {
    result: Mutex<Option<Result<Vec<RepoRebase>, String>>>,
    calls: Mutex<Vec<(String, Vec<RebaseTarget>)>>,
}

#[cfg(test)]
impl FakeRebaser {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Answers with `result` instead of the default per-target success.
    #[must_use]
    pub fn with_result(result: Result<Vec<RepoRebase>, String>) -> Self {
        Self {
            result: Mutex::new(Some(result)),
            ..Self::default()
        }
    }

    /// Every call, as `(label, targets)`.
    #[must_use]
    pub fn calls(&self) -> Vec<(String, Vec<RebaseTarget>)> {
        self.calls.lock().unwrap().clone()
    }
}

#[cfg(test)]
impl Rebaser for FakeRebaser {
    fn rebase(
        &self,
        _image: &std::path::Path,
        label: &str,
        targets: &[RebaseTarget],
    ) -> Result<Vec<RepoRebase>, String> {
        self.calls
            .lock()
            .unwrap()
            .push((label.to_owned(), targets.to_vec()));
        if let Some(result) = self.result.lock().unwrap().clone() {
            return result;
        }
        Ok(targets
            .iter()
            .map(|target| RepoRebase {
                root: target.root.clone(),
                outcome: RebaseOutcome::Rebased {
                    previous: vec![
                        (
                            format!("refs/ext4kit/{label}/previous/1/base"),
                            target.expected_base.clone(),
                        ),
                        (
                            format!("refs/ext4kit/{label}/previous/1/head"),
                            target.new_base.clone(),
                        ),
                    ],
                },
            })
            .collect())
    }
}

/// The library-backed snapshotter: the only implementation in production.
///
/// ext4kit owns the run-level checks (sidecar, UUID, freeze state) and
/// reports them as typed errors, which [`classify_error`] maps for the
/// retry policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ext4kitSnapshotter;

impl Ext4kitSnapshotter {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Adapts sluice's plain `before_publish` closure to ext4kit's gate trait.
struct FreezeGate(Box<dyn Fn() -> bool + Send + Sync>);

impl ext4kit::api::PublishGate for FreezeGate {
    fn allow(&self) -> bool {
        (self.0)()
    }
}

impl Snapshotter for Ext4kitSnapshotter {
    fn snapshot(&self, spec: SnapshotSpec) -> Result<SnapshotReport, SnapshotFailure> {
        use ext4kit::api::snapshot as api_snapshot;
        use ext4kit::api::{RepoOutcome, SnapshotOptions};

        let options = SnapshotOptions {
            max_blob_bytes: Some(spec.max_blob_bytes),
            // `None` makes ext4kit use the image's own size, as before.
            max_total_bytes: spec.max_total_bytes,
            unix_time: None,
            allow_unstable: spec.allow_unstable,
            ignore_uuid: spec.ignore_uuid,
            crash_recovery_ok: spec.crash_recovery_ok,
            before_publish: Some(std::sync::Arc::new(FreezeGate(spec.before_publish))),
            events: None,
            report_path: None,
            after_build: None,
        };
        let outcome = api_snapshot::snapshot(&spec.image, &options)
            .map_err(|error| classify_error(&error))?;
        Ok(SnapshotReport {
            label: outcome.label,
            repos: outcome
                .repos
                .into_iter()
                .map(|report| RepoSnapshot {
                    root: report.root,
                    outcome: match report.outcome {
                        RepoOutcome::Published(sha) => RepoSnapshotOutcome::Published(sha),
                        RepoOutcome::NoChanges => RepoSnapshotOutcome::NoChanges,
                        RepoOutcome::Concurrent => RepoSnapshotOutcome::Concurrent,
                        RepoOutcome::Failed(failure) => {
                            RepoSnapshotOutcome::Failed((&failure).into())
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

/// Classifies a run-level ext4kit error for the retry policy.
///
/// ext4kit reports every run-level refusal as a typed variant: a UUID
/// mismatch, a state gate (or `before_publish`), a budget overrun, or an
/// unreadable image or sidecar. Anything else is a build or git failure.
/// The message is ext4kit's chain plus the advice a person needs to act on
/// it, which ext4kit keeps out of its display text. The chain already names
/// the image or sidecar where that matters, and the caller adds the label.
fn classify_error(error: &ext4kit::api::Error) -> SnapshotFailure {
    use ext4kit::api::Error as ApiError;
    let chain = error.chain();
    let (kind, message) = match error {
        ApiError::BudgetExceeded(_) => (SnapshotFailureKind::BudgetExceeded, chain),
        ApiError::UuidMismatch(_) => (
            SnapshotFailureKind::UuidMismatch,
            format!("{chain}; pass --ignore-uuid to snapshot it anyway"),
        ),
        ApiError::Refused(gate) => (gate_kind(*gate), format!("{chain}; {}", gate.remedy())),
        ApiError::Io { .. }
        | ApiError::NotFound(_)
        | ApiError::InvalidInput(_)
        | ApiError::UnsupportedImage(_)
        | ApiError::InconsistentImage(_) => (SnapshotFailureKind::Reader, chain),
        // No `_` arm: a variant ext4kit adds must be classified here.
        ApiError::NoSpace
        | ApiError::TrackingRefused(_)
        | ApiError::RebaseRefused(_)
        | ApiError::TrackingFailed { .. }
        | ApiError::GitUnavailable
        | ApiError::Oci(_)
        | ApiError::Internal(_) => (SnapshotFailureKind::Other, chain),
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

/// The UUID a [`FakeWorkDiskBuilder`] reports, so tests can assert what was
/// stored without reading an image.
#[cfg(test)]
pub const FAKE_WORK_UUID: &str = "0123456789abcdef0123456789abcdef";

#[cfg(test)]
impl WorkDiskBuilder for FakeWorkDiskBuilder {
    fn create(&self, spec: &WorkDiskSpec) -> Result<CreatedWorkDisk> {
        self.calls.lock().unwrap().push(spec.clone());
        if let Some(message) = &self.fail_with {
            bail!("{message}");
        }
        std::fs::write(&spec.image, b"fake ext4 image")
            .with_context(|| format!("cannot write {}", spec.image.display()))?;
        Ok(CreatedWorkDisk {
            work_uuid: FAKE_WORK_UUID.to_owned(),
        })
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
        let created = builder.create(&spec).unwrap();
        assert_eq!(builder.calls(), vec![spec]);
        assert_eq!(std::fs::read(image).unwrap(), b"fake ext4 image");
        assert_eq!(created.work_uuid, FAKE_WORK_UUID);
        // The stored form is what the kernel command line and the guest's
        // superblock reader compare: 32 lower-case hex digits.
        assert_eq!(created.work_uuid.len(), 32);
        assert!(
            created
                .work_uuid
                .chars()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
        );
    }

    /// The real adapter, on a real repository: a folder must sit *at* its
    /// target, not one basename level below it, so `sluice sync` finds
    /// `<target>/.git` in the guest.
    #[test]
    fn the_library_builder_puts_a_folder_at_its_final_image_path() {
        use crate::repo::tests::{commit_file, init_repo};
        use crate::util::normalize_host_path;

        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(&temp.path().join("repo"));
        commit_file(&repo, "a.txt", b"a\n");
        let host = normalize_host_path(&repo).unwrap();
        let image = temp.path().join("work.img");
        let spec = WorkDiskSpec {
            image: image.clone(),
            size_mib: 64,
            label: "demo-3f9a1c".to_owned(),
            include_ignored: false,
            folders: vec![Folder {
                host: host.clone(),
                target: "/work/src".to_owned(),
                repo: host,
            }],
        };

        let created = Ext4kitWorkDisk::new()
            .create(&spec)
            .expect("the work image is created");
        assert_eq!(created.work_uuid.len(), 32);
        assert!(
            created
                .work_uuid
                .chars()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
        );

        // `/src` holds the repository tree, `.git` included; the host
        // directory's basename never becomes a level of its own.
        let builder = ext4kit::ext4::Ext4ImageBuilder::open(&image).expect("the image reopens");
        let src = builder
            .resolve_directory("/src")
            .expect("the image resolves")
            .expect("the folder sits at its target");
        let entries: std::collections::HashSet<String> = builder
            .directory_entries(src)
            .expect("the folder lists")
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        for expected in ["a.txt", ".git"] {
            assert!(
                entries.contains(expected),
                "missing {expected} in {entries:?}"
            );
        }
        assert!(
            builder.resolve_directory("/repo").unwrap().is_none(),
            "the host basename must not appear"
        );

        // The tracking sidecar maps the folder's target to the repository
        // root, so a snapshot covers the whole repository.
        let mut sidecar = image.into_os_string();
        sidecar.push(".ext4kit-tracked");
        let record: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(sidecar).unwrap()).unwrap();
        assert_eq!(record["mappings"][0]["image"], "/src");
        assert_eq!(record["mappings"][0]["repo_relative"], "");
    }

    #[test]
    fn guest_targets_become_work_image_paths() {
        // The guest mounts the work image at /work; ext4kit paths are
        // relative to the image root.
        assert_eq!(image_target("/work/src"), "/src");
        assert_eq!(image_target("/work/a/b"), "/a/b");
        // Validation refuses the bare mount point; if one slips through it
        // names the image root, which ext4kit refuses, rather than landing
        // silently at /work/work.
        assert_eq!(image_target("/work"), "/");
        // Not validated targets, but the mapping must not invent a path:
        // "/workspace" shares the "/work" prefix yet is already the image
        // path, and stripping it blindly would yield the relative "space".
        assert_eq!(image_target("/other"), "/other");
        assert_eq!(image_target("/workspace"), "/workspace");
        assert_eq!(image_target("/workflow/src"), "/workflow/src");
    }

    #[test]
    fn run_level_errors_are_classified_for_the_retry_policy() {
        use ext4kit::api::{Error as ApiError, UuidMismatch};
        // `BudgetExceeded` has no public constructor, so its arm is covered
        // only by the compiler's exhaustiveness check.
        let classify = |error: ApiError| classify_error(&error);
        let refused = ApiError::Refused;
        assert_eq!(
            classify(refused(Gate::BeforePublish)).kind,
            SnapshotFailureKind::FreezeLost
        );
        assert_eq!(
            classify(refused(Gate::JournalNotEmpty)).kind,
            SnapshotFailureKind::JournalNotEmpty
        );
        assert_eq!(
            classify(refused(Gate::FreezeLost)).kind,
            SnapshotFailureKind::FreezeLost
        );
        let unstable = classify(refused(Gate::Unstable));
        assert_eq!(unstable.kind, SnapshotFailureKind::Unstable);
        assert!(
            unstable.message.contains(Gate::Unstable.remedy()),
            "{}",
            unstable.message
        );

        let mismatch = classify(ApiError::UuidMismatch(UuidMismatch {
            expected: "a".repeat(32),
            found: "b".repeat(32),
        }));
        assert_eq!(mismatch.kind, SnapshotFailureKind::UuidMismatch);
        assert!(
            mismatch.message.contains("--ignore-uuid"),
            "{}",
            mismatch.message
        );

        assert_eq!(
            classify(ApiError::Internal(anyhow::anyhow!("fast-import failed"))).kind,
            SnapshotFailureKind::Other
        );
        assert_eq!(
            classify(ApiError::GitUnavailable).kind,
            SnapshotFailureKind::Other
        );
        assert_eq!(
            classify(ApiError::NotFound("no sidecar".to_owned())).kind,
            SnapshotFailureKind::Reader
        );
        assert_eq!(
            classify(ApiError::InvalidInput("sidecar has no version".to_owned())).kind,
            SnapshotFailureKind::Reader
        );
    }

    #[test]
    fn repository_failures_are_classified_from_the_typed_gates() {
        use ext4kit::api::RepoFailure;
        let kind = |gates: Vec<Gate>| {
            RepoSnapshotFailure::from(&RepoFailure::Refused {
                gates,
                changed_paths: Vec::new(),
            })
            .kind
        };
        assert_eq!(
            kind(vec![Gate::BeforePublish]),
            SnapshotFailureKind::FreezeLost
        );
        // A freeze lost between the build and the ref update.
        assert_eq!(
            kind(vec![Gate::FreezeLost]),
            SnapshotFailureKind::FreezeLost
        );
        assert_eq!(kind(vec![Gate::Unstable]), SnapshotFailureKind::Unstable);
        assert_eq!(
            kind(vec![Gate::Unstable, Gate::BeforePublish]),
            SnapshotFailureKind::Unstable
        );
        // A retry cannot clear a full journal, so it outranks the rest.
        assert_eq!(
            kind(vec![Gate::BeforePublish, Gate::JournalNotEmpty]),
            SnapshotFailureKind::JournalNotEmpty
        );
        // The remedy rides along, as it does for a run-level refusal.
        let journal = RepoSnapshotFailure::from(&RepoFailure::Refused {
            gates: vec![Gate::JournalNotEmpty],
            changed_paths: Vec::new(),
        });
        assert!(
            journal.reason.contains(Gate::JournalNotEmpty.remedy()),
            "{}",
            journal.reason
        );
        // Text that happens to carry a gate's wording is not a refusal.
        let git = RepoSnapshotFailure::from(&RepoFailure::Git(Gate::BeforePublish.to_string()));
        assert_eq!(git.kind, SnapshotFailureKind::Other);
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

    /// The `git` a test setup or check runs, with signing disabled.
    fn test_git(repo: &std::path::Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args([
                "-c",
                "user.name=sluice-test",
                "-c",
                "user.email=sluice@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.autocrlf=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn the_real_capture_and_rebase_restart_the_chain() {
        use crate::repo::tests::{commit_file, head_sha, init_repo, set_ref};

        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(&temp.path().join("repo"));
        let first = commit_file(&repo, "a.txt", b"one\n");
        commit_file(&repo, "del.txt", b"gone soon\n");
        let base = commit_file(&repo, "a.txt", b"two\n");
        let head = head_sha(&repo);
        let label = "demo-3f9a1c";
        set_ref(&repo, &format!("refs/ext4kit/{label}/base"), &base);
        set_ref(&repo, &format!("refs/ext4kit/{label}/head"), &head);
        assert_ne!(first, base);

        // The host's pending changes: modify, delete and add.
        std::fs::write(repo.join("a.txt"), b"host pending\n").unwrap();
        std::fs::remove_file(repo.join("del.txt")).unwrap();
        std::fs::write(repo.join("d.txt"), b"new on the host\n").unwrap();
        let status_before = test_git(&repo, &["status", "--porcelain"]);

        let root = repo.display().to_string();
        let captured = Ext4kitCapture::new()
            .capture(&root, label, None)
            .expect("the capture failed");
        assert_eq!(captured.expected_base, base);
        assert_eq!(captured.wip.head.as_deref(), Some(head.as_str()));
        assert!(captured.wip.dirty);
        let changed: Vec<(&str, ChangeKind)> = captured
            .wip
            .changed
            .iter()
            .map(|change| (change.path.as_str(), change.kind))
            .collect();
        assert!(
            changed.contains(&("a.txt", ChangeKind::Modified)),
            "{changed:?}"
        );
        assert!(
            changed.contains(&("del.txt", ChangeKind::Deleted)),
            "{changed:?}"
        );
        assert!(
            changed.contains(&("d.txt", ChangeKind::Added)),
            "{changed:?}"
        );
        // The capture left the host's index and working tree untouched.
        assert_eq!(test_git(&repo, &["status", "--porcelain"]), status_before);
        assert!(!repo.join(".git/index.lock").exists());

        // The image is never opened: only its sidecar exists.
        let image = temp.path().join("work.img");
        // Built by hand, like the JSON below, so the test does not reach
        // into ext4kit's internal `tracked` module.
        let sidecar = {
            let mut name = image.as_os_str().to_os_string();
            name.push(".ext4kit-tracked");
            std::path::PathBuf::from(name)
        };
        std::fs::write(
            &sidecar,
            serde_json::json!({
                "version": 1,
                "label": label,
                "repos": [{
                    "root": root,
                    "base_commit": base,
                    "dirty_at_create": false,
                }],
            })
            .to_string(),
        )
        .unwrap();

        let reports = Ext4kitRebaser::new()
            .rebase(
                &image,
                label,
                &[RebaseTarget {
                    root: root.clone(),
                    new_base: captured.wip.commit.clone(),
                    dirty: captured.wip.dirty,
                    expected_base: base.clone(),
                }],
            )
            .expect("the rebase failed");
        assert_eq!(reports.len(), 1);
        let RebaseOutcome::Rebased { previous } = &reports[0].outcome else {
            panic!("the rebase failed: {:?}", reports[0].outcome);
        };
        assert!(!previous.is_empty(), "the rebase retired no refs");
        assert_eq!(
            test_git(&repo, &["rev-parse", &format!("refs/ext4kit/{label}/base")]),
            captured.wip.commit
        );
        assert!(
            !Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args([
                    "rev-parse",
                    "--verify",
                    &format!("refs/ext4kit/{label}/head")
                ])
                .output()
                .unwrap()
                .status
                .success(),
            "the old head ref survived"
        );
        let previous_refs = test_git(
            &repo,
            &["for-each-ref", &format!("refs/ext4kit/{label}/previous/")],
        );
        assert!(previous_refs.contains("/base"), "{previous_refs}");
        assert!(previous_refs.contains("/head"), "{previous_refs}");

        let record: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&sidecar).unwrap()).unwrap();
        assert_eq!(
            record["repos"][0]["base_commit"].as_str(),
            Some(captured.wip.commit.as_str())
        );
        assert_eq!(record["repos"][0]["dirty_at_create"], true);
    }
}
