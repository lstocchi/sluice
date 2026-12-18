//! The sync flow, run by the supervisor.
//!
//! `sluice sync` restarts the review chain from the host's current branch.
//! The supervisor owns the whole run because it owns the guest channel and
//! the "one long job at a time" guard:
//!
//! 1. a normal freeze/snapshot publishes whatever the agent has done so
//!    far to `head`, so the review before the sync is complete;
//! 2. each repository mapped at its root is captured into a `wip` commit
//!    on the host, without touching the host's index, refs or files;
//! 3. the pending changes are scanned for the values sluice injected;
//! 4. a thin git bundle of the host's new history plus `wip` is streamed
//!    to the guest, which resets `/work` to the host's HEAD and restores
//!    the captured tree;
//! 5. only then does ext4kit move `base` to `wip`, retiring the old chain
//!    under `previous/`.
//!
//! A repository that fails at any step before the guest acknowledges is
//! never passed to the rebase, so its tracking chain stays untouched.
//!
//! Syncs and snapshots exclude each other: both freeze `/work` and move
//! the same refs, so the supervisor refuses the second while the first is
//! running. When `stop` interrupts a sync, the channel is marked lost so
//! the driver stops waiting; file and ref cleanup still runs on every
//! path.

use sluice_proto::rpc::Response;
use sluice_proto::{SYNC_BRANCH, SYNC_CHUNK_BYTES, SYNC_REF_PREFIX, SyncFailureKind};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use crate::ext4kit::{
    Captured, ChangeKind, RebaseOutcome, RebaseTarget, Rebaser, WorkingTreeCapture,
};
use crate::repo::{BundleSpec, Bundler};
use crate::secret_scan::{self, SecretValue};
use crate::state::Sandbox;

use super::guest::{BacklogWait, GuestControl};
use super::snapshot::{self, Driver as SnapshotDriver};
use super::socket::UnixStream;

/// The longest guest error text that reaches a report. Everything past it
/// is dropped on a character boundary.
const MAX_GUEST_ERROR_BYTES: usize = 4 * 1024;

/// How often `wait_idle` wakes while a driver is still working, and how
/// often a streaming driver checks for an early guest reply.
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// How many bundle chunks may wait in the connection's outbox. A few keep
/// the socket busy; more would only buffer the bundle in memory and delay
/// every frame queued behind it.
const MAX_CHUNKS_IN_FLIGHT: usize = 4;

/// The slowest transfer a sync accepts, in bytes per second. The transfer
/// gets `sync_timeout` plus the bundle's length at this rate: generous for
/// a real guest, but a guest that reads slowly yet steadily (and so never
/// trips the writer's write deadline) cannot hold a sync open forever.
const MIN_TRANSFER_BYTES_PER_SEC: u64 = 1024 * 1024;

/// What a guest that may have applied a bundle the host gave up on leaves
/// behind, and what to do about it.
const MAYBE_APPLIED: &str = "the work disk would then hold the host's tree while the \
     review chain still starts from the old base, so the next snapshot would show the \
     host's changes as the agent's. Run `sluice sync` again once the guest is idle";

/// How long streaming one bundle may take before the sync gives up.
fn transfer_budget(length: u64, timeout: Duration) -> Duration {
    timeout.saturating_add(Duration::from_secs(
        length.div_ceil(MIN_TRANSFER_BYTES_PER_SEC),
    ))
}

/// The full temporary ref one sync names, `refs/sluice/sync/<label>`.
#[must_use]
pub fn sync_ref(label: &str) -> String {
    format!("{SYNC_REF_PREFIX}{label}")
}

/// A repository mapped at its root, and the guest directory that mirror
/// lives in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RepoMapping {
    pub root: String,
    pub workdir: String,
}

/// A repository the scan skipped, with the reason shown to the user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SkippedRepo {
    pub root: String,
    pub reason: String,
}

/// Picks the repositories a sync can handle: only those with a folder
/// whose host path is the repository root (`/work/<target>/.git` exists
/// because the import copies it). A repository mapped only by subfolders
/// is skipped with a note.
pub(crate) fn select_repos(sandbox: &Sandbox) -> (Vec<RepoMapping>, Vec<SkippedRepo>) {
    let mut repos: Vec<RepoMapping> = Vec::new();
    let mut skipped: Vec<SkippedRepo> = Vec::new();
    for folder in &sandbox.folders {
        if repos.iter().any(|mapping| mapping.root == folder.repo)
            || skipped.iter().any(|skip| skip.root == folder.repo)
        {
            continue;
        }
        match sandbox
            .folders
            .iter()
            .find(|candidate| candidate.host == candidate.repo && candidate.repo == folder.repo)
        {
            Some(root_folder) => repos.push(RepoMapping {
                root: folder.repo.clone(),
                workdir: root_folder.target.clone(),
            }),
            None => skipped.push(SkippedRepo {
                root: folder.repo.clone(),
                reason: "the repository is mapped only by subfolders; \
                         sync needs the repository root"
                    .to_owned(),
            }),
        }
    }
    (repos, skipped)
}

/// What the guest said about one sync attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SyncReply {
    Done {
        id: u64,
    },
    Failed {
        id: u64,
        kind: SyncFailureKind,
        error: String,
    },
    /// The channel closed; no reply can arrive any more.
    ChannelLost,
}

/// The sync in flight, as the supervisor's event loop sees it: it routes
/// the guest's `SyncDone`/`SyncFailed` to the driver and owns the running
/// flag.
pub struct SyncJob {
    connection: u64,
    running: Arc<AtomicBool>,
    /// The id of the attempt in flight, so a late reply is recognized as
    /// stale.
    current: Arc<AtomicU64>,
    /// Allocates attempt ids. It is the session's counter, shared by
    /// every sync, so a late reply to an earlier sync's attempt can never
    /// carry the id of the current one.
    next_id: Arc<AtomicU64>,
    replies: Sender<SyncReply>,
}

impl SyncJob {
    /// Creates a job and the channel its driver waits on. `ids` is the
    /// session-wide attempt counter.
    #[must_use]
    pub fn new(connection: u64, ids: Arc<AtomicU64>) -> (Self, Receiver<SyncReply>) {
        let (replies, receiver) = mpsc::channel();
        (
            Self {
                connection,
                running: Arc::new(AtomicBool::new(true)),
                current: Arc::new(AtomicU64::new(0)),
                next_id: ids,
                replies,
            },
            receiver,
        )
    }

    /// Whether the driver thread is still working.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// The guest connection this job belongs to.
    #[must_use]
    pub fn connection(&self) -> u64 {
        self.connection
    }

    #[must_use]
    pub fn running_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.running)
    }

    #[must_use]
    pub fn current_id(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.current)
    }

    #[must_use]
    pub fn id_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.next_id)
    }

    /// Waits up to `grace` for the driver to release the channel and the
    /// bundle file.
    pub fn wait_idle(&self, grace: Duration) {
        let deadline = Instant::now() + grace;
        while self.running.load(Ordering::SeqCst) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            thread::sleep(remaining.min(POLL_INTERVAL));
        }
    }

    fn matches(&self, connection: u64, id: u64) -> bool {
        self.connection == connection && self.current.load(Ordering::SeqCst) == id
    }

    pub fn done(&self, connection: u64, id: u64) {
        if self.matches(connection, id) {
            let _ = self.replies.send(SyncReply::Done { id });
        }
    }

    pub fn failed(&self, connection: u64, id: u64, kind: SyncFailureKind, error: String) {
        if self.matches(connection, id) {
            let _ = self.replies.send(SyncReply::Failed { id, kind, error });
        }
    }

    /// The guest channel ended: the driver must stop waiting.
    pub fn channel_lost(&self) {
        let _ = self.replies.send(SyncReply::ChannelLost);
    }
}

/// Everything one sync driver needs.
pub struct Driver {
    pub label: String,
    pub image: PathBuf,
    /// Where the bundle is written; deleted on every path.
    pub bundle: PathBuf,
    pub control: GuestControl,
    pub replies: Receiver<SyncReply>,
    pub running: Arc<AtomicBool>,
    pub current_id: Arc<AtomicU64>,
    pub next_id: Arc<AtomicU64>,
    /// The pre-sync snapshot's machinery, routed by the event loop through
    /// the snapshot job it shares.
    pub snapshot: SnapshotDriver,
    pub capture: Arc<dyn WorkingTreeCapture>,
    pub bundler: Arc<dyn Bundler>,
    pub rebaser: Arc<dyn Rebaser>,
    pub secrets: Vec<SecretValue>,
    pub force: bool,
    pub timeout: Duration,
    pub repos: Vec<RepoMapping>,
    pub skipped: Vec<SkippedRepo>,
    /// The capture's byte budget: the work image's size, like `create`.
    pub max_total_bytes: Option<u64>,
}

/// Runs one sync on its own thread and writes the CLI's reply there.
pub fn spawn(mut driver: Driver, reply: UnixStream) {
    thread::spawn(move || {
        let response = run(&mut driver);
        let mut reply = reply;
        let _ = sluice_proto::write_frame(&mut reply, &response);
    });
}

/// Deletes the bundle file on every path, including a panic.
struct TempBundle(PathBuf);

impl Drop for TempBundle {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Clears the job's running flag on every path.
struct Running(Arc<AtomicBool>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Why one repository did not reach the guest, or the rebase.
enum ShipError {
    /// The channel closed. `maybe_applied` is set once the whole bundle and
    /// `SyncEnd` were handed to the writer: the guest may have received
    /// them and applied the sync anyway.
    ChannelLost {
        maybe_applied: bool,
    },
    /// The guest did not answer within `sync_timeout` after the bundle was
    /// sent; it may still apply it.
    TimedOut,
    /// The bundle did not reach the guest within the transfer budget. No
    /// `SyncEnd` was sent, so the guest cannot apply it.
    TransferTimedOut(Duration),
    Guest(SyncFailureKind, String),
    Local(String),
}

impl ShipError {
    const LOST: Self = Self::ChannelLost {
        maybe_applied: false,
    };

    fn message(&self, timeout: Duration) -> String {
        match self {
            Self::ChannelLost {
                maybe_applied: false,
            } => "the guest channel closed during the sync".to_owned(),
            Self::ChannelLost {
                maybe_applied: true,
            } => format!(
                "the guest channel closed after the whole bundle was sent. The \
                 guest may have applied it: {MAYBE_APPLIED}"
            ),
            Self::TimedOut => format!(
                "the guest did not finish the sync within {} ms. It may still \
                 apply it: {MAYBE_APPLIED}",
                timeout.as_millis()
            ),
            Self::TransferTimedOut(budget) => format!(
                "the guest did not accept the bundle within {} s; nothing was applied",
                budget.as_secs()
            ),
            Self::Guest(_, error) => sanitize_guest_error(error),
            Self::Local(message) => message.clone(),
        }
    }
}

/// One repository's end state.
enum RepoResult {
    Synced { captured: Box<Captured> },
    Failed(String),
}

/// Runs the whole flow and renders its reply. Any repository that fails,
/// at any step through the rebase, makes the reply an `Error`, so the CLI
/// exits non-zero; skipped repositories do not.
fn run(driver: &mut Driver) -> Response {
    let _running = Running(Arc::clone(&driver.running));

    // 1. Publish the agent's current work to `head`, so the review before
    // the sync is complete.
    let (snapshot_ok, snapshot_text) = snapshot::execute(&mut driver.snapshot);
    let mut snapshot_lines = vec!["pre-sync snapshot:".to_owned()];
    snapshot_lines.extend(snapshot_text.lines().map(|line| format!("  {line}")));
    if !snapshot_ok && !driver.force {
        let mut lines = vec![format!("sync of '{}' failed", driver.label)];
        lines.extend(snapshot_lines);
        return Response::error(lines.join("\n"));
    }

    let mut body = snapshot_lines;
    if !snapshot_ok {
        body.push(
            "note: the pre-sync snapshot failed; continuing because --force was passed".to_owned(),
        );
    }

    let mut notes = Vec::new();
    let results = ship_repositories(driver, &mut notes);
    let rebased = rebase_accepted(driver, &results);
    let tally = render_report(driver, results, rebased, &notes, &mut body);
    let outcome = match (tally.synced, tally.failed) {
        (_, 0) => "completed",
        (0, _) => "failed",
        _ => "partially failed",
    };
    let mut lines = vec![format!("sync of '{}' {outcome}", driver.label)];
    lines.extend(body);
    let text = lines.join("\n");
    if tally.failed == 0 {
        Response::ok(text)
    } else {
        Response::error(text)
    }
}

/// How many repositories reached the end of the run, and how many failed.
struct Tally {
    synced: usize,
    failed: usize,
}

/// Captures, scans, bundles and ships every repository. A failure is
/// recorded for that repository; the run continues.
fn ship_repositories(
    driver: &mut Driver,
    notes: &mut Vec<String>,
) -> Vec<(RepoMapping, RepoResult)> {
    let mut results: Vec<(RepoMapping, RepoResult)> = Vec::new();
    // Set once the guest can no longer take a sync in this run: after a
    // timeout its worker may still be busy (and refuses another sync until
    // it finishes), and a closed channel takes nothing at all. Later
    // repositories are not captured or sent, so they fail with the real
    // reason instead of a guest "already in progress".
    let mut guest_unavailable: Option<&'static str> = None;
    for mapping in driver.repos.clone() {
        if let Some(reason) = guest_unavailable {
            results.push((mapping, RepoResult::Failed(reason.to_owned())));
            continue;
        }
        let captured =
            match driver
                .capture
                .capture(&mapping.root, &driver.label, driver.max_total_bytes)
            {
                Ok(captured) => captured,
                Err(message) => {
                    results.push((
                        mapping,
                        RepoResult::Failed(format!(
                            "the working-tree capture failed: {}",
                            indent(&message)
                        )),
                    ));
                    continue;
                }
            };
        // 3. Scan the pending blobs before a single byte is sent.
        if !scan_pending(driver, &mapping, &captured, notes) {
            results.push((
                mapping,
                RepoResult::Failed(
                    "a secret scan hit blocked the sync; pass --force to send it anyway".to_owned(),
                ),
            ));
            continue;
        }
        // 4. Bundle and ship.
        match driver.ship(&mapping, &captured) {
            Ok(()) => results.push((
                mapping,
                RepoResult::Synced {
                    captured: Box::new(captured),
                },
            )),
            Err(error) => {
                match error {
                    ShipError::TimedOut => {
                        guest_unavailable = Some(
                            "not attempted: the guest was still applying an earlier \
                             repository's sync",
                        );
                    }
                    ShipError::TransferTimedOut(_) => {
                        guest_unavailable = Some(
                            "not attempted: the guest was too slow accepting an earlier \
                             repository's bundle",
                        );
                    }
                    ShipError::ChannelLost { .. } => {
                        guest_unavailable =
                            Some("not attempted: the guest channel closed during the sync");
                    }
                    ShipError::Guest(..) | ShipError::Local(_) => {}
                }
                results.push((mapping, RepoResult::Failed(error.message(driver.timeout))));
            }
        }
    }
    results
}

/// 5. Only repositories the guest accepted reach the rebase.
fn rebase_accepted(
    driver: &Driver,
    results: &[(RepoMapping, RepoResult)],
) -> BTreeMap<String, RebaseOutcome> {
    let targets: Vec<RebaseTarget> = results
        .iter()
        .filter_map(|(mapping, result)| match result {
            RepoResult::Synced { captured } => Some(RebaseTarget {
                root: mapping.root.clone(),
                new_base: captured.wip.commit.clone(),
                dirty: captured.wip.dirty,
                expected_base: captured.expected_base.clone(),
            }),
            RepoResult::Failed(_) => None,
        })
        .collect();
    let mut rebased = BTreeMap::new();
    if targets.is_empty() {
        return rebased;
    }
    match driver
        .rebaser
        .rebase(&driver.image, &driver.label, &targets)
    {
        Ok(reports) => {
            for report in reports {
                rebased.insert(report.root, report.outcome);
            }
        }
        Err(message) => {
            let message = sanitize_guest_error(&message);
            for target in &targets {
                rebased.insert(target.root.clone(), RebaseOutcome::Failed(message.clone()));
            }
        }
    }
    rebased
}

/// 6. Renders the per-repository report.
fn render_report(
    driver: &Driver,
    results: Vec<(RepoMapping, RepoResult)>,
    mut rebased: BTreeMap<String, RebaseOutcome>,
    notes: &[String],
    lines: &mut Vec<String>,
) -> Tally {
    let mut tally = Tally {
        synced: 0,
        failed: 0,
    };
    for (mapping, result) in results {
        match result {
            RepoResult::Synced { captured } => {
                let previous = match rebased.remove(&mapping.root) {
                    Some(RebaseOutcome::Rebased { previous }) => previous,
                    Some(RebaseOutcome::Failed(message)) => {
                        lines.push(format!(
                            "  {}: failed: the capture reached the guest, but the rebase \
                             failed: {}",
                            mapping.root,
                            indent(&sanitize_guest_error(&message))
                        ));
                        tally.failed += 1;
                        continue;
                    }
                    None => {
                        lines.push(format!(
                            "  {}: failed: the rebase reported no outcome for this repository",
                            mapping.root
                        ));
                        tally.failed += 1;
                        continue;
                    }
                };
                render_synced(lines, &mapping, &captured, &previous);
                tally.synced += 1;
            }
            RepoResult::Failed(reason) => {
                lines.push(format!("  {}: failed: {}", mapping.root, indent(&reason)));
                tally.failed += 1;
            }
        }
    }
    for skipped in &driver.skipped {
        lines.push(format!("  {}: skipped: {}", skipped.root, skipped.reason));
    }
    if driver.repos.is_empty() {
        lines
            .push("  no repository is mapped at its root, so there was nothing to sync".to_owned());
    }
    if !notes.is_empty() {
        lines.push("notes:".to_owned());
        lines.extend(notes.iter().map(|note| format!("  {note}")));
    }
    tally
}

/// Scans the pending blobs for injected values. Returns false when a hit
/// must block the repository.
fn scan_pending(
    driver: &Driver,
    mapping: &RepoMapping,
    captured: &Captured,
    notes: &mut Vec<String>,
) -> bool {
    if driver.secrets.is_empty() {
        return true;
    }
    let blobs: Vec<(String, String)> = captured
        .wip
        .changed
        .iter()
        .filter_map(|change| {
            change
                .blob
                .as_ref()
                .map(|blob| (change.path.clone(), blob.clone()))
        })
        .collect();
    let report = secret_scan::scan_blobs(&captured.wip.root, &blobs, &driver.secrets);
    if report.hits.is_empty() {
        for line in report.render() {
            notes.push(format!("{}: {line}", mapping.root));
        }
        return true;
    }
    for line in report.render_pending() {
        notes.push(format!("{}: {line}", mapping.root));
    }
    if driver.force {
        notes.push(format!(
            "{}: a secret scan hit was sent anyway because --force was passed",
            mapping.root
        ));
        return true;
    }
    false
}

impl Driver {
    /// Builds the bundle and streams it to the guest. A thin bundle the
    /// guest cannot apply is retried once as a full one.
    fn ship(&mut self, mapping: &RepoMapping, captured: &Captured) -> Result<(), ShipError> {
        let guard = TempBundle(self.bundle.clone());
        let mut full = false;
        loop {
            let _ = std::fs::remove_file(&guard.0);
            self.bundler.bundle(&BundleSpec {
                repo: mapping.root.clone(),
                sync_ref: sync_ref(&self.label),
                commit: captured.wip.commit.clone(),
                expected_base: captured.expected_base.clone(),
                out: guard.0.clone(),
                full,
            })?;
            let length = std::fs::metadata(&guard.0)
                .map_err(|error| ShipError::Local(format!("cannot read the bundle: {error}")))?
                .len();
            match self.send_bundle(mapping, captured, length) {
                Err(ShipError::Guest(SyncFailureKind::MissingPrerequisite, _)) if !full => {
                    full = true;
                }
                other => return other,
            }
        }
    }

    fn send_bundle(
        &mut self,
        mapping: &RepoMapping,
        captured: &Captured,
        length: u64,
    ) -> Result<(), ShipError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.current_id.store(id, Ordering::SeqCst);
        if !self.control.sync_begin(
            id,
            mapping.workdir.clone(),
            sync_ref(&self.label),
            captured.wip.head.clone(),
            captured.wip.commit.clone(),
            length,
        ) {
            return Err(ShipError::LOST);
        }
        let budget = transfer_budget(length, self.timeout);
        let transfer = (Instant::now() + budget, budget);
        let mut file = BufReader::new(
            File::open(&self.bundle)
                .map_err(|error| ShipError::Local(format!("cannot read the bundle: {error}")))?,
        );
        let mut buffer = vec![0u8; SYNC_CHUNK_BYTES];
        let mut sent = 0u64;
        loop {
            let read = file
                .read(&mut buffer)
                .map_err(|error| ShipError::Local(format!("cannot read the bundle: {error}")))?;
            if read == 0 {
                break;
            }
            sent += u64::try_from(read).unwrap_or(u64::MAX);
            // Keep only a few chunks queued: the outbox is unbounded, and
            // reading ahead of the socket would hold the bundle in memory.
            // `SyncEnd` is not sent yet, so the guest cannot have
            // answered `SyncDone`.
            let _ = wait_for_backlog(
                &self.control,
                &self.replies,
                id,
                MAX_CHUNKS_IN_FLIGHT - 1,
                transfer,
            )?;
            if !self.control.sync_chunk(id, buffer[..read].to_vec()) {
                return Err(ShipError::LOST);
            }
        }
        if sent != length {
            return Err(ShipError::Local(
                "the bundle changed while it was being sent".to_owned(),
            ));
        }
        if !self.control.sync_end(id) {
            return Err(ShipError::LOST);
        }
        // The timeout covers the guest's work, not the transfer: start it
        // once every chunk has been written to the socket. `SyncEnd` is
        // queued right behind the last chunk and carries no data.
        if wait_for_backlog(&self.control, &self.replies, id, 0, transfer)? {
            return Ok(());
        }
        // A reply for an earlier, abandoned attempt can still be queued;
        // carrying the id is what keeps it from being read as this
        // repository's answer.
        let deadline = Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ShipError::TimedOut);
            }
            match self.replies.recv_timeout(remaining) {
                Ok(SyncReply::Done { id: got }) if got == id => return Ok(()),
                Ok(SyncReply::Failed {
                    id: got,
                    kind,
                    error,
                }) if got == id => return Err(ShipError::Guest(kind, error)),
                // Every chunk was written and `SyncEnd` queued behind them:
                // the guest may have the whole request.
                Ok(SyncReply::ChannelLost) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(ShipError::ChannelLost {
                        maybe_applied: true,
                    });
                }
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(ShipError::TimedOut),
            }
        }
    }
}

/// Waits until at most `at_most` chunks are queued for the writer, or
/// until the transfer's `(deadline, budget)` runs out.
///
/// Every pass first drains the replies already queued, whatever the
/// backlog: a guest that refused this attempt (a rejected `SyncBegin`
/// or chunk) ends the stream at once instead of after the whole
/// bundle, and a lost channel ends it too. Returns true when the guest
/// already answered `SyncDone` for this attempt, which can only happen
/// once `SyncEnd` was sent.
fn wait_for_backlog(
    control: &GuestControl,
    replies: &Receiver<SyncReply>,
    id: u64,
    at_most: usize,
    (deadline, budget): (Instant, Duration),
) -> Result<bool, ShipError> {
    loop {
        loop {
            match replies.try_recv() {
                Ok(SyncReply::Failed {
                    id: got,
                    kind,
                    error,
                }) if got == id => return Err(ShipError::Guest(kind, error)),
                Ok(SyncReply::Done { id: got }) if got == id => return Ok(true),
                Ok(SyncReply::ChannelLost) | Err(mpsc::TryRecvError::Disconnected) => {
                    return Err(ShipError::LOST);
                }
                // A stale reply to an earlier attempt.
                Ok(_) => {}
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match control.wait_sync_backlog(at_most, remaining.min(POLL_INTERVAL)) {
            BacklogWait::Ready => return Ok(false),
            BacklogWait::Closed => return Err(ShipError::LOST),
            BacklogWait::Pending if remaining.is_zero() => {
                return Err(ShipError::TransferTimedOut(budget));
            }
            BacklogWait::Pending => {}
        }
    }
}

impl From<String> for ShipError {
    fn from(message: String) -> Self {
        Self::Local(message)
    }
}

fn render_synced(
    lines: &mut Vec<String>,
    mapping: &RepoMapping,
    captured: &Captured,
    previous: &[(String, String)],
) {
    let head = captured.wip.head.as_deref().map_or_else(
        || "an unborn HEAD".to_owned(),
        |head| format!("HEAD {}", short_sha(head)),
    );
    lines.push(format!(
        "  {}: synced {head} on branch {SYNC_BRANCH} ({} pending change(s) carried)",
        mapping.root,
        captured.wip.changed.len()
    ));
    lines.push(format!("    guest directory: {}", mapping.workdir));
    if !previous.is_empty() {
        let refs = previous
            .iter()
            .map(|(reference, _)| reference.clone())
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("    previous refs: {refs}"));
    }
    for change in &captured.wip.changed {
        let kind = match change.kind {
            ChangeKind::Added => "added",
            ChangeKind::Modified => "modified",
            ChangeKind::Deleted => "deleted",
        };
        lines.push(format!("    {kind}: {}", change.path));
    }
    for (path, size) in &captured.wip.left_out {
        lines.push(format!(
            "    left out (over the blob limit): {path} ({size} bytes)"
        ));
    }
    for warning in &captured.wip.warnings {
        lines.push(format!("    note: {warning}"));
    }
}

fn short_sha(sha: &str) -> String {
    sha.chars().take(7).collect()
}

/// Indents every continuation line so a multi-line reason stays inside the
/// repository's block.
fn indent(text: &str) -> String {
    text.replace('\n', "\n    ")
}

/// Caps and strips a guest-supplied error string.
///
/// The guest reply is untrusted: it may carry ANSI escapes that would
/// rewrite the user's terminal, or megabytes of text. Control characters
/// and escape sequences are removed, newlines and tabs are kept, and the
/// result is cut at a UTF-8 boundary to [`MAX_GUEST_ERROR_BYTES`].
#[must_use]
pub fn sanitize_guest_error(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\u{1b}' => match chars.peek() {
                // CSI: ESC [ ... final byte in 0x40..=0x7e.
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&next) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] ... BEL or ESC \.
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\u{7}' {
                            break;
                        }
                        if next == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // Any other escape: drop it and the byte it introduces.
                Some(_) => {
                    chars.next();
                }
                None => {}
            },
            '\n' | '\t' => {
                if out.len() + character.len_utf8() > MAX_GUEST_ERROR_BYTES {
                    break;
                }
                out.push(character);
            }
            // Other C0 and C1 controls and DEL.
            c if c.is_control() => {}
            c => {
                if out.len() + c.len_utf8() > MAX_GUEST_ERROR_BYTES {
                    break;
                }
                out.push(c);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Folder;

    #[test]
    fn only_repositories_mapped_at_their_root_are_synced() {
        let folder = |host: &str, target: &str, repo: &str| Folder {
            host: host.to_owned(),
            target: target.to_owned(),
            repo: repo.to_owned(),
        };
        let sandbox = Sandbox {
            name: "demo".to_owned(),
            label: "demo-3f9a1c".to_owned(),
            agent: "test".to_owned(),
            agent_tag: None,
            image: "example.invalid/test:1".to_owned(),
            work_uuid: "0123456789abcdef0123456789abcdef".to_owned(),
            created_unix: 0,
            include_ignored: false,
            resources: crate::state::Resources {
                cpu: 1,
                mem_mib: 256,
                size_mib: 16,
            },
            folders: vec![
                folder("/src", "/work/src", "/src"),
                folder("/src/sub", "/work/sub", "/src"),
                folder("/api", "/work/api", "/api"),
            ],
            secrets: crate::state::StoredSecrets::default(),
        };
        let (repos, skipped) = select_repos(&sandbox);
        assert_eq!(
            repos,
            vec![
                RepoMapping {
                    root: "/src".to_owned(),
                    workdir: "/work/src".to_owned()
                },
                RepoMapping {
                    root: "/api".to_owned(),
                    workdir: "/work/api".to_owned()
                },
            ]
        );
        assert_eq!(skipped, Vec::<SkippedRepo>::new());

        let subfolder_only = Sandbox {
            folders: vec![folder("/src/sub", "/work/sub", "/src")],
            ..sandbox
        };
        let (repos, skipped) = select_repos(&subfolder_only);
        assert_eq!(repos, Vec::<RepoMapping>::new());
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].reason.contains("only by subfolders"));
    }

    fn no_deadline() -> (Instant, Duration) {
        let budget = Duration::from_secs(60);
        (Instant::now() + budget, budget)
    }

    #[test]
    fn a_queued_guest_refusal_ends_the_stream_even_with_room_in_the_backlog() {
        // Nothing is queued for the writer, so the backlog has room; the
        // guest's refusal must still be seen before another chunk goes out.
        let (control, _outbox) = GuestControl::detached();
        let (replies, receiver) = mpsc::channel();
        replies
            .send(SyncReply::Failed {
                id: 6,
                kind: SyncFailureKind::BadRequest,
                error: "stale".to_owned(),
            })
            .unwrap();
        replies
            .send(SyncReply::Failed {
                id: 7,
                kind: SyncFailureKind::BadRequest,
                error: "bad workdir".to_owned(),
            })
            .unwrap();
        match wait_for_backlog(&control, &receiver, 7, 3, no_deadline()) {
            Err(ShipError::Guest(SyncFailureKind::BadRequest, error)) => {
                assert_eq!(error, "bad workdir", "the stale reply must be skipped");
            }
            Err(other) => panic!("unexpected error: {}", other.message(Duration::ZERO)),
            Ok(done) => panic!("the refusal was ignored (done: {done})"),
        }
        // With only stale replies queued, the room is reported.
        replies.send(SyncReply::Done { id: 1 }).unwrap();
        assert!(matches!(
            wait_for_backlog(&control, &receiver, 7, 3, no_deadline()),
            Ok(false)
        ));
    }

    #[test]
    fn a_full_backlog_past_its_budget_is_a_transfer_timeout() {
        let (control, _outbox) = GuestControl::detached();
        let (_replies, receiver) = mpsc::channel::<SyncReply>();
        assert!(control.sync_chunk(1, vec![0]));
        let budget = Duration::from_millis(50);
        match wait_for_backlog(&control, &receiver, 1, 0, (Instant::now() + budget, budget)) {
            Err(ShipError::TransferTimedOut(reported)) => assert_eq!(reported, budget),
            Err(other) => panic!("unexpected error: {}", other.message(Duration::ZERO)),
            Ok(done) => panic!("a full backlog was reported ready (done: {done})"),
        }
    }

    #[test]
    fn the_transfer_budget_adds_the_bundle_at_the_minimum_rate() {
        let timeout = Duration::from_secs(120);
        assert_eq!(transfer_budget(0, timeout), timeout);
        assert_eq!(transfer_budget(1, timeout), Duration::from_secs(121));
        assert_eq!(
            transfer_budget(8 * MIN_TRANSFER_BYTES_PER_SEC, timeout),
            Duration::from_secs(128)
        );
    }

    #[test]
    fn a_channel_lost_after_the_whole_bundle_warns_that_it_may_be_applied() {
        let timeout = Duration::from_secs(1);
        let before = ShipError::LOST.message(timeout);
        assert!(!before.contains("may have applied"), "{before}");
        let after = ShipError::ChannelLost {
            maybe_applied: true,
        }
        .message(timeout);
        assert!(after.contains("may have applied"), "{after}");
        assert!(after.contains("sluice sync"), "{after}");
    }

    #[test]
    fn the_sync_ref_is_built_from_the_label() {
        assert_eq!(
            sync_ref("demo-3f9a1c"),
            "refs/sluice/sync/demo-3f9a1c".to_owned()
        );
    }

    #[test]
    fn a_hostile_guest_error_is_stripped_and_capped() {
        let hostile = format!(
            "\u{1b}[31mred\u{1b}[0m\u{1b}]0;title\u{7}\u{0}\u{7}\n{}",
            "A".repeat(10_000)
        );
        let clean = sanitize_guest_error(&hostile);
        assert!(!clean.contains('\u{1b}'), "an escape survived");
        assert!(!clean.contains('\u{0}'), "a control survived");
        assert!(clean.contains("red"), "{clean}");
        assert!(clean.len() <= MAX_GUEST_ERROR_BYTES, "{}", clean.len());
        assert!(clean.is_char_boundary(clean.len()));
    }

    #[test]
    fn a_multibyte_error_is_cut_on_a_boundary() {
        let text = "é".repeat(MAX_GUEST_ERROR_BYTES);
        let clean = sanitize_guest_error(&text);
        assert!(clean.len() <= MAX_GUEST_ERROR_BYTES);
        assert_eq!(clean.len() % 2, 0);
    }

    #[test]
    fn a_short_error_is_unchanged_apart_from_controls() {
        assert_eq!(
            sanitize_guest_error("git failed: boom\nnext line\tok"),
            "git failed: boom\nnext line\tok"
        );
    }
}
