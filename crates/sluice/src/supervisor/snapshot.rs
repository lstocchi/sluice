//! The snapshot loop (D9), run by the supervisor.
//!
//! The supervisor freezes the guest, runs ext4kit's snapshot in-process
//! while the guest is frozen, and unfreezes on every path. Two independent
//! mechanisms keep the guest from staying frozen when the host stalls:
//!
//! * the host timeout here thaws `/work` and records the window;
//! * the guest's own watchdog (a longer deadline carried by `Freeze`)
//!   thaws if the host never does.
//!
//! `before_publish` closes the gap between "the image was read" and "the
//! ref moved": it re-checks the host's lease and the guest's last
//! acknowledgement, so a timeout that fires mid-run costs a snapshot,
//! never a torn commit. The actual image work runs on its own thread so
//! this loop keeps handling acknowledgements and the timeout.
//!
//! Snapshots are serialized by the supervisor: a second request is
//! refused while one runs, because a second FIFREEZE would fail with
//! EBUSY and the first thaw would unfreeze under the second run.

use sluice_proto::rpc::Response;
use sluice_proto::write_frame;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::ext4kit::{
    RepoSnapshot, RepoSnapshotOutcome, SnapshotFailure, SnapshotFailureKind, SnapshotReport,
    SnapshotSpec, Snapshotter,
};
use crate::secret_scan::{self, SecretValue};

use super::guest::GuestControl;
use super::socket::UnixStream;
use crate::util::shell_quote;

/// Converts the MiB sizes from `config.toml` and `sluice snapshot` to
/// bytes.
const MIB: u64 = 1024 * 1024;

/// How often the driver wakes to check the timeout and the snapshot
/// worker while no acknowledgement is pending.
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// How long `Stop` waits for an in-flight snapshot driver to finish before
/// tearing the rest down. A `sluice stop && sluice rm` follows Stop
/// immediately, and Windows refuses to delete a directory while ext4kit
/// still has `work.img` open or mapped.
pub(crate) const SNAPSHOT_STOP_GRACE: Duration = Duration::from_secs(5);

/// The host-side freeze settings, from `config.toml`'s `[defaults]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settings {
    /// How long the guest may stay frozen before this side thaws it and
    /// blocks publication.
    pub host_timeout: Duration,
    /// The longer deadline the guest enforces itself.
    pub guest_deadline: Duration,
    /// Additional freeze-and-retry runs for a retryable failure.
    pub retries: u8,
}

/// The lease state shared with `before_publish`.
///
/// `valid` is the host's side (cleared before any thaw); `guest_frozen`
/// is the guest's last acknowledgement. Publication needs both.
#[derive(Debug, Default)]
pub struct FreezeState {
    valid: AtomicBool,
    guest_frozen: AtomicBool,
}

impl FreezeState {
    /// Whether the lease still holds at publication time.
    #[must_use]
    pub fn can_publish(&self) -> bool {
        self.valid.load(Ordering::SeqCst) && self.guest_frozen.load(Ordering::SeqCst)
    }

    /// The guest confirmed the freeze.
    pub fn guest_froze(&self) {
        self.guest_frozen.store(true, Ordering::SeqCst);
    }

    /// The guest thawed, or its watchdog did.
    pub fn guest_thawed(&self) {
        self.guest_frozen.store(false, Ordering::SeqCst);
    }

    /// The host abandoned the lease; nothing may publish.
    pub fn abandon(&self) {
        self.valid.store(false, Ordering::SeqCst);
        self.guest_frozen.store(false, Ordering::SeqCst);
    }
}

/// A freeze or thaw acknowledgement, or the channel ending.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Ack {
    Frozen,
    FreezeFailed(String),
    Thawed,
    ThawFailed(String),
    ChannelLost,
}

/// The live snapshot, as the supervisor's event loop sees it. It routes
/// acknowledgements for one connection and lease and owns the shared
/// lease state.
#[derive(Debug)]
pub struct Job {
    connection: u64,
    /// The shared allocator, so leases stay unique across jobs and
    /// retries on the same connection.
    counter: Arc<AtomicU64>,
    /// The lease of the attempt in flight, which acknowledgements match.
    current: Arc<AtomicU64>,
    freeze: Arc<FreezeState>,
    acks: Sender<Ack>,
    running: Arc<AtomicBool>,
}

impl Job {
    /// Creates a job and the channel its driver waits on. `counter`
    /// allocates leases for this job and every later one.
    #[must_use]
    pub fn new(connection: u64, counter: Arc<AtomicU64>) -> (Self, Receiver<Ack>) {
        let (acks, receiver) = mpsc::channel();
        (
            Self {
                connection,
                counter,
                current: Arc::new(AtomicU64::new(0)),
                freeze: Arc::new(FreezeState::default()),
                acks,
                running: Arc::new(AtomicBool::new(true)),
            },
            receiver,
        )
    }

    /// Waits up to `grace` for the driver to release the image. This
    /// matters to `sluice stop && sluice rm`: Windows refuses to delete
    /// the sandbox while ext4kit still has `work.img` open or mapped. The
    /// flag clears before the reply is written, so this never waits on the
    /// CLI's socket; a driver that outlives the grace is left detached,
    /// because ext4kit cannot be interrupted mid-walk and the process exit
    /// closes the image anyway.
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
    pub fn lease_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.counter)
    }

    #[must_use]
    pub fn current_lease(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.current)
    }

    #[must_use]
    pub fn freeze_state(&self) -> Arc<FreezeState> {
        Arc::clone(&self.freeze)
    }

    fn matches(&self, connection: u64, lease: u64) -> bool {
        self.connection == connection && self.current.load(Ordering::SeqCst) == lease
    }

    /// Routes a guest event to the driver. A stale connection or lease is
    /// ignored: a reboot replaces the guest, and an old watchdog may send
    /// a late thaw.
    pub fn guest_froze(&self, connection: u64, lease: u64) {
        if self.matches(connection, lease) {
            self.freeze.guest_froze();
            let _ = self.acks.send(Ack::Frozen);
        }
    }

    pub fn guest_thawed(&self, connection: u64, lease: u64) {
        if self.matches(connection, lease) {
            self.freeze.guest_thawed();
            let _ = self.acks.send(Ack::Thawed);
        }
    }

    pub fn freeze_failed(&self, connection: u64, lease: u64, error: String) {
        if self.matches(connection, lease) {
            self.freeze.abandon();
            let _ = self.acks.send(Ack::FreezeFailed(error));
        }
    }

    pub fn thaw_failed(&self, connection: u64, lease: u64, error: String) {
        if self.matches(connection, lease) {
            self.freeze.guest_thawed();
            let _ = self.acks.send(Ack::ThawFailed(error));
        }
    }

    /// The guest channel ended: no acknowledgement can arrive any more,
    /// and publication must be blocked.
    pub fn channel_lost(&self) {
        self.freeze.abandon();
        let _ = self.acks.send(Ack::ChannelLost);
    }
}

/// Everything a driver thread needs.
pub struct Driver {
    /// Allocates the lease of each attempt.
    pub lease_counter: Arc<AtomicU64>,
    /// The lease of the attempt in flight, which the event loop matches.
    pub lease: Arc<AtomicU64>,
    pub freeze: Arc<FreezeState>,
    pub ack_rx: Receiver<Ack>,
    pub running: Arc<AtomicBool>,
    pub control: GuestControl,
    pub snapshotter: Arc<dyn Snapshotter>,
    pub image: PathBuf,
    pub label: String,
    pub settings: Settings,
    /// The values sluice injected, scanned in every published blob.
    pub secrets: Vec<SecretValue>,
    pub allow_unstable: bool,
    pub ignore_uuid: bool,
    pub max_blob_size_mib: Option<u64>,
    pub max_total_size_mib: Option<u64>,
}

/// The job's end state, rendered for the CLI.
struct Outcome {
    report: Option<SnapshotReport>,
    failure: Option<SnapshotFailure>,
    window: Option<Duration>,
    attempts: usize,
}

impl Outcome {
    fn success(&self) -> bool {
        self.failure.is_none()
    }
}

/// A failed attempt, with whatever the repositories did.
struct AttemptFailure {
    failure: SnapshotFailure,
    report: Option<SnapshotReport>,
    window: Option<Duration>,
}

/// One freeze → snapshot → thaw cycle's result, before classification.
struct Cycle {
    result: Result<SnapshotReport, SnapshotFailure>,
    window: Option<Duration>,
    thaw_error: Option<String>,
    channel_lost: bool,
}

/// The thaw's bookkeeping, so the freeze window only closes on an
/// acknowledgement (or a channel loss).
#[derive(Default)]
struct ThawWatch {
    sent: bool,
    channel_lost: bool,
    at: Option<Instant>,
    error: Option<String>,
}

impl ThawWatch {
    fn started(&self) -> bool {
        self.sent || self.channel_lost || self.at.is_some()
    }

    fn thawed(&mut self) {
        self.at = Some(Instant::now());
    }

    fn failed(&mut self, error: String) {
        self.at = Some(Instant::now());
        self.error = Some(error);
    }

    fn lost(&mut self) {
        self.channel_lost = true;
    }

    fn window(&self, t0: Instant) -> Option<Duration> {
        self.at.map(|at| at.saturating_duration_since(t0))
    }
}

/// Runs one job on its own thread. The CLI's connection is cloned in, so
/// this thread writes the only reply while the event loop stays free to
/// route acknowledgements and handle `stop`. The thread is detached: its
/// image work is over before the reply write, and `wait_idle` observes
/// that through the job's `running` flag.
pub fn spawn(mut driver: Driver, reply: UnixStream) {
    thread::spawn(move || {
        let (success, text) = execute(&mut driver);
        let response = if success {
            Response::ok(text)
        } else {
            Response::error(text)
        };
        let mut reply = reply;
        let _ = write_frame(&mut reply, &response);
    });
}

/// Runs a driver and renders its result, secret scan included.
///
/// Shared with the sync flow, whose pre-snapshot must produce the same
/// report without writing a reply of its own. The driver's `running` flag
/// is cleared before this returns. The bool says whether the snapshot
/// published every repository.
pub(crate) fn execute(driver: &mut Driver) -> (bool, String) {
    // Cleared on every path, including a panic, so the supervisor does
    // not refuse every later snapshot.
    struct Running(Arc<AtomicBool>);
    impl Drop for Running {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let _running = Running(Arc::clone(&driver.running));
    let outcome = run(driver);
    let mut text = if outcome.success() {
        render_success(&driver.label, &outcome)
    } else {
        render_failure(&driver.label, &outcome)
    };
    // Scan even on a failed run: a partial snapshot can still have
    // published a commit in some repository, and any secret it carries
    // must reach the error text too.
    let scan = scan_published(outcome.report.as_ref(), &driver.secrets);
    let warnings = scan.render();
    if !warnings.is_empty() {
        for line in &warnings {
            eprintln!("sluice supervisor: secret scan: {line}");
        }
        text.push('\n');
        text.push_str(&warnings.join("\n"));
    }
    // The image work is over: the worker was joined inside `run`. Clear
    // the flag before the caller writes a reply, which a suspended CLI can
    // delay, so a concurrent `Stop` never waits on this socket. The scan
    // above still counts as work: a `Stop` arriving during it must not
    // tear the supervisor down before the warnings are written.
    driver.running.store(false, Ordering::SeqCst);
    (outcome.success(), text)
}

/// Scans the blobs a run published for the injected secret values.
///
/// Shared with `rm`'s final snapshot, which publishes without a guest.
pub(crate) fn scan_published(
    report: Option<&SnapshotReport>,
    secrets: &[SecretValue],
) -> secret_scan::Report {
    // Nothing worth scanning would match; do not spawn git just to resolve
    // base refs (which would also surface a spurious error on secret-less
    // sandboxes).
    if !secrets
        .iter()
        .any(|secret| secret.value.len() >= secret_scan::MIN_SECRET_BYTES)
    {
        return secret_scan::Report::default();
    }
    let Some(report) = report else {
        return secret_scan::Report::default();
    };
    let published: Vec<(String, String)> = report
        .repos
        .iter()
        .filter_map(|repo| match &repo.outcome {
            RepoSnapshotOutcome::Published(sha) => Some((repo.root.clone(), sha.clone())),
            _ => None,
        })
        .collect();
    let (refs, errors) = secret_scan::published_repositories(&published, &report.label);
    let mut scan = secret_scan::scan(&refs, secrets);
    scan.errors.extend(errors);
    scan
}

/// The retry loop: one freeze-and-snapshot per attempt, with a fresh lease
/// each time.
///
/// A retry can publish in a different repository, or discover that one an
/// earlier attempt published in now shows `NoChanges` (the work is already
/// in `head`). Both reports are merged, so a commit is never hidden from
/// the review footer because a later attempt did not repeat it.
fn run(driver: &mut Driver) -> Outcome {
    let attempts = usize::from(driver.settings.retries) + 1;
    let mut last_failure = None;
    let mut last_report = None;
    let mut last_window = None;
    for attempt in 0..attempts {
        match driver.attempt() {
            Ok((report, window)) => {
                return Outcome {
                    report: merge_reports(last_report, Some(report)),
                    failure: None,
                    window: window.or(last_window),
                    attempts: attempt + 1,
                };
            }
            Err(failure) => {
                let AttemptFailure {
                    failure,
                    report,
                    window,
                } = *failure;
                let retry = failure.kind.retryable() && attempt + 1 < attempts;
                // Keep the earlier report when this attempt failed before
                // producing one, so a commit already published in an
                // earlier attempt is still surfaced.
                last_report = merge_reports(last_report, report);
                last_failure = Some(failure);
                last_window = window.or(last_window);
                if !retry {
                    break;
                }
            }
        }
    }
    Outcome {
        report: last_report,
        failure: last_failure,
        window: last_window,
        attempts,
    }
}

/// Combines two attempts' reports. A repository that published in an
/// earlier attempt keeps its commit when a later attempt reports
/// `NoChanges`, `Concurrent` or a failure for it. When both attempts
/// published, the later commit wins: its parent is the earlier one, so the
/// review's `base..head` range and `cherry-pick` both cover the earlier
/// commit.
fn merge_reports(
    previous: Option<SnapshotReport>,
    next: Option<SnapshotReport>,
) -> Option<SnapshotReport> {
    let Some(previous) = previous else {
        return next;
    };
    let Some(mut next) = next else {
        return Some(previous);
    };
    for prior in previous.repos {
        match next.repos.iter_mut().find(|repo| repo.root == prior.root) {
            Some(repo) => {
                // Only preserve an earlier commit when the later attempt
                // did not publish one of its own.
                if matches!(&prior.outcome, RepoSnapshotOutcome::Published(_))
                    && !matches!(&repo.outcome, RepoSnapshotOutcome::Published(_))
                {
                    repo.outcome = prior.outcome;
                    for note in prior.notes {
                        if !repo.notes.contains(&note) {
                            repo.notes.push(note);
                        }
                    }
                }
            }
            None => next.repos.push(prior),
        }
    }
    for note in previous.notes {
        if !next.notes.contains(&note) {
            next.notes.push(note);
        }
    }
    for gate in previous.gates {
        if !next.gates.contains(&gate) {
            next.gates.push(gate);
        }
    }
    Some(next)
}

impl Driver {
    /// One freeze → snapshot → thaw cycle.
    ///
    /// A retry is only safe once the guest confirms the thaw. If it does
    /// not (a failed or unacknowledged thaw, or a lost channel), a
    /// retryable failure is downgraded so `run` does not start a second
    /// freeze against a guest still frozen under the previous lease.
    fn attempt(&mut self) -> Result<(SnapshotReport, Option<Duration>), Box<AttemptFailure>> {
        let (lease, t0) = match self.freeze_guest() {
            Ok(frozen) => frozen,
            Err(failure) => {
                return Err(Box::new(AttemptFailure {
                    failure,
                    report: None,
                    window: None,
                }));
            }
        };
        let cycle = self.snapshot_and_thaw(lease, t0);
        let thaw_confirmed =
            !cycle.channel_lost && cycle.thaw_error.is_none() && cycle.window.is_some();
        let thaw_note = if cycle.channel_lost {
            "the guest channel closed before the thaw was confirmed".to_owned()
        } else if let Some(error) = &cycle.thaw_error {
            format!("the guest could not thaw /work: {error}")
        } else {
            "the guest did not confirm the thaw".to_owned()
        };
        if !thaw_confirmed {
            eprintln!(
                "sluice supervisor: snapshot of '{}': {thaw_note}",
                self.label
            );
        }
        match cycle.result {
            Ok(mut report) => {
                if let Some(failure) = report_failure(&report) {
                    Err(Box::new(AttemptFailure {
                        failure: guard_retry(failure, thaw_confirmed, &thaw_note),
                        report: Some(report),
                        window: cycle.window,
                    }))
                } else {
                    if !thaw_confirmed {
                        // The snapshot committed, but /work may still be
                        // frozen until the guest's own watchdog fires.
                        report
                            .notes
                            .push(format!("{thaw_note}; its watchdog should unfreeze /work"));
                    }
                    Ok((report, cycle.window))
                }
            }
            Err(failure) => Err(Box::new(AttemptFailure {
                failure: guard_retry(failure, thaw_confirmed, &thaw_note),
                report: None,
                window: cycle.window,
            })),
        }
    }

    /// Asks the guest to freeze `/work` and waits for its acknowledgement.
    fn freeze_guest(&mut self) -> Result<(u64, Instant), SnapshotFailure> {
        let lease = self.lease_counter.fetch_add(1, Ordering::SeqCst);
        self.lease.store(lease, Ordering::SeqCst);
        self.freeze.abandon();
        let deadline_ms =
            u64::try_from(self.settings.guest_deadline.as_millis()).unwrap_or(u64::MAX);
        if !self.control.freeze(lease, deadline_ms) {
            return Err(SnapshotFailure::new(
                SnapshotFailureKind::Other,
                "the guest channel closed before the freeze was sent",
            ));
        }
        let deadline = Instant::now() + self.settings.host_timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                self.freeze.abandon();
                // The guest may freeze after this frame was queued; the
                // thaw behind it keeps the writing side from hanging. A
                // retry is unsafe here: the thaw is unconfirmed, so a
                // second freeze could race the first lease's freeze and
                // fail with EBUSY, hiding the real cause.
                let _ = self.control.thaw(lease);
                return Err(SnapshotFailure::new(
                    SnapshotFailureKind::Other,
                    "the guest did not acknowledge the freeze in time; \
                     a retry waits for a confirmed thaw",
                ));
            }
            match self.ack_rx.recv_timeout(deadline - now) {
                Ok(Ack::Frozen) => {
                    self.freeze.valid.store(true, Ordering::SeqCst);
                    return Ok((lease, Instant::now()));
                }
                Ok(Ack::FreezeFailed(error)) => {
                    self.freeze.abandon();
                    return Err(SnapshotFailure::new(
                        SnapshotFailureKind::Other,
                        format!("the guest refused the freeze: {error}"),
                    ));
                }
                Ok(Ack::ChannelLost) => {
                    self.freeze.abandon();
                    return Err(SnapshotFailure::new(
                        SnapshotFailureKind::Other,
                        "the guest channel closed while waiting for the freeze",
                    ));
                }
                // A late thaw of an older lease, or an unexpected ack.
                Ok(Ack::Thawed | Ack::ThawFailed(_)) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.freeze.abandon();
                    return Err(SnapshotFailure::new(
                        SnapshotFailureKind::Other,
                        "the snapshot driver lost its event loop",
                    ));
                }
            }
        }
    }

    /// Runs the image work on its own thread while this one enforces the
    /// host timeout and consumes acknowledgements.
    fn snapshot_and_thaw(&mut self, lease: u64, t0: Instant) -> Cycle {
        let (result_rx, worker) = self.start_worker();
        let host_deadline = t0 + self.settings.host_timeout;
        let mut thaw = ThawWatch::default();
        let result = loop {
            match result_rx.try_recv() {
                Ok(outcome) => break outcome,
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    break Err(SnapshotFailure::new(
                        SnapshotFailureKind::Other,
                        "the snapshot worker stopped without a result",
                    ));
                }
            }
            if !thaw.started() && Instant::now() >= host_deadline {
                // The host timed out: block publication, then thaw. The
                // snapshot worker keeps running and its hook returns false.
                self.begin_thaw(lease, &mut thaw);
            }
            match self.ack_rx.recv_timeout(POLL_INTERVAL) {
                Ok(ack) => self.apply_ack(ack, &mut thaw),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.freeze.abandon();
                    thaw.lost();
                }
            }
        };
        self.finish_thaw(lease, &mut thaw);
        let _ = worker.join();
        Cycle {
            result,
            window: thaw.window(t0),
            thaw_error: thaw.error,
            channel_lost: thaw.channel_lost,
        }
    }

    /// Starts the image work; the closure's hook re-checks the shared
    /// lease state immediately before publication.
    fn start_worker(
        &self,
    ) -> (
        Receiver<Result<SnapshotReport, SnapshotFailure>>,
        JoinHandle<()>,
    ) {
        let (result_tx, result_rx) = mpsc::channel();
        let snapshotter = Arc::clone(&self.snapshotter);
        let freeze = Arc::clone(&self.freeze);
        let image = self.image.clone();
        let allow_unstable = self.allow_unstable;
        let ignore_uuid = self.ignore_uuid;
        let max_blob_bytes = self
            .max_blob_size_mib
            .map_or(crate::ext4kit::DEFAULT_MAX_BLOB_BYTES, |mib| {
                mib.saturating_mul(MIB)
            });
        let max_total_bytes = self.max_total_size_mib.map(|mib| mib.saturating_mul(MIB));
        let worker = thread::spawn(move || {
            let outcome = snapshotter.snapshot(SnapshotSpec {
                image,
                allow_unstable,
                ignore_uuid,
                max_blob_bytes,
                max_total_bytes,
                crash_recovery_ok: false,
                before_publish: Box::new(move || freeze.can_publish()),
            });
            let _ = result_tx.send(outcome);
        });
        (result_rx, worker)
    }

    /// Clears the host's lease and asks the guest to thaw.
    fn begin_thaw(&mut self, lease: u64, thaw: &mut ThawWatch) {
        self.freeze.valid.store(false, Ordering::SeqCst);
        if self.control.thaw(lease) {
            thaw.sent = true;
        } else {
            self.freeze.abandon();
            thaw.lost();
        }
    }

    fn apply_ack(&self, ack: Ack, thaw: &mut ThawWatch) {
        match ack {
            Ack::Thawed => {
                self.freeze.guest_thawed();
                thaw.thawed();
            }
            Ack::ThawFailed(error) => {
                self.freeze.guest_thawed();
                thaw.failed(error);
            }
            Ack::ChannelLost => {
                self.freeze.abandon();
                thaw.lost();
            }
            Ack::Frozen | Ack::FreezeFailed(_) => {}
        }
    }

    /// Thaws if the guest has not done so, then waits for the
    /// acknowledgement. The image work has already finished, so there is
    /// nothing left to bound but a wedged guest.
    fn finish_thaw(&mut self, lease: u64, thaw: &mut ThawWatch) {
        if !thaw.channel_lost && thaw.at.is_none() {
            self.begin_thaw(lease, thaw);
        }
        if thaw.sent && thaw.at.is_none() && !thaw.channel_lost {
            let deadline = Instant::now() + self.settings.host_timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match self.ack_rx.recv_timeout(remaining) {
                    Ok(ack) => {
                        self.apply_ack(ack, thaw);
                        if thaw.at.is_some() || thaw.channel_lost {
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        self.freeze.abandon();
                        thaw.lost();
                        break;
                    }
                }
            }
        }
        self.freeze.abandon();
    }
}

/// Downgrades a retryable failure when the thaw was not confirmed. The
/// message keeps the original cause, names why the thaw failed and
/// explains why no retry follows.
fn guard_retry(failure: SnapshotFailure, thaw_confirmed: bool, thaw_note: &str) -> SnapshotFailure {
    if thaw_confirmed || !failure.kind.retryable() {
        return failure;
    }
    SnapshotFailure::new(
        SnapshotFailureKind::Other,
        format!("{} ({thaw_note}; this is not retried)", failure.message),
    )
}

/// A report whose repositories refused publication, classified for the
/// retry policy. Each failed repository carries its own kind and a lost
/// compare-and-swap is `Concurrent`; a non-retryable kind wins over a
/// retryable one, because a retry cannot clear it. Every repository that
/// did not publish is named in the message. Shared with `rm`, whose final
/// snapshot must not treat a partial report as success.
pub(crate) fn report_failure(report: &SnapshotReport) -> Option<SnapshotFailure> {
    let mut kinds = Vec::new();
    let mut reasons = Vec::new();
    for repo in &report.repos {
        let (kind, reason) = match &repo.outcome {
            RepoSnapshotOutcome::Failed(failure) => (failure.kind, failure.to_string()),
            RepoSnapshotOutcome::Concurrent => (
                SnapshotFailureKind::Concurrent,
                "its head moved while the snapshot was being built".to_owned(),
            ),
            RepoSnapshotOutcome::Published(_) | RepoSnapshotOutcome::NoChanges => continue,
        };
        kinds.push(kind);
        reasons.push(format!("{}: {reason}", repo.root));
    }
    let kind = kinds
        .iter()
        .copied()
        .find(|kind| !kind.retryable())
        .or_else(|| kinds.first().copied())?;
    Some(SnapshotFailure::new(kind, reasons.join("; ")))
}

/// Renders a successful run: per-repository outcomes, the freeze window
/// and the review commands.
fn render_success(label: &str, outcome: &Outcome) -> String {
    let Some(report) = &outcome.report else {
        return format!("snapshot of '{label}' finished with no report");
    };
    let mut lines = Vec::new();
    let window = outcome.window.map_or_else(
        || "no freeze window".to_owned(),
        |window| format!("freeze window {} ms", window.as_millis()),
    );
    let retried = if outcome.attempts > 1 {
        format!(" after {} attempt(s)", outcome.attempts)
    } else {
        String::new()
    };
    lines.push(format!(
        "snapshot of '{label}' completed{retried} ({window})"
    ));
    render_repos(&mut lines, report);
    render_notes(&mut lines, report);
    render_footer(&mut lines, label, report);
    lines.join("\n")
}

/// Renders a failed run, including any repository that did publish.
fn render_failure(label: &str, outcome: &Outcome) -> String {
    let mut lines = vec![
        outcome
            .failure
            .as_ref()
            .map_or("snapshot failed".to_owned(), |failure| {
                format!("snapshot of '{label}' failed: {}", failure.message)
            }),
    ];
    if let Some(window) = outcome.window {
        lines.push(format!("freeze window {} ms", window.as_millis()));
    }
    if let Some(report) = &outcome.report {
        render_repos(&mut lines, report);
        render_notes(&mut lines, report);
        render_footer(&mut lines, label, report);
    }
    lines.join("\n")
}

pub(crate) fn render_repos(lines: &mut Vec<String>, report: &SnapshotReport) {
    for repo in &report.repos {
        match &repo.outcome {
            RepoSnapshotOutcome::Published(sha) => {
                lines.push(format!("  published {sha} in {}", repo.root));
            }
            RepoSnapshotOutcome::NoChanges => {
                lines.push(format!("  no changes in {}", repo.root));
            }
            RepoSnapshotOutcome::Concurrent => {
                lines.push(format!(
                    "  concurrent: {} (head moved; nothing was published)",
                    repo.root
                ));
            }
            RepoSnapshotOutcome::Failed(reason) => {
                lines.push(format!("  failed: {}: {reason}", repo.root));
            }
        }
    }
}

pub(crate) fn render_notes(lines: &mut Vec<String>, report: &SnapshotReport) {
    for gate in &report.gates {
        lines.push(format!(
            "  warning: published despite a failed gate: {gate}"
        ));
    }
    for note in &report.notes {
        lines.push(format!("  note: {note}"));
    }
    for repo in &report.repos {
        for note in &repo.notes {
            lines.push(format!("  note: {}: {note}", repo.root));
        }
    }
}

/// The commands that review one repository's published work.
pub(crate) fn render_footer(lines: &mut Vec<String>, label: &str, report: &SnapshotReport) {
    let published: Vec<&RepoSnapshot> = report
        .repos
        .iter()
        .filter(|repo| matches!(repo.outcome, RepoSnapshotOutcome::Published(_)))
        .collect();
    if published.is_empty() {
        return;
    }
    lines.push("review:".to_owned());
    for repo in published {
        let root = shell_quote(&repo.root);
        lines.push(format!(
            "  git -C {root} diff refs/ext4kit/{label}/base refs/ext4kit/{label}/head"
        ));
        if let RepoSnapshotOutcome::Published(sha) = &repo.outcome {
            lines.push(format!("  git -C {root} cherry-pick {sha}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext4kit::RepoSnapshotFailure;

    fn report(repos: Vec<(&str, RepoSnapshotOutcome)>) -> SnapshotReport {
        SnapshotReport {
            label: "demo-3f9a1c".to_owned(),
            repos: repos
                .into_iter()
                .map(|(root, outcome)| RepoSnapshot {
                    root: root.to_owned(),
                    outcome,
                    notes: Vec::new(),
                })
                .collect(),
            notes: Vec::new(),
            gates: Vec::new(),
        }
    }

    #[test]
    fn a_commit_published_in_an_earlier_attempt_survives_the_merge() {
        let first = report(vec![
            ("/a", RepoSnapshotOutcome::Published("aaa".to_owned())),
            ("/b", RepoSnapshotOutcome::Concurrent),
        ]);
        let second = report(vec![
            ("/a", RepoSnapshotOutcome::NoChanges),
            ("/b", RepoSnapshotOutcome::Published("bbb".to_owned())),
        ]);

        let merged = merge_reports(Some(first), Some(second)).unwrap();
        assert_eq!(
            merged.repos[0].outcome,
            RepoSnapshotOutcome::Published("aaa".to_owned())
        );
        assert_eq!(
            merged.repos[1].outcome,
            RepoSnapshotOutcome::Published("bbb".to_owned())
        );
    }

    #[test]
    fn a_later_published_commit_wins_over_an_earlier_one() {
        let first = report(vec![(
            "/a",
            RepoSnapshotOutcome::Published("aaa".to_owned()),
        )]);
        let second = report(vec![(
            "/a",
            RepoSnapshotOutcome::Published("bbb".to_owned()),
        )]);

        let merged = merge_reports(Some(first), Some(second)).unwrap();
        assert_eq!(
            merged.repos[0].outcome,
            RepoSnapshotOutcome::Published("bbb".to_owned())
        );
    }

    #[test]
    fn a_failed_retry_without_a_report_keeps_the_earlier_one() {
        let first = report(vec![(
            "/a",
            RepoSnapshotOutcome::Published("aaa".to_owned()),
        )]);

        let merged = merge_reports(Some(first), None).unwrap();
        assert_eq!(
            merged.repos[0].outcome,
            RepoSnapshotOutcome::Published("aaa".to_owned())
        );
    }

    fn failed(kind: SnapshotFailureKind, reason: &str) -> RepoSnapshotOutcome {
        RepoSnapshotOutcome::Failed(RepoSnapshotFailure {
            reason: reason.to_owned(),
            kind,
        })
    }

    #[test]
    fn a_non_retryable_repository_failure_outranks_retryable_ones() {
        let mixed = report(vec![
            ("/a", RepoSnapshotOutcome::Concurrent),
            ("/b", failed(SnapshotFailureKind::FreezeLost, "freeze lost")),
            (
                "/c",
                failed(SnapshotFailureKind::BudgetExceeded, "over budget"),
            ),
            ("/d", RepoSnapshotOutcome::NoChanges),
        ]);
        let failure = report_failure(&mixed).unwrap();
        assert_eq!(failure.kind, SnapshotFailureKind::BudgetExceeded);
        for part in ["/a: its head moved", "/b: freeze lost", "/c: over budget"] {
            assert!(failure.message.contains(part), "{}", failure.message);
        }
        assert!(!failure.message.contains("/d"), "{}", failure.message);
    }

    #[test]
    fn retryable_repository_failures_stay_retryable() {
        let retryable = report(vec![
            ("/a", RepoSnapshotOutcome::Concurrent),
            ("/b", failed(SnapshotFailureKind::FreezeLost, "freeze lost")),
        ]);
        let failure = report_failure(&retryable).unwrap();
        assert!(failure.kind.retryable());
        assert!(
            failure.message.contains("/b: freeze lost"),
            "{}",
            failure.message
        );

        let clean = report(vec![(
            "/a",
            RepoSnapshotOutcome::Published("aaa".to_owned()),
        )]);
        assert_eq!(report_failure(&clean), None);
    }

    #[test]
    fn a_retryable_failure_is_not_retried_without_a_confirmed_thaw() {
        let failure = SnapshotFailure::new(SnapshotFailureKind::FreezeLost, "the freeze was lost");
        let guarded = guard_retry(failure, false, "the guest did not confirm the thaw");
        assert!(!guarded.kind.retryable());
        assert!(
            guarded.message.contains("did not confirm the thaw"),
            "{}",
            guarded.message
        );

        let failure = SnapshotFailure::new(SnapshotFailureKind::FreezeLost, "the freeze was lost");
        assert!(
            guard_retry(failure, true, "the guest did not confirm the thaw")
                .kind
                .retryable()
        );
    }
}
