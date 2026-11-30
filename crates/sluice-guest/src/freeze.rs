//! Freeze leases: the guest half of D9.
//!
//! The supervisor sends `Freeze { lease, deadline_ms }`; the guest freezes
//! `/work` with FIFREEZE and starts a watchdog. If the host does not thaw
//! before the deadline, the watchdog thaws by itself, so a host crash or a
//! stalled supervisor cannot hang every writer on `/work`.
//!
//! The bookkeeping is pure and testable with explicit `Instant`s; the
//! ioctl wrapper is the only Linux-specific part.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sluice_proto::Message;

/// What can freeze and thaw the work filesystem.
pub trait WorkFreezer: Send + Sync {
    fn freeze(&self) -> std::io::Result<()>;
    fn thaw(&self) -> std::io::Result<()>;
}

/// Why a freeze request was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AlreadyFrozen(pub u64);

/// The result of a thaw request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThawOutcome {
    /// This lease was active; the caller must run FITHAW.
    Thawed,
    /// The watchdog already thawed this lease; no ioctl needed.
    AlreadyThawed,
    /// The lease is not the active one and was never seen.
    UnknownLease,
}

#[derive(Clone, Copy, Debug)]
struct Active {
    lease: u64,
    expires: Instant,
}

/// Tracks the active freeze lease. Only one freeze can be active: a second
/// FIFREEZE would fail with EBUSY, and a thaw for one lease must not
/// unfreeze another.
#[derive(Debug, Default)]
pub struct LeaseBook {
    active: Option<Active>,
    last: Option<u64>,
}

impl LeaseBook {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts a lease. Fails with the active lease when already frozen.
    pub fn begin(
        &mut self,
        lease: u64,
        deadline: Duration,
        now: Instant,
    ) -> Result<(), AlreadyFrozen> {
        if let Some(active) = self.active {
            return Err(AlreadyFrozen(active.lease));
        }
        self.active = Some(Active {
            lease,
            expires: now + deadline,
        });
        self.last = Some(lease);
        Ok(())
    }

    /// Forgets a lease after its ioctl failed, without touching `last`.
    pub fn cancel(&mut self, lease: u64) {
        if self.active.is_some_and(|active| active.lease == lease) {
            self.active = None;
        }
    }

    /// Ends a lease. A repeated end for the most recent lease reports
    /// `AlreadyThawed`, which the session answers with `Thawed` so a host
    /// thaw that raced the watchdog is idempotent.
    pub fn end(&mut self, lease: u64, _now: Instant) -> ThawOutcome {
        if let Some(active) = self.active {
            if active.lease == lease {
                self.active = None;
                return ThawOutcome::Thawed;
            }
            return ThawOutcome::UnknownLease;
        }
        if self.last == Some(lease) {
            ThawOutcome::AlreadyThawed
        } else {
            ThawOutcome::UnknownLease
        }
    }

    /// Takes and returns a lease whose deadline has passed.
    pub fn expired(&mut self, now: Instant) -> Option<u64> {
        let active = self.active?;
        if now < active.expires {
            return None;
        }
        self.active = None;
        self.last = Some(active.lease);
        Some(active.lease)
    }

    #[must_use]
    pub fn is_frozen(&self) -> bool {
        self.active.is_some()
    }

    #[must_use]
    pub fn active_lease(&self) -> Option<u64> {
        self.active.map(|active| active.lease)
    }
}

/// A callback that reports watchdog events to the host.
pub type Notify = Arc<dyn Fn(Message) + Send + Sync>;

/// Thaws `/work` when the active lease expires.
pub struct Watchdog {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Watchdog {
    /// Starts the polling thread. `interval` bounds how late the thaw can
    /// be; the guest deadline is set above the host timeout, so this path
    /// is for a stalled host, not the normal case.
    pub fn start(
        book: Arc<Mutex<LeaseBook>>,
        freezer: Arc<dyn WorkFreezer>,
        interval: Duration,
        notify: Notify,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                // The book lock is held across the FITHAW below. That
                // ordering is what keeps an expiring lease from thawing a
                // *new* lease: a freeze cannot begin between the transition
                // to "not frozen" and the ioctl that makes the filesystem
                // match it.
                let thawed = {
                    let mut book = book
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    book.expired(Instant::now())
                        .map(|lease| (lease, freezer.thaw()))
                };
                if let Some((lease, result)) = thawed {
                    notify(match result {
                        Ok(()) => Message::Thawed { lease },
                        Err(error) => Message::ThawFailed {
                            lease,
                            error: format!("watchdog thaw failed: {error}"),
                        },
                    });
                }
                thread::sleep(interval);
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }

    /// Stops the watchdog and waits for it, so no thaw races a shutdown.
    pub fn stop(mut self) {
        self.request_stop();
    }

    fn request_stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.request_stop();
    }
}

/// The real freezer on Linux.
#[cfg(target_os = "linux")]
pub struct LinuxFreezer {
    directory: std::fs::File,
}

#[cfg(target_os = "linux")]
impl LinuxFreezer {
    pub fn open(path: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        let directory = std::fs::File::open(path)?;
        Ok(Self { directory })
    }

    #[allow(unsafe_code)] // one ioctl(2), with its safety argument below
    fn ioctl(&self, request: libc::c_ulong) -> std::io::Result<()> {
        use std::os::fd::AsRawFd as _;
        // SAFETY: the fd is open for the lifetime of `self`; FIFREEZE and
        // FITHAW take no argument, so the null pointer is unused.
        let result = unsafe { libc::ioctl(self.directory.as_raw_fd(), request, 0) };
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

// _IOWR('X', 119, int) and _IOWR('X', 120, int), as in linux/fs.h.
#[cfg(target_os = "linux")]
const FIFREEZE: libc::c_ulong = 0xc004_5877;
#[cfg(target_os = "linux")]
const FITHAW: libc::c_ulong = 0xc004_5878;

#[cfg(target_os = "linux")]
impl WorkFreezer for LinuxFreezer {
    fn freeze(&self) -> std::io::Result<()> {
        self.ioctl(FIFREEZE)
    }

    fn thaw(&self) -> std::io::Result<()> {
        self.ioctl(FITHAW)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    #[test]
    fn only_one_lease_can_be_active() {
        let now = Instant::now();
        let mut book = LeaseBook::new();
        book.begin(1, Duration::from_secs(5), now).unwrap();
        assert_eq!(
            book.begin(2, Duration::from_secs(5), now),
            Err(AlreadyFrozen(1))
        );
        assert!(book.is_frozen());
        assert_eq!(book.active_lease(), Some(1));
    }

    #[test]
    fn end_semantics_cover_active_already_thawed_and_unknown() {
        let now = Instant::now();
        let mut book = LeaseBook::new();
        book.begin(7, Duration::from_secs(5), now).unwrap();
        assert_eq!(book.end(8, now), ThawOutcome::UnknownLease);
        assert_eq!(book.end(7, now), ThawOutcome::Thawed);
        assert!(!book.is_frozen());
        assert_eq!(book.end(7, now), ThawOutcome::AlreadyThawed);
        assert_eq!(book.end(6, now), ThawOutcome::UnknownLease);
    }

    #[test]
    fn expiry_is_exclusive_of_the_deadline() {
        let now = Instant::now();
        let mut book = LeaseBook::new();
        book.begin(3, Duration::from_millis(100), now).unwrap();
        assert_eq!(book.expired(now + Duration::from_millis(99)), None);
        assert_eq!(book.expired(now + Duration::from_millis(100)), Some(3));
        assert!(!book.is_frozen());
    }

    #[test]
    fn a_cancelled_lease_is_not_frozen() {
        let now = Instant::now();
        let mut book = LeaseBook::new();
        book.begin(9, Duration::from_secs(1), now).unwrap();
        book.cancel(9);
        assert!(!book.is_frozen());
        assert_eq!(book.expired(now + Duration::from_secs(2)), None);
    }

    struct FakeFreezer {
        thaws: AtomicUsize,
    }

    impl WorkFreezer for FakeFreezer {
        fn freeze(&self) -> std::io::Result<()> {
            Ok(())
        }

        fn thaw(&self) -> std::io::Result<()> {
            self.thaws.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn the_fake_freezer_implements_both_operations() {
        let freezer = FakeFreezer {
            thaws: AtomicUsize::new(0),
        };
        freezer.freeze().unwrap();
        freezer.thaw().unwrap();
        assert_eq!(freezer.thaws.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_watchdog_thaws_an_expired_lease_and_reports_it() {
        let book = Arc::new(Mutex::new(LeaseBook::new()));
        book.lock()
            .unwrap()
            .begin(11, Duration::from_millis(20), Instant::now())
            .unwrap();
        let freezer = Arc::new(FakeFreezer {
            thaws: AtomicUsize::new(0),
        });
        let (tx, rx) = mpsc::channel();
        let notify: Notify = Arc::new(move |message| {
            let _ = tx.send(message);
        });
        let watchdog = Watchdog::start(
            book.clone(),
            freezer.clone(),
            Duration::from_millis(5),
            notify,
        );
        let message = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(message, Message::Thawed { lease: 11 });
        assert!(!book.lock().unwrap().is_frozen());
        assert_eq!(freezer.thaws.load(Ordering::SeqCst), 1);
        watchdog.stop();
        // Stopping is idempotent through Drop as well.
    }
}
