//! `sluice rm`: remove a stopped sandbox, taking a final snapshot, deleting
//! the state directory, and reporting the refs that survive.
//!
//! The final snapshot runs in the CLI, not in the supervisor: the VM is
//! already stopped, so there is no guest to freeze and `before_publish`
//! always allows publication. It is the one snapshot that does not follow
//! the freeze loop in `supervisor/snapshot.rs`; like every other snapshot,
//! it scans what it published for the values sluice injected.
//!
//! A report in which a repository refused publication or lost its
//! compare-and-swap is a failed final snapshot: `rm` refuses to delete
//! unless `--discard-unsnapshotted` is passed, but whatever did publish is
//! still rendered and scanned.
//!
//! If the image still holds unreplayed journal transactions (a crash, a
//! killed VMM), the snapshot refuses it. `sluice rm` then boots the guest
//! once in recovery mode (`sluice.mode=recover`) so the kernel replays the
//! journal on mount and sluice-guest unmounts and powers off, and retries
//! the snapshot. If it still cannot publish, the sandbox is kept unless
//! `--discard-unsnapshotted` is passed.

use anyhow::{Result, anyhow, bail};
use sluice_proto::VmState;
use std::collections::BTreeSet;
use std::fmt;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::context::Context;
use crate::ext4kit::{
    DEFAULT_MAX_BLOB_BYTES, RepoSnapshotOutcome, SnapshotFailure, SnapshotFailureKind,
    SnapshotReport, SnapshotSpec,
};
use crate::repo;
use crate::secret_scan;
use crate::secrets::sandbox_prefix;
use crate::state::Sandbox;
use crate::supervisor::guest::stored_secret_values;
use crate::supervisor::snapshot::{
    render_footer, render_notes, render_repos, report_failure, scan_published,
};

/// What `rm` removed and which refs still need manual cleanup.
#[derive(Debug)]
pub struct RemoveReport {
    name: String,
    /// The final snapshot's output (or the warning when it was discarded).
    final_snapshot: Vec<String>,
    /// One entry per repository, so a repository mapped by two folders is
    /// reported once.
    refs_by_repo: Vec<(String, Vec<(String, String)>)>,
}

impl fmt::Display for RemoveReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.final_snapshot {
            writeln!(f, "{line}")?;
        }
        let mut lines = vec![format!("removed sandbox '{}'", self.name)];
        if self.refs_by_repo.is_empty() {
            lines.push("no ext4kit refs remain.".to_owned());
        } else {
            lines.push("unapplied work remains at:".to_owned());
            for (repository, refs) in &self.refs_by_repo {
                for (refname, object) in refs {
                    lines.push(format!("  {refname} ({object}) in {repository}"));
                }
            }
            lines.push("delete with:".to_owned());
            for (repository, refs) in &self.refs_by_repo {
                for (refname, _) in refs {
                    lines.push(format!(
                        "  git -C {} update-ref -d {refname}",
                        shell_quote(repository)
                    ));
                }
            }
        }
        f.write_str(&lines.join("\n"))
    }
}

/// Removes one sandbox and renders what remains in the repositories.
pub fn run(ctx: &Context, name: &str, discard_unsnapshotted: bool) -> Result<RemoveReport> {
    let sandbox = ctx.store.load(name)?;
    // `load` checked that `sandbox.toml` describes exactly `name`. Using
    // the loaded name keeps every derived path on the canonical value.
    let name = sandbox.name.as_str();

    let probe = ctx.supervisor.probe(&sandbox);
    // Match every state explicitly: a new non-terminal variant in
    // `VmState` must force a decision here instead of silently falling
    // through to deleting the disks.
    match probe.vm {
        VmState::Stopped | VmState::Crashed => {}
        VmState::Starting | VmState::Running => bail!(
            "sandbox '{name}' is {}; run `sluice stop {name}` first",
            probe.vm
        ),
        VmState::Unknown => bail!(
            "a supervisor may still be running for '{name}' ({} exists); \
             run `sluice stop {name}` first",
            ctx.home.supervisor_pid(name).display()
        ),
    }
    // The state probe cannot see an orphaned VMM whose supervisor was
    // hard-killed (the Job Object is not wired yet); the VMM's own lock
    // still records that it has the disks open.
    ensure_no_vmm(ctx, name)?;

    // `symlink_metadata` also reports a broken symlink or an unreadable
    // entry that `exists()` would call absent.
    let tracked = fs::symlink_metadata(ctx.home.work_sidecar(name)).is_ok();
    let final_snapshot = if tracked {
        take_final_snapshot(ctx, &sandbox, discard_unsnapshotted)?
    } else {
        Vec::new()
    };

    // Read the refs before deleting the state directory. Several folders
    // may map subdirectories of one repository, so each is read once.
    let mut seen = BTreeSet::new();
    let mut refs_by_repo: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for folder in &sandbox.folders {
        if !seen.insert(folder.repo.as_str()) {
            continue;
        }
        match repo::refs_for_label(Path::new(&folder.repo), &sandbox.label) {
            Ok(refs) if !refs.is_empty() => refs_by_repo.push((folder.repo.clone(), refs)),
            Ok(_) => {}
            Err(error) => eprintln!("warning: cannot read refs in {}: {error}", folder.repo),
        }
    }

    // `sandbox.toml` is the sandbox's existence marker, so it is deleted
    // last: any failure before this point leaves a sandbox `rm` can retry.
    // The secrets go first because, once the state directory is gone,
    // nothing can name them again. A cleanup failure still carries the
    // final snapshot's output, so a commit it published (and any secret it
    // found) is not hidden by the error.
    ctx.secrets
        .remove_prefix(&sandbox_prefix(name))
        .map_err(|error| {
            cleanup_error(
                "cannot remove the sandbox's secrets",
                &error,
                &final_snapshot,
            )
        })?;
    // The sidecar lives inside the sandbox directory, so `delete` removes
    // it. Deleting it separately would destroy the tracking metadata while
    // a failed `delete` left `sandbox.toml` in place.
    ctx.store.delete(name).map_err(|error| {
        cleanup_error(
            "cannot delete the sandbox directory",
            &error,
            &final_snapshot,
        )
    })?;

    Ok(RemoveReport {
        name: name.to_owned(),
        final_snapshot,
        refs_by_repo,
    })
}

/// Refuses to touch the disks while a VMM still has them open.
///
/// The supervisor's state probe normally covers this, but a hard-killed
/// supervisor can orphan its VMM child (the Job Object is not wired yet),
/// and then the sandbox reads as stopped. Probing the VMM's exclusive
/// lock closes that gap for both the final snapshot and the deletion; the
/// lock is released as soon as the VMM process exits.
fn ensure_no_vmm(ctx: &Context, name: &str) -> Result<()> {
    let path = ctx.home.vmm_lock(name);
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
    {
        Ok(file) => file,
        // No VMM has ever been booted for this sandbox.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => bail!("cannot open {}: {error}", path.display()),
    };
    match file.try_lock() {
        // Dropping `file` releases the probe's own lock.
        Ok(()) => Ok(()),
        Err(std::fs::TryLockError::WouldBlock) => bail!(
            "a VMM still has sandbox '{name}' open ({}); stop it before removing the sandbox",
            path.display()
        ),
        Err(std::fs::TryLockError::Error(error)) => {
            bail!("cannot lock {}: {error}", path.display())
        }
    }
}

/// One final-snapshot attempt: what the repositories did, what the scan
/// found, and whether any repository refused or lost its compare-and-swap.
struct FinalSnapshot {
    report: SnapshotReport,
    scan: secret_scan::Report,
    /// Values that could not be collected for the scan, by label.
    warnings: Vec<String>,
    failure: Option<SnapshotFailure>,
}

/// Publishes the stopped image's work one last time, or explains why it
/// could not, and renders the result.
///
/// An image a crash left unclean refuses the first snapshot. `rm` boots it
/// once in recovery mode (the kernel replays the journal on mount) and
/// retries. Only an unclean image is booted: a UUID mismatch or a reader
/// error is surfaced as-is.
fn take_final_snapshot(
    ctx: &Context,
    sandbox: &Sandbox,
    discard_unsnapshotted: bool,
) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    let mut result = final_snapshot(ctx, sandbox);
    // A user who asked to discard unsnapshotted work does not want guest
    // code booted: skipping the recovery boot is both faster (a wedged
    // guest would otherwise cost another timeout) and what the flag means.
    if !discard_unsnapshotted
        && let Err(failure) = &result
        && needs_recovery(failure)
    {
        notes.push(format!(
            "the final snapshot found an unclean image ({}); booting it once so the kernel replays its journal",
            failure.message
        ));
        result = match ctx.recovery.boot(&ctx.home, sandbox) {
            Ok(()) => {
                let retry = final_snapshot(ctx, sandbox);
                if retry.is_err() {
                    // The boot itself can exit 0 while the guest failed to
                    // mount or unmount /work; the kernel's reason is only
                    // in its console log.
                    notes.push(format!(
                        "the recovery boot exited cleanly; its output is in {}",
                        ctx.home.recovery_log(&sandbox.name).display()
                    ));
                }
                retry
            }
            Err(error) => Err(SnapshotFailure::new(
                SnapshotFailureKind::Other,
                format!("{error:#}"),
            )),
        };
    }

    match result {
        Ok(mut run) => match run.failure.take() {
            None => {
                let mut lines = notes;
                lines.extend(render_final_snapshot(sandbox, &run, true));
                Ok(lines)
            }
            Some(failure) => {
                finish_failed(sandbox, discard_unsnapshotted, &failure, Some(&run), &notes)
            }
        },
        Err(failure) => finish_failed(sandbox, discard_unsnapshotted, &failure, None, &notes),
    }
}

/// Refuses removal unless `--discard-unsnapshotted` is set. A partial
/// report is still rendered: the repositories that did publish must be
/// reviewed, and any secret they carry must be reported.
fn finish_failed(
    sandbox: &Sandbox,
    discard_unsnapshotted: bool,
    failure: &SnapshotFailure,
    run: Option<&FinalSnapshot>,
    notes: &[String],
) -> Result<Vec<String>> {
    if !discard_unsnapshotted {
        // Notes come first, as in the success and discard paths: what was
        // attempted should be explained before the refusal itself.
        let mut message = String::new();
        for note in notes {
            let _ = writeln!(message, "{note}");
        }
        let _ = writeln!(
            message,
            "the final snapshot of '{}' failed: {}",
            sandbox.label, failure.message
        );
        let _ = writeln!(
            message,
            "the sandbox was not removed; pass --discard-unsnapshotted to delete the tracked work anyway"
        );
        if let Some(run) = run {
            let _ = writeln!(
                message,
                "{}",
                render_final_snapshot(sandbox, run, false).join("\n")
            );
        }
        bail!("{}", message.trim_end());
    }
    let mut lines = notes.to_vec();
    lines.push(format!(
        "warning: the final snapshot of '{}' failed: {}; deleting anyway (--discard-unsnapshotted)",
        sandbox.label, failure.message
    ));
    if let Some(run) = run {
        lines.extend(render_final_snapshot(sandbox, run, false));
    }
    Ok(lines)
}

/// Renders a final snapshot, successful or partial. `completed` is false
/// when at least one repository refused publication.
fn render_final_snapshot(sandbox: &Sandbox, run: &FinalSnapshot, completed: bool) -> Vec<String> {
    let mut lines = vec![if completed {
        format!("final snapshot of '{}' completed", sandbox.label)
    } else {
        format!(
            "warning: the final snapshot of '{}' did not publish every repository",
            sandbox.label
        )
    }];
    render_repos(&mut lines, &run.report);
    render_notes(&mut lines, &run.report);
    render_footer(&mut lines, &sandbox.label, &run.report);
    lines.extend(run.scan.render());
    for warning in &run.warnings {
        lines.push(format!("warning: {warning}"));
    }
    lines
}

/// Whether the stopped image needs a recovery boot before it can be
/// snapshotted: the journal holds uncheckpointed transactions
/// (`JournalNotEmpty`) or the superblock still says it is mounted
/// (`FreezeLost`), which on a stopped image is the crash marker.
fn needs_recovery(failure: &SnapshotFailure) -> bool {
    matches!(
        failure.kind,
        SnapshotFailureKind::JournalNotEmpty | SnapshotFailureKind::FreezeLost
    )
}

/// Runs ext4kit once against the stopped image. There is no guest, so the
/// freeze guard always allows publication; the journal and UUID gates
/// still apply.
///
/// The scan values are read only once something actually published: a
/// failed or empty run must not touch the keyring or a credential file,
/// and a missing value is not reported as unscanned when there was no
/// blob to scan.
fn final_snapshot(ctx: &Context, sandbox: &Sandbox) -> Result<FinalSnapshot, SnapshotFailure> {
    let report = ctx.snapshotter.snapshot(SnapshotSpec {
        image: ctx.home.work_image(&sandbox.name),
        allow_unstable: false,
        ignore_uuid: false,
        max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
        max_total_bytes: None,
        crash_recovery_ok: false,
        before_publish: Box::new(|| true),
    })?;
    let published = report
        .repos
        .iter()
        .any(|repo| matches!(repo.outcome, RepoSnapshotOutcome::Published(_)));
    let (scan, warnings) = if published {
        let (secrets, warnings) = stored_secret_values(sandbox, ctx.secrets.as_ref());
        (scan_published(Some(&report), &secrets), warnings)
    } else {
        (secret_scan::Report::default(), Vec::new())
    };
    let failure = report_failure(&report);
    Ok(FinalSnapshot {
        report,
        scan,
        warnings,
        failure,
    })
}

/// Adds the final snapshot's already-produced output to a cleanup error.
/// Without it, a published commit and its secret-scan warnings would be
/// lost just because deleting the sandbox failed afterwards.
fn cleanup_error(action: &str, error: &anyhow::Error, final_snapshot: &[String]) -> anyhow::Error {
    let mut message = format!("{action}: {error:#}");
    if !final_snapshot.is_empty() {
        message.push_str("\nthe final snapshot already reported:");
        for line in final_snapshot {
            message.push('\n');
            message.push_str(line);
        }
    }
    anyhow!(message)
}

/// Quotes `value` for a POSIX shell only when it contains characters the
/// shell would interpret, so the printed `git -C ...` hints paste cleanly.
fn shell_quote(value: &str) -> String {
    let safe = !value.is_empty()
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '/' | '.' | '_' | '-' | ':' | '@' | '%' | '+' | '=' | ',')
        });
    if safe {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::tests::{commit_file, head_sha, set_ref};
    use crate::test_support::{fixture, fixture_with_sandbox, options_for, retry_until_ok};
    use crate::{
        commands::new,
        config::Config,
        context::Context,
        ext4kit::{
            FakeImagePuller, FakeSnapshotter, FakeWorkDiskBuilder, RepoSnapshot,
            RepoSnapshotOutcome, SnapshotFailureKind, fake_snapshot_report,
        },
        paths::SluiceHome,
        secrets::{InMemorySecretStore, SecretStore as _},
        state::SandboxStore,
        supervisor::FakeProbe,
        supervisor::vmm::FakeRecoveryBoot,
    };
    use std::sync::Arc;
    use tempfile::TempDir;

    #[test]
    fn an_untracked_sandbox_is_removed() {
        let fixture = fixture_with_sandbox("demo");
        let text = run(&fixture.ctx, "demo", false).unwrap().to_string();
        assert!(text.contains("removed sandbox 'demo'"), "{text}");
        assert!(text.contains("no ext4kit refs remain"), "{text}");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_vmm_that_still_holds_the_disks_blocks_removal() {
        let fixture = fixture_with_sandbox("demo");
        // The VMM side of the lock, as an orphaned `__vmm` would hold it.
        let path = fixture.home.vmm_lock("demo");
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        assert!(lock.try_lock().is_ok());

        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("a VMM still has sandbox"), "{error}");
        assert!(fixture.home.sandbox_exists("demo"));

        // Releasing the lock lets the removal proceed. A test running in
        // parallel may have forked with the lock's descriptor inherited,
        // which keeps it held until that child execs, so the release is
        // retried rather than assumed to be visible immediately (see
        // `retry_until_ok`).
        drop(lock);
        retry_until_ok("the removal after the lock is released", || {
            run(&fixture.ctx, "demo", false)
        });
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_final_snapshot_publishes_before_removal() {
        let fixture = fixture_with_sandbox("demo");
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();

        let text = run(&fixture.ctx, "demo", false).unwrap().to_string();
        assert!(text.contains("final snapshot of 'demo-"), "{text}");
        assert!(text.contains("published abc1234"), "{text}");
        assert!(text.contains("cherry-pick abc1234"), "{text}");
        assert!(text.contains("removed sandbox 'demo'"), "{text}");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    fn partial_report() -> SnapshotReport {
        let mut report = fake_snapshot_report();
        report.repos.push(RepoSnapshot {
            root: "/partial".to_owned(),
            outcome: RepoSnapshotOutcome::Failed(crate::ext4kit::RepoSnapshotFailure::new(
                "the blob budget was exceeded",
            )),
            notes: Vec::new(),
        });
        report
    }

    #[test]
    fn a_partial_snapshot_keeps_the_sandbox_without_discard() {
        let mut fixture = fixture_with_sandbox("demo");
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        fixture.ctx.snapshotter =
            Box::new(FakeSnapshotter::with_outcomes(vec![Ok(partial_report())]));

        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("the final snapshot of 'demo-"), "{error}");
        // The repository that did publish is still reported, and so is the
        // one that refused.
        assert!(error.contains("published abc1234"), "{error}");
        assert!(
            error.contains("/partial: the blob budget was exceeded"),
            "{error}"
        );
        assert!(error.contains("--discard-unsnapshotted"), "{error}");
        assert!(fixture.home.sandbox_exists("demo"));

        let text = run(&fixture.ctx, "demo", true).unwrap().to_string();
        assert!(text.contains("deleting anyway"), "{text}");
        assert!(text.contains("published abc1234"), "{text}");
        assert!(
            text.contains("/partial: the blob budget was exceeded"),
            "{text}"
        );
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_concurrent_repository_keeps_the_sandbox_without_discard() {
        let mut fixture = fixture_with_sandbox("demo");
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        let mut report = fake_snapshot_report();
        report.repos[0].outcome = RepoSnapshotOutcome::Concurrent;
        fixture.ctx.snapshotter = Box::new(FakeSnapshotter::with_outcomes(vec![Ok(report)]));

        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("head moved"), "{error}");
        assert!(error.contains("concurrent"), "{error}");
        assert!(fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_secret_in_the_final_snapshot_is_reported() {
        const VALUE: &str = "sk-ant-final-test-secret";
        let mut fixture = fixture();
        let mut options = options_for(&fixture.repo, "demo");
        options.env = vec![format!("SLUICE_TEST_KEY={VALUE}")];
        new::run(&fixture.ctx, &options).unwrap();
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();

        // The fake snapshotter publishes the repository at a real commit
        // that carries the injected value; the scan reads it through git.
        let base = head_sha(&fixture.repo);
        let head = commit_file(&fixture.repo, "notes.txt", format!("{VALUE}\n").as_bytes());
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/base", sandbox.label),
            &base,
        );
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/head", sandbox.label),
            &head,
        );
        let mut report = fake_snapshot_report();
        report.label = sandbox.label.clone();
        report.repos[0].root = fixture.repo.display().to_string();
        report.repos[0].outcome = RepoSnapshotOutcome::Published(head);
        fixture.ctx.snapshotter = Box::new(FakeSnapshotter::with_outcomes(vec![Ok(report)]));

        let text = run(&fixture.ctx, "demo", false).unwrap().to_string();
        assert!(
            text.contains("a secret was copied into the work disk"),
            "{text}"
        );
        assert!(text.contains("SLUICE_TEST_KEY"), "{text}");
        assert!(text.contains("notes.txt"), "{text}");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_missing_secret_warns_without_blocking_removal() {
        const VALUE: &str = "sk-ant-final-test-secret";
        let mut fixture = fixture();
        let mut options = options_for(&fixture.repo, "demo");
        options.env = vec![format!("SLUICE_TEST_KEY={VALUE}")];
        new::run(&fixture.ctx, &options).unwrap();
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        // The value is gone from the store, as after a rotated or cleared
        // keyring entry.
        fixture
            .secrets
            .remove(&sandbox.secrets.env[0].store_key)
            .unwrap();

        let base = head_sha(&fixture.repo);
        let head = commit_file(&fixture.repo, "notes.txt", b"harmless\n");
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/base", sandbox.label),
            &base,
        );
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/head", sandbox.label),
            &head,
        );
        let mut report = fake_snapshot_report();
        report.label = sandbox.label.clone();
        report.repos[0].root = fixture.repo.display().to_string();
        report.repos[0].outcome = RepoSnapshotOutcome::Published(head);
        fixture.ctx.snapshotter = Box::new(FakeSnapshotter::with_outcomes(vec![Ok(report)]));

        let text = run(&fixture.ctx, "demo", false).unwrap().to_string();
        assert!(
            text.contains("SLUICE_TEST_KEY is missing from the secret store"),
            "{text}"
        );
        assert!(text.contains("removed sandbox 'demo'"), "{text}");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn tracked_work_is_kept_when_the_final_snapshot_fails() {
        let mut fixture = fixture_with_sandbox("demo");
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        fixture.ctx.snapshotter = Box::new(FakeSnapshotter::failing(SnapshotFailureKind::Unstable));
        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("the final snapshot of 'demo-"), "{error}");
        assert!(error.contains("canned failure"), "{error}");
        assert!(error.contains("--discard-unsnapshotted"), "{error}");
        assert!(fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn discarding_prints_every_surviving_ref_and_command() {
        let mut fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        // The image still holds unreplayed transactions: the final
        // snapshot cannot publish, and the flag says to delete anyway.
        fixture.ctx.snapshotter = Box::new(FakeSnapshotter::failing(
            SnapshotFailureKind::JournalNotEmpty,
        ));
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/base", sandbox.label),
            &head_sha(&fixture.repo),
        );
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/head", sandbox.label),
            &head_sha(&fixture.repo),
        );

        let text = run(&fixture.ctx, "demo", true).unwrap().to_string();
        assert!(
            text.contains(&format!("refs/ext4kit/{}/base", sandbox.label)),
            "{text}"
        );
        assert!(
            text.contains(&format!("refs/ext4kit/{}/head", sandbox.label)),
            "{text}"
        );
        assert!(text.contains("git -C "), "{text}");
        assert!(text.contains("update-ref -d"), "{text}");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn an_unclean_image_is_recovered_and_snapshotted() {
        let mut fixture = fixture_with_sandbox("demo");
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        let recovery = Arc::new(FakeRecoveryBoot::new());
        fixture.ctx.recovery = Box::new(recovery.clone());
        let snapshotter = Arc::new(FakeSnapshotter::with_outcomes(vec![
            Err(SnapshotFailure::new(
                SnapshotFailureKind::JournalNotEmpty,
                "the journal is not empty",
            )),
            Ok(fake_snapshot_report()),
        ]));
        fixture.ctx.snapshotter = Box::new(snapshotter.clone());

        let text = run(&fixture.ctx, "demo", false).unwrap().to_string();
        assert_eq!(recovery.calls(), 1);
        assert_eq!(snapshotter.calls().len(), 2);
        assert!(text.contains("replays its journal"), "{text}");
        assert!(text.contains("published abc1234"), "{text}");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_failed_recovery_boot_keeps_the_sandbox() {
        let mut fixture = fixture_with_sandbox("demo");
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        fixture.ctx.recovery = Box::new(FakeRecoveryBoot::failing("no hypervisor"));
        fixture.ctx.snapshotter = Box::new(FakeSnapshotter::failing(
            SnapshotFailureKind::JournalNotEmpty,
        ));

        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        // The recovery error is not prefixed a second time.
        assert!(error.contains("no hypervisor"), "{error}");
        assert!(error.contains("--discard-unsnapshotted"), "{error}");
        // What was attempted is explained before the refusal.
        let note = error
            .find("found an unclean image")
            .expect("the note is missing");
        let refusal = error
            .find("the sandbox was not removed")
            .expect("the refusal is missing");
        assert!(note < refusal, "{error}");
        assert!(fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn discarding_an_unclean_image_skips_the_recovery_boot() {
        let mut fixture = fixture_with_sandbox("demo");
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        let recovery = Arc::new(FakeRecoveryBoot::new());
        fixture.ctx.recovery = Box::new(recovery.clone());
        let snapshotter = Arc::new(FakeSnapshotter::failing(
            SnapshotFailureKind::JournalNotEmpty,
        ));
        fixture.ctx.snapshotter = Box::new(snapshotter.clone());

        let text = run(&fixture.ctx, "demo", true).unwrap().to_string();
        assert_eq!(recovery.calls(), 0);
        assert_eq!(snapshotter.calls().len(), 1);
        assert!(text.contains("deleting anyway"), "{text}");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_successful_recovery_with_a_failing_retry_points_at_the_log() {
        let mut fixture = fixture_with_sandbox("demo");
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        let recovery = Arc::new(FakeRecoveryBoot::new());
        fixture.ctx.recovery = Box::new(recovery.clone());
        let snapshotter = Arc::new(FakeSnapshotter::with_outcomes(vec![
            Err(SnapshotFailure::new(
                SnapshotFailureKind::JournalNotEmpty,
                "the journal is not empty",
            )),
            Err(SnapshotFailure::new(
                SnapshotFailureKind::Reader,
                "still unreadable",
            )),
        ]));
        fixture.ctx.snapshotter = Box::new(snapshotter.clone());

        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert_eq!(recovery.calls(), 1);
        assert_eq!(snapshotter.calls().len(), 2);
        assert!(error.contains("still unreadable"), "{error}");
        // A clean recovery exit can still leave the image unreadable; the
        // kernel's reason is only in recovery.log.
        assert!(
            error.contains("the recovery boot exited cleanly"),
            "{error}"
        );
        assert!(error.contains("recovery.log"), "{error}");
        assert!(fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn only_unclean_images_need_a_recovery_boot() {
        for kind in [
            SnapshotFailureKind::JournalNotEmpty,
            SnapshotFailureKind::FreezeLost,
        ] {
            assert!(needs_recovery(&SnapshotFailure::new(kind, "x")), "{kind:?}");
        }
        for kind in [
            SnapshotFailureKind::Unstable,
            SnapshotFailureKind::Concurrent,
            SnapshotFailureKind::UuidMismatch,
            SnapshotFailureKind::BudgetExceeded,
            SnapshotFailureKind::Reader,
            SnapshotFailureKind::Other,
        ] {
            assert!(
                !needs_recovery(&SnapshotFailure::new(kind, "x")),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn a_uuid_mismatch_is_not_booted_away() {
        let mut fixture = fixture_with_sandbox("demo");
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        let recovery = Arc::new(FakeRecoveryBoot::new());
        fixture.ctx.recovery = Box::new(recovery.clone());
        fixture.ctx.snapshotter =
            Box::new(FakeSnapshotter::failing(SnapshotFailureKind::UuidMismatch));

        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("canned failure"), "{error}");
        assert_eq!(recovery.calls(), 0);
        assert!(fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_running_sandbox_is_not_removed() {
        let mut fixture = fixture_with_sandbox("demo");
        fixture.ctx.supervisor = Box::new(FakeProbe::running());
        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("sluice stop demo"), "{error}");
        assert!(fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_starting_sandbox_is_not_removed() {
        let mut fixture = fixture_with_sandbox("demo");
        fixture.ctx.supervisor = Box::new(FakeProbe::with_vm(VmState::Starting));
        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("is starting"), "{error}");
        assert!(error.contains("sluice stop demo"), "{error}");
        assert!(fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn an_unknown_supervisor_is_not_overwritten() {
        let mut fixture = fixture_with_sandbox("demo");
        fixture.ctx.supervisor = Box::new(FakeProbe::with_vm(VmState::Unknown));
        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("supervisor may still be running"), "{error}");
        assert!(error.contains("sluice stop demo"), "{error}");
        assert!(fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn folders_sharing_a_repository_report_each_ref_once() {
        let fixture = fixture();
        fs::create_dir_all(fixture.repo.join("sub")).unwrap();
        let mut options = options_for(&fixture.repo, "demo");
        options.folders = vec![
            format!("{}:/work/a", fixture.repo.display()),
            format!("{}:/work/b", fixture.repo.join("sub").display()),
        ];
        new::run(&fixture.ctx, &options).unwrap();

        let sandbox = fixture.ctx.store.load("demo").unwrap();
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/head", sandbox.label),
            &head_sha(&fixture.repo),
        );

        let text = run(&fixture.ctx, "demo", false).unwrap().to_string();
        let command = format!("update-ref -d refs/ext4kit/{}/head", sandbox.label);
        assert_eq!(text.matches(&command).count(), 1, "{text}");
        let listing = format!("refs/ext4kit/{}/head (", sandbox.label);
        assert_eq!(text.matches(&listing).count(), 1, "{text}");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_repository_that_vanished_does_not_block_removal() {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/head", sandbox.label),
            &head_sha(&fixture.repo),
        );
        fs::remove_dir_all(&fixture.repo).unwrap();

        let text = run(&fixture.ctx, "demo", false).unwrap().to_string();
        assert!(!text.contains("refs/ext4kit"), "{text}");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn deletion_commands_quote_paths_with_shell_metacharacters() {
        assert_eq!(shell_quote("/tmp/src"), "/tmp/src");
        assert_eq!(shell_quote("/tmp/my app"), "'/tmp/my app'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn removal_clears_the_sandbox_secrets() {
        let temp = TempDir::new().unwrap();
        let home = SluiceHome::new(temp.path().join("state"));
        home.ensure_layout().unwrap();
        let repo = crate::repo::tests::init_repo(&temp.path().join("repo"));
        let cache = home.images_dir().join("test-1.img");
        fs::write(&cache, b"root").unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        let ctx = Context {
            home: home.clone(),
            config: Config::parse(crate::test_support::TEST_CONFIG).unwrap(),
            store: SandboxStore::new(home.clone()),
            ext4kit: Box::new(FakeWorkDiskBuilder::new()),
            images: Box::new(FakeImagePuller::new()),
            secrets: Box::new(secrets.clone()),
            supervisor: Box::new(FakeProbe::stopped()),
            snapshotter: Box::new(FakeSnapshotter::new()),
            recovery: Box::new(FakeRecoveryBoot::new()),
        };
        let mut options = options_for(&repo, "demo");
        options.env = vec!["SLUICE_TEST_KEY=secret".to_owned()];
        new::run(&ctx, &options).unwrap();
        assert!(!secrets.is_empty());
        run(&ctx, "demo", false).unwrap();
        assert!(secrets.is_empty());
    }

    /// Stores and reads normally but fails every `remove_prefix`, as a
    /// locked or unavailable secret backend would.
    struct FailingRemovePrefix {
        inner: Arc<InMemorySecretStore>,
    }

    impl crate::secrets::SecretStore for FailingRemovePrefix {
        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            self.inner.put(key, value)
        }

        fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
            self.inner.get(key)
        }

        fn remove(&self, key: &str) -> Result<()> {
            self.inner.remove(key)
        }

        fn remove_prefix(&self, _prefix: &str) -> Result<()> {
            bail!("secret backend unavailable")
        }
    }

    #[test]
    fn a_secret_failure_leaves_the_sandbox_removable() {
        let temp = TempDir::new().unwrap();
        let home = SluiceHome::new(temp.path().join("state"));
        home.ensure_layout().unwrap();
        let repo = crate::repo::tests::init_repo(&temp.path().join("repo"));
        let cache = home.images_dir().join("test-1.img");
        fs::write(&cache, b"root").unwrap();
        let inner = Arc::new(InMemorySecretStore::new());
        let ctx = Context {
            home: home.clone(),
            config: Config::parse(crate::test_support::TEST_CONFIG).unwrap(),
            store: SandboxStore::new(home.clone()),
            ext4kit: Box::new(FakeWorkDiskBuilder::new()),
            images: Box::new(FakeImagePuller::new()),
            secrets: Box::new(FailingRemovePrefix {
                inner: inner.clone(),
            }),
            supervisor: Box::new(FakeProbe::stopped()),
            snapshotter: Box::new(FakeSnapshotter::new()),
            recovery: Box::new(FakeRecoveryBoot::new()),
        };
        let mut options = options_for(&repo, "demo");
        options.env = vec!["SLUICE_TEST_KEY=secret".to_owned()];
        new::run(&ctx, &options).unwrap();
        fs::write(home.work_sidecar("demo"), b"sidecar").unwrap();

        let error = run(&ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("secret backend unavailable"), "{error}");
        assert!(
            error.contains("cannot remove the sandbox's secrets"),
            "{error}"
        );
        // The published final snapshot and its output survive the cleanup
        // failure, so the user still sees the commit that needs review.
        assert!(
            error.contains("the final snapshot already reported:"),
            "{error}"
        );
        assert!(error.contains("published abc1234"), "{error}");
        assert!(home.sandbox_exists("demo"));
        assert!(!inner.is_empty());
    }
}
