//! `sluice sync`: an RPC to the sandbox's supervisor.
//!
//! The supervisor owns the whole flow: the pre-sync snapshot, the capture,
//! the bundle, the guest round-trip and the tracking rebase. The CLI only
//! checks what it can see locally (the sandbox exists, its VM is running,
//! it was not created with `--include-ignored`), resolves the TARGET and
//! `--ref` against the sandbox's mappings and the host repository, and
//! prints the report.

use anyhow::{Context as _, Result, bail};
use sluice_proto::VmState;

use crate::cli::SyncArgs;
use crate::context::Context;
use crate::state::Sandbox;
use crate::supervisor::client;
use crate::supervisor::sync::{RepoMapping, SkippedRepo, nothing_to_sync, select_repos};
use crate::util::work_target;

/// What one sync run covers, as sent to the supervisor.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Selection {
    /// The normalized guest directory of the one repository to sync, or
    /// `None` for every repository mapped at its root.
    pub target: Option<String>,
    /// The resolved commit to reset the guest to, instead of a
    /// working-tree capture.
    pub commit: Option<String>,
}

/// Turns TARGET and `--ref` into what the supervisor syncs. A target must
/// be a folder that maps its repository's root; `--ref` without a target
/// is accepted only when the sandbox maps a single repository, so a
/// repository mapped only by subfolders is never silently left out. A
/// sandbox with no repository mapped at its root is refused here, before
/// the pre-sync snapshot.
pub(crate) fn select(
    sandbox: &Sandbox,
    target: Option<&str>,
    rev: Option<&str>,
) -> Result<Selection> {
    let (repos, skipped) = select_repos(sandbox);
    let mapping = match target {
        Some(target) => Some(target_mapping(sandbox, &repos, target)?),
        None => default_mapping(sandbox, &repos, &skipped, rev)?,
    };
    let commit = match (rev, mapping) {
        (Some(rev), Some(mapping)) => Some(crate::repo::resolve_commit(
            std::path::Path::new(&mapping.root),
            rev,
        )?),
        _ => None,
    };
    Ok(Selection {
        target: mapping.map(|mapping| mapping.workdir.clone()),
        commit,
    })
}

/// The root mapping a TARGET names.
fn target_mapping<'a>(
    sandbox: &Sandbox,
    repos: &'a [RepoMapping],
    target: &str,
) -> Result<&'a RepoMapping> {
    // `app` and `/app` both mean `/work/app`, as in `--folder HOST:/app`.
    let rooted = if target.starts_with('/') {
        target.to_owned()
    } else {
        format!("/{target}")
    };
    let normalized = work_target(&rooted)?
        .with_context(|| format!("TARGET {target:?} names the whole work disk, not a folder"))?;
    let Some(folder) = sandbox
        .folders
        .iter()
        .find(|folder| folder.target == normalized)
    else {
        bail!(
            "no folder of sandbox '{}' is mapped at {normalized}; \
             `sluice inspect {}` lists the mappings",
            sandbox.name,
            sandbox.name
        );
    };
    if let Some(mapping) = repos.iter().find(|mapping| mapping.workdir == normalized) {
        return Ok(mapping);
    }
    match repos.iter().find(|mapping| mapping.root == folder.repo) {
        Some(root) => bail!(
            "{normalized} maps a subfolder of {}; sync that repository \
             through its root mapping: `sluice sync {} {}`",
            folder.repo,
            sandbox.name,
            root.workdir
        ),
        None => bail!(
            "{normalized} maps a subfolder of {}, which no folder maps at \
             its root; sync needs the repository root",
            folder.repo
        ),
    }
}

/// What a sync without TARGET covers: every root mapping (`None`), or with
/// `--ref` the sandbox's one repository.
fn default_mapping<'a>(
    sandbox: &Sandbox,
    repos: &'a [RepoMapping],
    skipped: &[SkippedRepo],
    rev: Option<&str>,
) -> Result<Option<&'a RepoMapping>> {
    if repos.is_empty() {
        bail!("{}", nothing_to_sync(&sandbox.name, skipped));
    }
    match (rev, repos) {
        (None, _) => Ok(None),
        (Some(_), [only]) if skipped.is_empty() => Ok(Some(only)),
        (Some(rev), _) => bail!(
            "sandbox '{}' maps several repositories; name the TARGET to sync to {rev:?}: {}",
            sandbox.name,
            repos
                .iter()
                .map(|mapping| mapping.workdir.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Sends the sync request and prints the supervisor's report.
pub fn run(ctx: &Context, args: &SyncArgs) -> Result<String> {
    let sandbox = ctx.store.load(&args.name)?;
    let probe = ctx.supervisor.probe(&sandbox);
    if probe.vm != VmState::Running {
        bail!(
            "sandbox '{}' is {}; run `sluice start {}` first",
            sandbox.name,
            probe.vm,
            sandbox.name
        );
    }
    // ext4kit refuses this too, but a clear message here saves the whole
    // snapshot-and-capture round-trip.
    if sandbox.include_ignored {
        bail!(
            "sandbox '{}' was created with --include-ignored: its baseline contains \
             files git ignores, which a working-tree capture can never reproduce; \
             re-create it without --include-ignored to use `sluice sync`",
            sandbox.name
        );
    }
    let selection = select(&sandbox, args.target.as_deref(), args.rev.as_deref())?;
    let reply = client::sync(
        &ctx.home.supervisor_socket(&sandbox.name),
        args.force,
        selection.target,
        selection.commit,
    )
    .with_context(|| {
        format!(
            "the supervisor for '{}' is not running; run `sluice start {}` first",
            sandbox.name, sandbox.name
        )
    })?;
    client::expect_ok(reply).map(|message| format!("{message}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::new;
    use crate::supervisor::FakeProbe;
    use crate::test_support::{fixture_with_sandbox, options_for};

    fn args(name: &str) -> SyncArgs {
        SyncArgs {
            name: name.to_owned(),
            target: None,
            rev: None,
            force: false,
        }
    }

    #[test]
    fn a_stopped_sandbox_names_the_start_command() {
        let fixture = fixture_with_sandbox("demo");
        let error = run(&fixture.ctx, &args("demo")).unwrap_err().to_string();
        assert!(error.contains("is stopped"), "{error}");
        assert!(error.contains("sluice start demo"), "{error}");
    }

    #[test]
    fn an_include_ignored_sandbox_is_refused() {
        let fixture = crate::test_support::fixture();
        let mut options = options_for(&fixture.repo, "demo");
        options.include_ignored = true;
        new::run(&fixture.ctx, &options).unwrap();
        let mut fixture = fixture;
        fixture.ctx.supervisor = Box::new(FakeProbe::running());

        let error = run(&fixture.ctx, &args("demo")).unwrap_err().to_string();
        assert!(error.contains("--include-ignored"), "{error}");
    }

    /// A sandbox mapping the fixture repository at `/work/src`, its `sub`
    /// folder at `/work/sub`, and a second repository at `/work/other`.
    fn multi_repo_sandbox() -> (crate::test_support::Fixture, Sandbox, String) {
        let fixture = crate::test_support::fixture();
        let sub = fixture.repo.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("a.txt"), b"a").unwrap();
        let other = crate::repo::tests::init_repo(&fixture.temp.path().join("other"));
        let mut options = options_for(&fixture.repo, "demo");
        options.folders.push(format!("{}:/work/sub", sub.display()));
        options
            .folders
            .push(format!("{}:/work/other", other.display()));
        new::run(&fixture.ctx, &options).unwrap();
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        let head = crate::repo::tests::head_sha(&other);
        (fixture, sandbox, head)
    }

    #[test]
    fn no_target_syncs_every_root_mapping() {
        let (_fixture, sandbox, _) = multi_repo_sandbox();
        let selection = select(&sandbox, None, None).unwrap();
        assert_eq!(
            selection,
            Selection {
                target: None,
                commit: None
            }
        );
    }

    #[test]
    fn a_target_is_accepted_with_or_without_the_mount_point() {
        let (_fixture, sandbox, head) = multi_repo_sandbox();
        for target in ["other", "/work/other"] {
            let selection = select(&sandbox, Some(target), Some("HEAD")).unwrap();
            assert_eq!(selection.target.as_deref(), Some("/work/other"));
            assert_eq!(selection.commit.as_deref(), Some(head.as_str()));
        }
        let selection = select(&sandbox, Some("src"), None).unwrap();
        assert_eq!(selection.target.as_deref(), Some("/work/src"));
        assert_eq!(selection.commit, None);
    }

    #[test]
    fn an_unknown_target_points_to_inspect() {
        let (_fixture, sandbox, _) = multi_repo_sandbox();
        let error = select(&sandbox, Some("nope"), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("/work/nope"), "{error}");
        assert!(error.contains("sluice inspect demo"), "{error}");
    }

    #[test]
    fn a_subfolder_target_names_the_root_mapping() {
        let (_fixture, sandbox, _) = multi_repo_sandbox();
        let error = select(&sandbox, Some("sub"), None).unwrap_err().to_string();
        assert!(error.contains("subfolder"), "{error}");
        assert!(error.contains("sluice sync demo /work/src"), "{error}");
    }

    #[test]
    fn a_ref_without_a_target_needs_a_single_repository() {
        let (_fixture, sandbox, _) = multi_repo_sandbox();
        let error = select(&sandbox, None, Some("HEAD"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("name the TARGET"), "{error}");
        assert!(error.contains("/work/src, /work/other"), "{error}");

        let fixture = fixture_with_sandbox("solo");
        let sandbox = fixture.ctx.store.load("solo").unwrap();
        let selection = select(&sandbox, None, Some("HEAD")).unwrap();
        assert_eq!(selection.target.as_deref(), Some("/work/src"));
        assert_eq!(
            selection.commit,
            Some(crate::repo::tests::head_sha(&fixture.repo))
        );
    }

    #[test]
    fn a_ref_without_a_target_is_refused_when_another_repository_is_only_subfolder_mapped() {
        let fixture = crate::test_support::fixture();
        let other = crate::repo::tests::init_repo(&fixture.temp.path().join("other"));
        let other_sub = other.join("sub");
        std::fs::create_dir_all(&other_sub).unwrap();
        std::fs::write(other_sub.join("a.txt"), b"a").unwrap();
        let mut options = options_for(&fixture.repo, "demo");
        options
            .folders
            .push(format!("{}:/work/other-sub", other_sub.display()));
        new::run(&fixture.ctx, &options).unwrap();
        let sandbox = fixture.ctx.store.load("demo").unwrap();

        let error = select(&sandbox, None, Some("HEAD"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("name the TARGET"), "{error}");
        // The root-mapped repository can still be named explicitly.
        let selection = select(&sandbox, Some("src"), Some("HEAD")).unwrap();
        assert_eq!(selection.target.as_deref(), Some("/work/src"));
    }

    #[test]
    fn a_sandbox_with_no_root_mapping_is_refused() {
        let fixture = crate::test_support::fixture();
        let sub = fixture.repo.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("a.txt"), b"a").unwrap();
        let options = new::NewOptions {
            name: "demo".to_owned(),
            agent: "test".to_owned(),
            folders: vec![format!("{}:/work/sub", sub.display())],
            ..new::NewOptions::default()
        };
        new::run(&fixture.ctx, &options).unwrap();
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        for rev in [None, Some("HEAD")] {
            let error = select(&sandbox, None, rev).unwrap_err().to_string();
            assert!(error.contains("nothing to sync"), "{error}");
            assert!(error.contains("only by subfolders"), "{error}");
        }
    }

    #[test]
    fn a_rev_that_names_no_commit_is_refused() {
        let (_fixture, sandbox, _) = multi_repo_sandbox();
        for rev in ["no-such-branch", "HEAD^{tree}", "--output=x"] {
            let error = select(&sandbox, Some("other"), Some(rev))
                .unwrap_err()
                .to_string();
            assert!(error.contains("does not name a commit"), "{rev}: {error}");
        }
    }

    #[test]
    fn an_unknown_sandbox_is_reported_by_name() {
        let fixture = crate::test_support::fixture();
        let error = run(&fixture.ctx, &args("nope")).unwrap_err().to_string();
        assert!(error.contains("no sandbox named 'nope'"), "{error}");
    }
}
