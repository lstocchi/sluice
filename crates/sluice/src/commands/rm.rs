//! `sluice rm`: stop the sandbox, take a final snapshot, delete the state
//! directory, and report the refs that survive.
//!
//! The final snapshot needs ext4kit's snapshot API, which is still being
//! built. Until it lands, `rm` refuses to
//! discard tracked work unless the user passes `--discard-unsnapshotted`,
//! mirroring ext4kit's own flag. The surviving refs are printed either way.

use anyhow::{Result, bail};
use sluice_proto::VmState;
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;

use crate::context::Context;
use crate::repo;
use crate::secrets::sandbox_prefix;

/// What `rm` removed and which refs still need manual cleanup.
#[derive(Debug)]
pub struct RemoveReport {
    name: String,
    /// One entry per repository, so a repository mapped by two folders is
    /// reported once.
    refs_by_repo: Vec<(String, Vec<(String, String)>)>,
}

impl fmt::Display for RemoveReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

    let sidecar = ctx.home.work_sidecar(name);
    // `symlink_metadata` also reports a broken symlink or an unreadable
    // entry that `exists()` would call absent.
    if fs::symlink_metadata(&sidecar).is_ok() && !discard_unsnapshotted {
        bail!(
            "sandbox '{name}' has tracked work and the final snapshot is not available yet; \
             pass --discard-unsnapshotted to delete it (the surviving refs are printed either way)"
        );
    }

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
    // nothing can name them again.
    ctx.secrets.remove_prefix(&sandbox_prefix(name))?;
    // The sidecar lives inside the sandbox directory, so `delete` removes
    // it. Deleting it separately would destroy the tracking metadata while
    // a failed `delete` left `sandbox.toml` in place.
    ctx.store.delete(name)?;

    Ok(RemoveReport {
        name: name.to_owned(),
        refs_by_repo,
    })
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
    use crate::repo::tests::{head_sha, set_ref};
    use crate::test_support::{fixture, fixture_with_sandbox, options_for};
    use crate::{
        commands::new,
        config::Config,
        context::Context,
        ext4kit::{FakeImagePuller, FakeWorkDiskBuilder},
        paths::SluiceHome,
        secrets::InMemorySecretStore,
        state::SandboxStore,
        supervisor::FakeProbe,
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
    fn tracked_work_is_kept_without_the_discard_flag() {
        let fixture = fixture_with_sandbox("demo");
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
        let error = run(&fixture.ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("--discard-unsnapshotted"), "{error}");
        assert!(fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn discarding_prints_every_surviving_ref_and_command() {
        let fixture = fixture_with_sandbox("demo");
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        fs::write(fixture.home.work_sidecar("demo"), b"sidecar").unwrap();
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
        };
        let mut options = options_for(&repo, "demo");
        options.env = vec!["SLUICE_TEST_KEY=secret".to_owned()];
        new::run(&ctx, &options).unwrap();

        let error = run(&ctx, "demo", false).unwrap_err().to_string();
        assert!(error.contains("secret backend unavailable"), "{error}");
        assert!(home.sandbox_exists("demo"));
        assert!(!inner.is_empty());
    }
}
