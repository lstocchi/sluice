//! The handful of git calls sluice makes directly.
//!
//! Sluice never parses the ext4 image or the ext4kit sidecar; git is the
//! one interface it reads itself, because review and apply are git
//! operations. This module only
//! discovers repository roots and lists the refs ext4kit published.

use anyhow::{Context as _, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The root of the repository containing `path`, normalized like the
/// mapping host paths.
pub fn discover_repo(path: &Path) -> Result<PathBuf> {
    let output = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(["rev-parse", "--show-toplevel"])
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot run git for {}", path.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        if detail.is_empty() {
            bail!("{} is not inside a git repository", path.display());
        }
        bail!(
            "{} is not inside a git repository: {detail}",
            path.display()
        );
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if text.is_empty() {
        bail!(
            "git returned an empty repository root for {}",
            path.display()
        );
    }
    // Canonicalize so `folder.repo` goes through the same normalization as
    // `folder.host` (which `new` canonicalizes). Without this, git's form
    // and `fs::canonicalize`'s extended/UNC form can differ on Windows and
    // the two recorded paths stop matching.
    let root = PathBuf::from(text);
    fs::canonicalize(&root)
        .with_context(|| format!("cannot resolve the repository root {}", root.display()))
}

/// Every ref ext4kit published for `label`, as `(refname, objectname)`,
/// sorted by refname. Reads the repository directly, so it works after the
/// sandbox (and its sidecar) is gone.
pub fn refs_for_label(repo: &Path, label: &str) -> Result<Vec<(String, String)>> {
    validate_label_arg(label)?;
    let pattern = format!("refs/ext4kit/{label}/");
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            pattern.as_str(),
        ])
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot run git in {}", repo.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("cannot list refs in {}: {}", repo.display(), stderr.trim());
    }
    let mut refs = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((name, object)) = line.split_once(' ') {
            refs.push((name.to_owned(), object.to_owned()));
        }
    }
    refs.sort();
    Ok(refs)
}

fn validate_label_arg(label: &str) -> Result<()> {
    if label.is_empty()
        || label.starts_with('-')
        || !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || label.contains("..")
    {
        bail!("refusing to pass an unsafe label to git: {label:?}");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::util::normalize_host_path;
    use std::fs;
    use tempfile::TempDir;

    /// Creates a repository with one empty commit and returns its path.
    pub(crate) fn init_repo(dir: &Path) -> PathBuf {
        let run = |args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output
        };
        let output = Command::new("git")
            .args(["-c", "init.defaultBranch=main", "init", "-q"])
            .arg(dir)
            .output()
            .unwrap();
        assert!(output.status.success());
        run(&[
            "-c",
            "user.name=sluice-test",
            "-c",
            "user.email=sluice@example.invalid",
            // The developer's global config may sign every commit with a
            // passphrase-protected key; tests must not depend on that.
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "initial",
        ]);
        dir.canonicalize().unwrap()
    }

    pub(crate) fn head_sha(repo: &Path) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    pub(crate) fn set_ref(repo: &Path, refname: &str, object: &str) {
        let output = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["update-ref", refname, object])
            .output()
            .unwrap();
        assert!(output.status.success());
    }

    #[test]
    fn repository_discovery_finds_the_root() {
        let temp = TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let nested = repo.join("a/b");
        fs::create_dir_all(&nested).unwrap();
        assert_eq!(
            discover_repo(&nested).unwrap().canonicalize().unwrap(),
            repo
        );
        assert_eq!(
            normalize_host_path(&discover_repo(&nested).unwrap()).unwrap(),
            normalize_host_path(&repo).unwrap()
        );
    }

    #[test]
    fn discovery_outside_a_repository_is_an_error() {
        let temp = TempDir::new().unwrap();
        let error = discover_repo(temp.path()).unwrap_err().to_string();
        assert!(error.contains("not inside a git repository"), "{error}");
    }

    #[test]
    fn label_refs_are_listed_and_sorted() {
        let temp = TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let head = head_sha(&repo);
        for part in ["head", "base"] {
            let output = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args([
                    "update-ref",
                    &format!("refs/ext4kit/demo-3f9a1c/{part}"),
                    &head,
                ])
                .output()
                .unwrap();
            assert!(output.status.success());
        }
        let refs = refs_for_label(&repo, "demo-3f9a1c").unwrap();
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].0, "refs/ext4kit/demo-3f9a1c/base");
        assert_eq!(refs[1].0, "refs/ext4kit/demo-3f9a1c/head");
        assert!(refs.iter().all(|(_, object)| object == &head));
        assert_eq!(refs_for_label(&repo, "other-000000").unwrap(), Vec::new());
    }

    #[test]
    fn unsafe_labels_never_reach_git() {
        for label in ["../x", "--help", "a b", "a..b", ""] {
            assert!(refs_for_label(Path::new("."), label).is_err(), "{label:?}");
        }
    }
}
