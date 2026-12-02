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

/// The diff between a label's base and head, restricted to `pathspecs`
/// when they are not empty.
///
/// Full ref names (`refs/ext4kit/<label>/base`) are passed so a branch
/// with the same name cannot shadow them. `--no-color` keeps the output
/// pipeable and `--no-ext-diff` ignores a `diff.external` from the user's
/// config, so the output is always standard unified diff; the caller
/// prints it as-is. `--literal-pathspecs` keeps a folder named `[drafts]`
/// or `foo*` from being read as a glob, and `GIT_OPTIONAL_LOCKS=0` keeps a
/// read-only review from taking index locks.
pub fn diff_for_label(repo: &Path, label: &str, pathspecs: &[String]) -> Result<String> {
    validate_label_arg(label)?;
    let base = format!("refs/ext4kit/{label}/base");
    let head = format!("refs/ext4kit/{label}/head");
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(repo)
        .args([
            "--literal-pathspecs",
            "diff",
            "--no-color",
            "--no-ext-diff",
            &base,
            &head,
        ])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null());
    if !pathspecs.is_empty() {
        command.arg("--");
        command.args(pathspecs);
    }
    let output = command
        .output()
        .with_context(|| format!("cannot run git in {}", repo.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("git diff failed in {}: {}", repo.display(), stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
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

    /// Writes `contents` to `name` in `repo` and commits it, returning the
    /// new head. `name` may be a nested path.
    pub(crate) fn commit_file(repo: &Path, name: &str, contents: &[u8]) -> String {
        let path = repo.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
        for args in [
            vec!["add", name],
            vec![
                "-c",
                "user.name=sluice-test",
                "-c",
                "user.email=sluice@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "update",
            ],
        ] {
            let output = Command::new("git")
                .arg("-C")
                .arg(repo)
                .args(&args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        head_sha(repo)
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

    #[test]
    fn pathspecs_are_literal_not_glob_patterns() {
        let temp = TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let base = head_sha(&repo);
        commit_file(&repo, "[drafts]/a.txt", b"a\n");
        commit_file(&repo, "drafts/b.txt", b"b\n");
        let head = head_sha(&repo);
        set_ref(&repo, "refs/ext4kit/demo-3f9a1c/base", &base);
        set_ref(&repo, "refs/ext4kit/demo-3f9a1c/head", &head);

        let diff = diff_for_label(&repo, "demo-3f9a1c", &["[drafts]".to_owned()]).unwrap();
        assert!(diff.contains("[drafts]/a.txt"), "{diff}");
        assert!(!diff.contains("drafts/b.txt"), "{diff}");
    }
}
