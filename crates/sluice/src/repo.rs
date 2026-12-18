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

/// The commit a label's `base` ref holds. A sync compares it with the ref
/// before rebasing, and a repository without one was never tracked.
pub fn base_for_label(repo: &Path, label: &str) -> Result<String> {
    validate_label_arg(label)?;
    let reference = format!("refs/ext4kit/{label}/base");
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "--quiet", &reference])
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot run git in {}", repo.display()))?;
    if !output.status.success() {
        bail!(
            "{} has no tracked base for this sandbox ({reference}); \
             re-create the sandbox to track it",
            repo.display()
        );
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if sha.is_empty() {
        bail!("git returned an empty base commit for {}", repo.display());
    }
    Ok(sha)
}

/// The full id of the commit `rev` names in `repo`: a SHA, tag, branch or
/// any revision git understands. A rev that does not name a commit (a tree,
/// a blob, nothing) is refused.
pub fn resolve_commit(repo: &Path, rev: &str) -> Result<String> {
    if rev.is_empty() {
        bail!("--ref must not be empty");
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "--quiet", "--end-of-options"])
        .arg(format!("{rev}^{{commit}}"))
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot run git in {}", repo.display()))?;
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !output.status.success() || sha.is_empty() {
        bail!("--ref {rev:?} does not name a commit in {}", repo.display());
    }
    Ok(sha)
}

/// Whether `commit` is a full hex id of a commit object in `repo`.
pub fn is_commit(repo: &Path, commit: &str) -> Result<bool> {
    if !matches!(commit.len(), 40 | 64) || !commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "-e", "--end-of-options"])
        .arg(format!("{commit}^{{commit}}"))
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot run git in {}", repo.display()))?;
    Ok(output.status.success())
}

/// One bundle to build for a sync.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundleSpec {
    /// The host repository root.
    pub repo: String,
    /// The temporary ref the bundle names, `refs/sluice/sync/<label>`.
    pub sync_ref: String,
    /// The captured `wip` commit the ref points at.
    pub commit: String,
    /// The base the caller recorded before the sync; its parent is the
    /// thin bundle's prerequisite.
    pub expected_base: String,
    /// Where the bundle file is written.
    pub out: std::path::PathBuf,
    /// Build a full bundle, without the prerequisite.
    pub full: bool,
}

/// Builds the git bundle a sync sends to the guest.
///
/// A seam like [`crate::ext4kit::Snapshotter`], so the supervisor flow is
/// tested without a git repository.
pub trait Bundler: Send + Sync {
    fn bundle(&self, spec: &BundleSpec) -> Result<(), String>;
}

impl<T: Bundler + ?Sized> Bundler for std::sync::Arc<T> {
    fn bundle(&self, spec: &BundleSpec) -> Result<(), String> {
        (**self).bundle(spec)
    }
}

/// The real bundler: every git command runs against the host repository.
#[derive(Clone, Copy, Debug, Default)]
pub struct GitBundler;

impl GitBundler {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Deletes the temporary ref on every path, including a bundle failure.
struct TempSyncRef<'a> {
    repo: &'a Path,
    name: &'a str,
    sha: &'a str,
}

impl Drop for TempSyncRef<'_> {
    fn drop(&mut self) {
        // Deleted by value, so a ref someone else moved is never touched.
        let _ = Command::new("git")
            .arg("-C")
            .arg(self.repo)
            .args(["update-ref", "-d", self.name, self.sha])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

impl Bundler for GitBundler {
    fn bundle(&self, spec: &BundleSpec) -> Result<(), String> {
        let repo = Path::new(&spec.repo);
        run_git(repo, &["update-ref", &spec.sync_ref, &spec.commit])
            .map_err(|error| format!("{error:#}"))?;
        let _guard = TempSyncRef {
            repo,
            name: &spec.sync_ref,
            sha: &spec.commit,
        };
        let prereq = if spec.full {
            None
        } else {
            thin_prereq(repo, &spec.expected_base, &spec.commit)
                .map_err(|error| format!("{error:#}"))?
        };
        let out = spec
            .out
            .to_str()
            .ok_or_else(|| "the bundle path is not UTF-8".to_owned())?;
        let mut args = vec!["bundle", "create", out, spec.sync_ref.as_str()];
        let thickness;
        if let Some(prereq) = &prereq {
            thickness = format!("^{prereq}");
            args.push(&thickness);
        }
        run_git(repo, &args).map_err(|error| format!("{error:#}"))?;
        Ok(())
    }
}

/// The prerequisite a thin bundle leaves out: the parent of the base the
/// guest already has. `None` when that parent does not exist (an unborn
/// base) or is not an ancestor of the capture, where a thin bundle would
/// not apply.
fn thin_prereq(repo: &Path, expected_base: &str, commit: &str) -> Result<Option<String>> {
    let parent = format!("{expected_base}^");
    let resolved = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "--quiet", &parent])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("cannot run git in {}", repo.display()))?;
    if !resolved.success() {
        return Ok(None);
    }
    let ancestor = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["merge-base", "--is-ancestor", &parent, commit])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("cannot run git in {}", repo.display()))?;
    match ancestor.code() {
        Some(0) => Ok(Some(parent)),
        // `--is-ancestor` exits 1 for "not an ancestor"; a full bundle
        // still applies.
        Some(1) => Ok(None),
        _ => bail!(
            "cannot check whether {parent} is an ancestor of {commit} in {}",
            repo.display()
        ),
    }
}

fn run_git(repo: &Path, args: &[&str]) -> Result<()> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot run git in {}", repo.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("git {} failed: {}", args.join(" "), stderr.trim());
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

/// A bundler that records requests and writes a placeholder file, so the
/// supervisor's sync flow needs no repository.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct FakeBundler {
    calls: std::sync::Mutex<Vec<BundleSpec>>,
    fail_with: Option<String>,
    /// Write a bundle of this many bytes instead of a short placeholder.
    size: Option<usize>,
}

#[cfg(test)]
impl FakeBundler {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub(crate) fn failing(message: &str) -> Self {
        Self {
            fail_with: Some(message.to_owned()),
            ..Self::default()
        }
    }

    /// Writes bundles of `size` bytes, so a test streams several chunks.
    #[must_use]
    pub(crate) fn sized(size: usize) -> Self {
        Self {
            size: Some(size),
            ..Self::default()
        }
    }

    #[must_use]
    pub(crate) fn calls(&self) -> Vec<BundleSpec> {
        self.calls.lock().unwrap().clone()
    }
}

#[cfg(test)]
impl Bundler for FakeBundler {
    fn bundle(&self, spec: &BundleSpec) -> Result<(), String> {
        self.calls.lock().unwrap().push(spec.clone());
        if let Some(message) = &self.fail_with {
            return Err(message.clone());
        }
        let contents = match self.size {
            Some(size) => vec![0x5a; size],
            None => b"fake bundle".to_vec(),
        };
        std::fs::write(&spec.out, contents).map_err(|error| error.to_string())
    }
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

    #[test]
    fn the_base_ref_is_read_and_a_missing_one_names_the_label() {
        let temp = TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let base = head_sha(&repo);
        set_ref(&repo, "refs/ext4kit/demo-3f9a1c/base", &base);
        assert_eq!(base_for_label(&repo, "demo-3f9a1c").unwrap(), base);

        let error = base_for_label(&repo, "other-000000")
            .unwrap_err()
            .to_string();
        assert!(error.contains("no tracked base"), "{error}");
        assert!(error.contains("refs/ext4kit/other-000000/base"), "{error}");
    }

    #[test]
    fn only_a_full_hex_commit_id_is_a_commit() {
        let temp = TempDir::new().unwrap();
        let repo = init_repo(&temp.path().join("repo"));
        let head = head_sha(&repo);
        let tree = String::from_utf8(
            Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(["rev-parse", "HEAD^{tree}"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_owned();
        assert!(is_commit(&repo, &head).unwrap());
        assert!(!is_commit(&repo, &tree).unwrap(), "a tree is not a commit");
        assert!(!is_commit(&repo, &"0".repeat(40)).unwrap(), "a missing id");
        assert!(!is_commit(&repo, &head[..12]).unwrap(), "an abbreviated id");
        assert!(!is_commit(&repo, "HEAD").unwrap(), "a revision, not an id");
        assert!(!is_commit(&repo, &format!("-{}", &head[1..])).unwrap());
    }

    #[test]
    fn a_thin_bundle_is_written_and_its_temporary_ref_deleted() {
        let temp = TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let first = head_sha(&repo);
        let second = commit_file(&repo, "a.txt", b"a\n");
        let third = commit_file(&repo, "a.txt", b"b\n");
        set_ref(&repo, "refs/ext4kit/demo-3f9a1c/base", &second);

        let out = temp.path().join("sync.bundle");
        GitBundler::new()
            .bundle(&BundleSpec {
                repo: repo.display().to_string(),
                sync_ref: "refs/sluice/sync/demo-3f9a1c".to_owned(),
                commit: third.clone(),
                expected_base: second,
                out: out.clone(),
                full: false,
            })
            .unwrap();

        assert!(out.is_file());
        let refs = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["for-each-ref", "refs/sluice/"])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&refs.stdout).trim().is_empty(),
            "the temporary ref survived"
        );

        // The bundle applies to a checkout that has the prerequisite.
        let guest = temp.path().join("guest");
        let output = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["clone", "-q", "--no-local", "."])
            .arg(&guest)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output = Command::new("git")
            .arg("-C")
            .arg(&guest)
            .args(["reset", "-q", "--hard", &first])
            .output()
            .unwrap();
        assert!(output.status.success());
        let output = Command::new("git")
            .arg("-C")
            .arg(&guest)
            .args(["fetch", "--no-tags"])
            .arg(&out)
            .arg("refs/sluice/sync/demo-3f9a1c")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
