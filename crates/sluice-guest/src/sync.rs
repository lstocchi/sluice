//! The guest half of `sluice sync`.
//!
//! The host sends a git bundle in [`Message::SyncBegin`],
//! [`Message::SyncChunk`] and [`Message::SyncEnd`] frames. The guest writes
//! the bytes to a temporary file outside `/work`, then resets the checkout:
//! the branch and index go to the host's HEAD, and the working tree is
//! restored from the captured `wip` commit, so the host's uncommitted
//! changes show up as pending changes.
//!
//! The request is validated before a single byte is written: the workdir
//! must be one of the mapped targets and hold a `.git`, the commit ids and
//! the sync ref must have the exact expected shape, and the declared
//! bundle length bounds every chunk.
//!
//! Git runs on a worker thread, so console output and freezes keep
//! flowing. It runs without a shell, with hooks and fsmonitor disabled and
//! only against the local bundle file. `core.autocrlf=false` is
//! deliberate: `wip`'s blobs are already normalized on the host, and
//! writing them as-is gives content ext4kit's snapshot normalizes back to
//! the same blobs.

use sluice_proto::{
    MAX_SYNC_BUNDLE_BYTES, SYNC_BRANCH, SYNC_CHUNK_BYTES, SYNC_REF_PREFIX, SyncFailureKind,
    WORK_MOUNT_POINT,
};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::NamedTempFile;

use crate::paths;

/// Why a sync was refused or failed, in the terms the host branches on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Failure {
    pub kind: SyncFailureKind,
    pub message: String,
}

impl Failure {
    fn bad(message: impl Into<String>) -> Self {
        Self {
            kind: SyncFailureKind::BadRequest,
            message: message.into(),
        }
    }

    fn io(message: impl Into<String>) -> Self {
        Self {
            kind: SyncFailureKind::Io,
            message: message.into(),
        }
    }

    fn git(message: impl Into<String>) -> Self {
        Self {
            kind: SyncFailureKind::GitFailed,
            message: message.into(),
        }
    }
}

type Result<T> = std::result::Result<T, Failure>;

/// A sync whose chunks are still arriving.
struct Incoming {
    id: u64,
    workdir: PathBuf,
    sync_ref: String,
    head: Option<String>,
    wip: String,
    bundle_len: u64,
    file: NamedTempFile,
    received: u64,
}

/// An accepted, complete request, ready for its git work.
pub struct SyncJob {
    id: u64,
    workdir: PathBuf,
    sync_ref: String,
    head: Option<String>,
    wip: String,
    file: NamedTempFile,
    /// Cleared when the job finishes (or unwinds), so the handler accepts
    /// the next sync.
    active: Arc<AtomicBool>,
}

/// What running a job did.
pub enum Outcome {
    Done,
    Failed(Failure),
}

/// Collects the frames of one sync and validates them.
pub struct SyncHandler {
    label: String,
    temp_dir: PathBuf,
    workdirs: Vec<String>,
    /// The host path guest `/work` maps to. On the guest that is `/work`
    /// itself; tests point it at a temporary directory.
    work_root: PathBuf,
    active: Arc<AtomicBool>,
    incoming: Option<Incoming>,
}

impl SyncHandler {
    /// `temp_dir` must be outside `/work`; `workdirs` is the `Welcome`
    /// list.
    #[must_use]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn new(label: impl Into<String>, temp_dir: PathBuf, workdirs: Vec<String>) -> Self {
        Self::with_root(label, temp_dir, workdirs, PathBuf::from(WORK_MOUNT_POINT))
    }

    fn with_root(
        label: impl Into<String>,
        temp_dir: PathBuf,
        workdirs: Vec<String>,
        work_root: PathBuf,
    ) -> Self {
        Self {
            label: label.into(),
            temp_dir,
            workdirs,
            work_root,
            active: Arc::new(AtomicBool::new(false)),
            incoming: None,
        }
    }

    /// A handler whose `/work` is a temporary host directory, so the git
    /// work can run in a unit test.
    #[cfg(test)]
    fn for_test(
        label: impl Into<String>,
        temp_dir: PathBuf,
        workdirs: Vec<String>,
        work_root: PathBuf,
    ) -> Self {
        Self::with_root(label, temp_dir, workdirs, work_root)
    }

    /// The host path behind a validated guest workdir.
    fn resolve(&self, workdir: &str) -> PathBuf {
        let rest = workdir.strip_prefix(WORK_MOUNT_POINT).unwrap_or(workdir);
        self.work_root.join(rest.trim_start_matches('/'))
    }

    /// Validates [`sluice_proto::Message::SyncBegin`] and starts collecting
    /// the bundle.
    pub fn begin(
        &mut self,
        id: u64,
        workdir: &str,
        sync_ref: &str,
        head: Option<&str>,
        wip: &str,
        bundle_len: u64,
    ) -> Result<()> {
        if self.active.load(Ordering::SeqCst) {
            return Err(Failure::bad("a sync is already in progress"));
        }
        // The host sends one sync at a time and never interleaves frames,
        // so a new `SyncBegin` while chunks are still being collected means
        // the host abandoned that stream (a local read error, say) without
        // a `SyncEnd`. Drop it; otherwise it would refuse every later sync
        // until the guest restarts.
        self.incoming = None;
        if bundle_len == 0 {
            return Err(Failure::bad("the sync bundle is empty"));
        }
        if bundle_len > MAX_SYNC_BUNDLE_BYTES {
            return Err(Failure::bad(format!(
                "the sync bundle is {bundle_len} bytes, over the {MAX_SYNC_BUNDLE_BYTES}-byte cap"
            )));
        }
        if !paths::is_work_path(workdir) {
            return Err(Failure::bad(format!(
                "the sync workdir is not a safe {WORK_MOUNT_POINT} path: {workdir}"
            )));
        }
        if !self.workdirs.iter().any(|dir| dir == workdir) {
            return Err(Failure::bad(format!(
                "the sync workdir is not one of the mapped targets: {workdir}"
            )));
        }
        let resolved = self.resolve(workdir);
        if !resolved.join(".git").exists() {
            return Err(Failure::bad(format!(
                "{workdir} is not a repository root: it has no .git"
            )));
        }
        let expected_ref = format!("{SYNC_REF_PREFIX}{}", self.label);
        if sync_ref != expected_ref {
            return Err(Failure::bad(format!(
                "the sync ref must be exactly {expected_ref}, not {sync_ref}"
            )));
        }
        if !is_commit_id(wip) {
            return Err(Failure::bad(format!(
                "the wip commit is not a 40- or 64-digit hex id: {wip:?}"
            )));
        }
        if let Some(head) = head
            && !is_commit_id(head)
        {
            return Err(Failure::bad(format!(
                "the head commit is not a 40- or 64-digit hex id: {head:?}"
            )));
        }
        fs::create_dir_all(&self.temp_dir)
            .map_err(|error| Failure::io(format!("cannot create the sync temp dir: {error}")))?;
        let file = NamedTempFile::new_in(&self.temp_dir)
            .map_err(|error| Failure::io(format!("cannot create the sync temp file: {error}")))?;
        self.incoming = Some(Incoming {
            id,
            workdir: resolved,
            sync_ref: sync_ref.to_owned(),
            head: head.map(str::to_owned),
            wip: wip.to_owned(),
            bundle_len,
            file,
            received: 0,
        });
        Ok(())
    }

    /// Appends one chunk. The chunk must belong to the request in flight
    /// and must not take the bundle past its declared length. A rejected
    /// chunk discards the partial bundle, so the next sync starts clean.
    pub fn chunk(&mut self, id: u64, data: &[u8]) -> Result<()> {
        let result = self.push_chunk(id, data);
        if result.is_err() {
            self.incoming = None;
        }
        result
    }

    fn push_chunk(&mut self, id: u64, data: &[u8]) -> Result<()> {
        let Some(incoming) = self.incoming.as_mut() else {
            return Err(Failure::bad("a sync chunk arrived before SyncBegin"));
        };
        if incoming.id != id {
            return Err(Failure::bad(format!(
                "a sync chunk for id {id} arrived while id {} is collecting",
                incoming.id
            )));
        }
        if data.len() > SYNC_CHUNK_BYTES {
            return Err(Failure::bad(format!(
                "a sync chunk of {} bytes is over the {SYNC_CHUNK_BYTES}-byte cap",
                data.len()
            )));
        }
        let after = incoming
            .received
            .checked_add(u64::try_from(data.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| Failure::bad("the sync bundle length overflowed"))?;
        if after > incoming.bundle_len {
            return Err(Failure::bad(format!(
                "the sync chunks exceed the declared bundle length of {} bytes",
                incoming.bundle_len
            )));
        }
        incoming
            .file
            .write_all(data)
            .map_err(|error| Failure::io(format!("cannot write the sync bundle: {error}")))?;
        incoming.received = after;
        Ok(())
    }

    /// Finishes collection and returns the job to run. The caller owns the
    /// returned job and must run it off the channel thread. A rejection
    /// discards the partial bundle.
    pub fn end(&mut self, id: u64) -> Result<SyncJob> {
        let result = self.finish(id);
        if result.is_err() {
            self.incoming = None;
        }
        result
    }

    fn finish(&mut self, id: u64) -> Result<SyncJob> {
        let Some(incoming) = self.incoming.as_ref() else {
            return Err(Failure::bad("SyncEnd arrived before SyncBegin"));
        };
        if incoming.id != id {
            return Err(Failure::bad(format!(
                "SyncEnd for id {id} arrived while id {} is collecting",
                incoming.id
            )));
        }
        if incoming.received != incoming.bundle_len {
            return Err(Failure::bad(format!(
                "the sync bundle is {} bytes, but {} were declared",
                incoming.received, incoming.bundle_len
            )));
        }
        let incoming = self
            .incoming
            .take()
            .expect("the incoming sync was checked above");
        incoming
            .file
            .as_file()
            .sync_all()
            .map_err(|error| Failure::io(format!("cannot flush the sync bundle: {error}")))?;
        self.active.store(true, Ordering::SeqCst);
        Ok(SyncJob {
            id: incoming.id,
            workdir: incoming.workdir,
            sync_ref: incoming.sync_ref,
            head: incoming.head,
            wip: incoming.wip,
            file: incoming.file,
            active: Arc::clone(&self.active),
        })
    }
}

impl SyncJob {
    /// The id its reply must carry.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Applies the bundle. **Blocking**: git runs on the calling thread.
    pub fn run(&mut self) -> Outcome {
        match self.apply() {
            Ok(()) => Outcome::Done,
            Err(failure) => Outcome::Failed(failure),
        }
    }

    fn apply(&mut self) -> Result<()> {
        let bundle = self.file.path().to_path_buf();
        let mut fetch = git(&self.workdir);
        fetch
            .arg("fetch")
            .arg("--no-tags")
            .arg(&bundle)
            .arg(&self.sync_ref);
        run_fetch(&mut fetch)?;

        let mut cat_file = git(&self.workdir);
        cat_file
            .arg("cat-file")
            .arg("-e")
            .arg(format!("{}^{{commit}}", self.wip));
        run(&mut cat_file, "cat-file")?;

        match &self.head {
            Some(head) => {
                let mut checkout = git(&self.workdir);
                checkout
                    .arg("checkout")
                    .arg("-f")
                    .arg("-B")
                    .arg(SYNC_BRANCH)
                    .arg(head);
                run(&mut checkout, "checkout")?;
            }
            None => self.reset_to_unborn()?,
        }

        // No `--overlay`: a tracked path absent from `wip` must be removed,
        // so a file deleted on the host disappears here too. Ignored files
        // and untracked files the agent created are left alone.
        let mut restore = git(&self.workdir);
        restore
            .arg("restore")
            .arg(format!("--source={}", self.wip))
            .arg("--worktree")
            .arg("--")
            .arg(".");
        run(&mut restore, "restore").map(|_| ())
    }

    /// The unborn-`head` counterpart of `checkout -f -B`: tracked files
    /// leave the working tree, the index empties and `sluice-sync` becomes
    /// an unborn current branch. Untracked and ignored files stay.
    ///
    /// `checkout --orphan` cannot do this: it refuses once `sluice-sync`
    /// exists (after any earlier sync, or once the agent committed on it)
    /// and it keeps the previous index.
    fn reset_to_unborn(&self) -> Result<()> {
        // `mktree` with no input writes the empty tree in the
        // repository's own hash format.
        let mut mktree = git(&self.workdir);
        mktree.arg("mktree").stdin(std::process::Stdio::null());
        let empty_tree = String::from_utf8_lossy(&run(&mut mktree, "mktree")?)
            .trim()
            .to_owned();
        let mut read_tree = git(&self.workdir);
        read_tree
            .arg("read-tree")
            .arg("--reset")
            .arg("-u")
            .arg(&empty_tree);
        run(&mut read_tree, "read-tree")?;
        // Deleting a missing ref succeeds, so this is safe on a first sync.
        let mut delete = git(&self.workdir);
        delete
            .arg("update-ref")
            .arg("-d")
            .arg(format!("refs/heads/{SYNC_BRANCH}"));
        run(&mut delete, "update-ref")?;
        let mut head = git(&self.workdir);
        head.arg("symbolic-ref")
            .arg("HEAD")
            .arg(format!("refs/heads/{SYNC_BRANCH}"));
        run(&mut head, "symbolic-ref").map(|_| ())
    }
}

impl Drop for SyncJob {
    fn drop(&mut self) {
        self.active.store(false, Ordering::SeqCst);
    }
}

/// A 40- or 64-digit lower/upper-case hex commit id.
fn is_commit_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// The git invocation every sync command shares.
///
/// Hooks and fsmonitor are disabled so a copied host hook never runs, and
/// `safe.directory=*` covers the copied repository's ownership.
fn git(workdir: &Path) -> Command {
    let mut command = Command::new("git");
    command.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.autocrlf=false",
        "-c",
        "safe.directory=*",
    ]);
    command.arg("-C").arg(workdir);
    harden(&mut command);
    // `run_fetch` matches git's English stderr; a translated message
    // would turn a missing prerequisite into a plain failure. Set after
    // `harden`, which clears the environment.
    command.env("LC_ALL", "C");
    command
}

/// The guest runs git with a fixed, minimal environment. Tests on a
/// non-Linux host keep their environment so the host's git is found.
#[cfg(target_os = "linux")]
fn harden(command: &mut Command) {
    command.env_clear();
    command.env(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    );
    command.env("HOME", "/root");
}

#[cfg(not(target_os = "linux"))]
fn harden(_command: &mut Command) {}

fn run(command: &mut Command, what: &str) -> Result<Vec<u8>> {
    let output = crate::children::output(command).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Failure::git("git is not installed in the agent image")
        } else {
            Failure::git(format!("cannot run git {what}: {error}"))
        }
    })?;
    if !output.status.success() {
        return Err(git_failure(&output.stderr));
    }
    Ok(output.stdout)
}

/// The fetch distinguishes a missing thin-bundle prerequisite from every
/// other git failure, because the host retries those once with a full
/// bundle.
fn run_fetch(command: &mut Command) -> Result<()> {
    let output = crate::children::output(command).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Failure::git("git is not installed in the agent image")
        } else {
            Failure::git(format!("cannot run git fetch: {error}"))
        }
    })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.to_ascii_lowercase().contains("prerequisite") {
        return Err(Failure {
            kind: SyncFailureKind::MissingPrerequisite,
            message: "the guest lacks the bundle's prerequisite commit".to_owned(),
        });
    }
    Err(git_failure(&output.stderr))
}

fn git_failure(stderr: &[u8]) -> Failure {
    let stderr = String::from_utf8_lossy(stderr);
    let detail = stderr.trim();
    let mut message = if detail.is_empty() {
        "git failed without a message".to_owned()
    } else {
        format!("git failed: {detail}")
    };
    // A required clean/smudge filter the image does not ship (git-lfs is
    // the common one) fails here; say what to look for.
    if detail.contains("filter") && detail.contains("required") {
        message.push_str(
            "; the agent image may lack a git filter the repository requires \
             (for example git-lfs)",
        );
    }
    Failure::git(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::process::Output;
    use tempfile::TempDir;

    const LABEL: &str = "demo-3f9a1c";

    fn git_ok(dir: &Path, args: &[&str]) -> Output {
        let output = Command::new("git")
            .arg("-C")
            .arg(dir)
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
            "git {args:?} in {}: {}",
            dir.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn git_text(dir: &Path, args: &[&str]) -> String {
        String::from_utf8_lossy(&git_ok(dir, args).stdout)
            .trim()
            .to_owned()
    }

    fn init(dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        let output = Command::new("git")
            .args(["init", "-q"])
            .arg(dir)
            .output()
            .unwrap();
        assert!(output.status.success());
        git_ok(dir, &["config", "core.autocrlf", "false"]);
        git_ok(dir, &["config", "commit.gpgsign", "false"]);
    }

    fn write(dir: &Path, name: &str, contents: &[u8]) {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    fn commit_all(dir: &Path, message: &str) -> String {
        git_ok(dir, &["add", "-A"]);
        git_ok(dir, &["commit", "-q", "-m", message]);
        git_text(dir, &["rev-parse", "HEAD"])
    }

    /// Builds a bundle holding `refs/sluice/sync/<label>` at `commit`.
    /// `prereq` makes it thin.
    fn bundle(repo: &Path, out: &Path, commit: &str, prereq: Option<&str>) {
        git_ok(
            repo,
            &["update-ref", &format!("{SYNC_REF_PREFIX}{LABEL}"), commit],
        );
        let spec = format!("{SYNC_REF_PREFIX}{LABEL}");
        let mut args = vec!["bundle", "create", out.to_str().unwrap(), &spec];
        let thickness;
        if let Some(prereq) = prereq {
            thickness = format!("^{prereq}");
            args.push(&thickness);
        }
        git_ok(repo, &args);
        git_ok(
            repo,
            &["update-ref", "-d", &format!("{SYNC_REF_PREFIX}{LABEL}")],
        );
    }

    const WORKDIR: &str = "/work/repo";

    fn test_handler(root: &Path) -> SyncHandler {
        SyncHandler::for_test(
            LABEL,
            root.join("tmp"),
            vec![WORKDIR.to_owned()],
            root.to_path_buf(),
        )
    }

    fn feed(handler: &mut SyncHandler, head: Option<&str>, wip: &str, bytes: &[u8]) {
        handler
            .begin(
                1,
                WORKDIR,
                &format!("{SYNC_REF_PREFIX}{LABEL}"),
                head,
                wip,
                bytes.len() as u64,
            )
            .unwrap();
        for chunk in bytes.chunks(SYNC_CHUNK_BYTES) {
            handler.chunk(1, chunk).unwrap();
        }
        let mut job = handler.end(1).unwrap();
        assert_eq!(job.id(), 1);
        let Outcome::Done = job.run() else {
            panic!("the sync failed");
        };
    }

    /// A guest checkout of `host` at `at`, with an agent modification, an
    /// agent-created untracked file and an ignored file.
    fn guest_checkout(host: &Path, at: &str, guest: &Path) {
        fs::create_dir_all(guest).unwrap();
        git_ok(
            host,
            &[
                "-c",
                "protocol.file.allow=always",
                "clone",
                "-q",
                "--no-local",
                host.to_str().unwrap(),
                guest.to_str().unwrap(),
            ],
        );
        git_ok(guest, &["checkout", "-q", "--detach", at]);
        git_ok(guest, &["reset", "-q", "--hard", at]);
        write(guest, "agent.txt", b"agent work\n");
        write(guest, "ignored.log", b"ignored\n");
        write(guest, ".git/info/exclude", b"*.log\n");
    }

    #[test]
    fn a_sync_puts_the_host_tree_in_the_guest_and_leaves_its_junk_alone() {
        let temp = TempDir::new().unwrap();
        let host = temp.path().join("host");
        init(&host);
        write(&host, "a.txt", b"one\n");
        write(&host, "b.txt", b"two\n");
        let base = commit_all(&host, "base");
        write(&host, "a.txt", b"host head\n");
        let host_head = commit_all(&host, "head");

        // The captured working tree: modify `a`, delete `b`, add `d`.
        write(&host, "a.txt", b"host pending\n");
        fs::remove_file(host.join("b.txt")).unwrap();
        write(&host, "d.txt", b"new on the host\n");
        let wip = commit_all(&host, "wip");

        let root = temp.path().join("work");
        let guest = root.join("repo");
        guest_checkout(&host, &base, &guest);
        write(&guest, "a.txt", b"agent overwrite\n");

        let bundle_path = temp.path().join("sync.bundle");
        bundle(&host, &bundle_path, &wip, Some(&host_head));
        let bytes = fs::read(&bundle_path).unwrap();

        let mut handler = test_handler(&root);
        feed(&mut handler, Some(&host_head), &wip, &bytes);

        assert_eq!(
            git_text(&guest, &["rev-parse", "--abbrev-ref", "HEAD"]),
            SYNC_BRANCH
        );
        assert_eq!(git_text(&guest, &["rev-parse", "HEAD"]), host_head);
        // The index is at head, not at wip: the pending changes are
        // unstaged.
        assert_eq!(
            git_text(&guest, &["rev-parse", ":a.txt"]),
            git_text(&host, &["rev-parse", &format!("{host_head}:a.txt")])
        );
        assert_eq!(fs::read(guest.join("a.txt")).unwrap(), b"host pending\n");
        assert!(
            !guest.join("b.txt").exists(),
            "a host deletion must delete the file"
        );
        assert_eq!(fs::read(guest.join("d.txt")).unwrap(), b"new on the host\n");
        // Agent-created and ignored files survive.
        assert_eq!(fs::read(guest.join("agent.txt")).unwrap(), b"agent work\n");
        assert_eq!(fs::read(guest.join("ignored.log")).unwrap(), b"ignored\n");
        // `git status` shows the host's modified, deleted and untracked
        // paths.
        // `git_text` trims the start of the output, which eats the first
        // line's leading status column; compare trimmed lines.
        let raw = git_text(&guest, &["status", "--porcelain"]);
        let status: Vec<&str> = raw.lines().map(str::trim_start).collect();
        assert!(status.contains(&"M a.txt"), "{status:?}");
        assert!(status.contains(&"D b.txt"), "{status:?}");
        assert!(status.contains(&"?? d.txt"), "{status:?}");
        // A second sync over the same checkout resets the branch.
        let mut handler = test_handler(&root);
        feed(&mut handler, Some(&host_head), &wip, &bytes);
        assert_eq!(git_text(&guest, &["rev-parse", "HEAD"]), host_head);
    }

    #[test]
    fn an_unborn_head_creates_an_orphan_branch_and_writes_the_tree() {
        let temp = TempDir::new().unwrap();
        let host = temp.path().join("host");
        init(&host);
        write(&host, "first.txt", b"hello\n");
        git_ok(&host, &["add", "-A"]);
        let tree = git_text(&host, &["write-tree"]);
        let wip = git_text(
            &host,
            &[
                "-c",
                "user.name=sluice-test",
                "-c",
                "user.email=sluice@example.invalid",
                "commit-tree",
                &tree,
                "-m",
                "wip",
            ],
        );

        let root = temp.path().join("work");
        let guest = root.join("repo");
        init(&guest);
        let bundle_path = temp.path().join("sync.bundle");
        bundle(&host, &bundle_path, &wip, None);
        let bytes = fs::read(&bundle_path).unwrap();

        let mut handler = test_handler(&root);
        feed(&mut handler, None, &wip, &bytes);

        assert!(
            !Command::new("git")
                .arg("-C")
                .arg(&guest)
                .args(["rev-parse", "--verify", "sluice-sync"])
                .output()
                .unwrap()
                .status
                .success(),
            "the orphan branch must stay unborn"
        );
        assert_eq!(fs::read(guest.join("first.txt")).unwrap(), b"hello\n");
    }

    #[test]
    fn an_unborn_head_resets_a_guest_that_already_has_a_sync_branch() {
        let temp = TempDir::new().unwrap();
        let host = temp.path().join("host");
        init(&host);
        write(&host, "first.txt", b"hello\n");
        git_ok(&host, &["add", "-A"]);
        let tree = git_text(&host, &["write-tree"]);
        let wip = git_text(
            &host,
            &[
                "-c",
                "user.name=sluice-test",
                "-c",
                "user.email=sluice@example.invalid",
                "commit-tree",
                &tree,
                "-m",
                "wip",
            ],
        );

        // The guest already sits on a born `sluice-sync` with a tracked
        // file the host does not have, plus agent junk.
        let root = temp.path().join("work");
        let guest = root.join("repo");
        init(&guest);
        git_ok(&guest, &["checkout", "-q", "-b", SYNC_BRANCH]);
        write(&guest, "old.txt", b"agent commit\n");
        commit_all(&guest, "agent");
        write(&guest, "agent.txt", b"agent work\n");

        let bundle_path = temp.path().join("sync.bundle");
        bundle(&host, &bundle_path, &wip, None);
        let bytes = fs::read(&bundle_path).unwrap();
        let mut handler = test_handler(&root);
        feed(&mut handler, None, &wip, &bytes);

        assert_eq!(
            git_text(&guest, &["symbolic-ref", "HEAD"]),
            format!("refs/heads/{SYNC_BRANCH}")
        );
        assert!(
            !Command::new("git")
                .arg("-C")
                .arg(&guest)
                .args(["rev-parse", "--verify", "-q", SYNC_BRANCH])
                .output()
                .unwrap()
                .status
                .success(),
            "the branch must be unborn"
        );
        // The index is empty, like an unborn HEAD's.
        assert_eq!(git_text(&guest, &["ls-files"]), "");
        assert!(
            !guest.join("old.txt").exists(),
            "a file tracked only by the old branch must go"
        );
        assert_eq!(fs::read(guest.join("first.txt")).unwrap(), b"hello\n");
        assert_eq!(fs::read(guest.join("agent.txt")).unwrap(), b"agent work\n");
    }

    #[test]
    fn a_new_begin_replaces_a_stream_the_host_abandoned() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("work");
        init(&root.join("repo"));
        let sha = "a".repeat(40);
        let sync_ref = format!("{SYNC_REF_PREFIX}{LABEL}");
        let mut handler = test_handler(&root);
        handler
            .begin(1, WORKDIR, &sync_ref, Some(&sha), &sha, 4)
            .unwrap();
        handler.chunk(1, b"ab").unwrap();
        // No `SyncEnd` for id 1: the host gave up on it.
        handler
            .begin(2, WORKDIR, &sync_ref, Some(&sha), &sha, 1)
            .unwrap();
        assert_eq!(
            handler.chunk(1, b"cd").unwrap_err().kind,
            SyncFailureKind::BadRequest,
            "the abandoned stream must be gone"
        );
        handler
            .begin(3, WORKDIR, &sync_ref, Some(&sha), &sha, 1)
            .unwrap();
        handler.chunk(3, b"x").unwrap();
        assert_eq!(handler.end(3).unwrap().id(), 3);
    }

    #[test]
    fn a_missing_prerequisite_is_reported_as_such() {
        let temp = TempDir::new().unwrap();
        let host = temp.path().join("host");
        init(&host);
        write(&host, "a.txt", b"one\n");
        let base = commit_all(&host, "base");
        write(&host, "a.txt", b"two\n");
        let head = commit_all(&host, "head");

        let root = temp.path().join("work");
        let guest = root.join("repo");
        init(&guest);
        let bundle_path = temp.path().join("thin.bundle");
        bundle(&host, &bundle_path, &head, Some(&base));
        let bytes = fs::read(&bundle_path).unwrap();

        let mut handler = test_handler(&root);
        handler
            .begin(
                1,
                WORKDIR,
                &format!("{SYNC_REF_PREFIX}{LABEL}"),
                Some(&head),
                &head,
                bytes.len() as u64,
            )
            .unwrap();
        handler.chunk(1, &bytes).unwrap();
        let mut job = handler.end(1).unwrap();
        match job.run() {
            Outcome::Failed(failure) => {
                assert_eq!(failure.kind, SyncFailureKind::MissingPrerequisite);
            }
            Outcome::Done => panic!("an empty guest cannot apply a thin bundle"),
        }
    }

    fn begin_error(
        handler: &mut SyncHandler,
        workdir: &str,
        sync_ref: &str,
        head: Option<&str>,
        wip: &str,
        bundle_len: u64,
    ) -> Failure {
        handler
            .begin(1, workdir, sync_ref, head, wip, bundle_len)
            .unwrap_err()
    }

    #[test]
    fn malformed_requests_are_refused_before_a_byte_is_written() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("work");
        init(&root.join("repo"));
        fs::create_dir_all(root.join("bare")).unwrap();
        let sync_ref = format!("{SYNC_REF_PREFIX}{LABEL}");
        let sha = "a".repeat(40);

        let mut handler = SyncHandler::for_test(
            LABEL,
            temp.path().join("tmp"),
            vec![WORKDIR.to_owned(), "/work/bare".to_owned()],
            root,
        );
        // Not a /work path.
        assert_eq!(
            begin_error(&mut handler, "/etc", &sync_ref, Some(&sha), &sha, 1).kind,
            SyncFailureKind::BadRequest
        );
        // Not a mapped target.
        assert_eq!(
            begin_error(&mut handler, "/work/other", &sync_ref, Some(&sha), &sha, 1).kind,
            SyncFailureKind::BadRequest
        );
        // The right target, but no .git.
        assert_eq!(
            begin_error(&mut handler, "/work/bare", &sync_ref, Some(&sha), &sha, 1).kind,
            SyncFailureKind::BadRequest
        );
        // Ref, commit ids, length.
        assert_eq!(
            begin_error(
                &mut handler,
                WORKDIR,
                "refs/heads/main",
                Some(&sha),
                &sha,
                1
            )
            .kind,
            SyncFailureKind::BadRequest
        );
        assert_eq!(
            begin_error(&mut handler, WORKDIR, &sync_ref, Some("abc"), &sha, 1).kind,
            SyncFailureKind::BadRequest
        );
        assert_eq!(
            begin_error(&mut handler, WORKDIR, &sync_ref, Some(&sha), "xyz", 1).kind,
            SyncFailureKind::BadRequest
        );
        assert_eq!(
            begin_error(&mut handler, WORKDIR, &sync_ref, Some(&sha), &sha, 0).kind,
            SyncFailureKind::BadRequest
        );
        assert_eq!(
            begin_error(
                &mut handler,
                WORKDIR,
                &sync_ref,
                Some(&sha),
                &sha,
                MAX_SYNC_BUNDLE_BYTES + 1
            )
            .kind,
            SyncFailureKind::BadRequest
        );
        // Nothing was accepted, so the next valid begin works.
        handler
            .begin(1, WORKDIR, &sync_ref, Some(&sha), &sha, 2)
            .unwrap();
    }

    #[test]
    fn chunks_must_match_the_id_and_stay_within_the_declared_length() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("work");
        init(&root.join("repo"));
        let sha = "a".repeat(40);
        let mut handler = test_handler(&root);

        assert_eq!(
            handler.chunk(1, b"x").unwrap_err().kind,
            SyncFailureKind::BadRequest
        );
        handler
            .begin(
                7,
                WORKDIR,
                &format!("{SYNC_REF_PREFIX}{LABEL}"),
                Some(&sha),
                &sha,
                4,
            )
            .unwrap();
        handler.chunk(7, b"ab").unwrap();
        assert_eq!(
            handler.chunk(8, b"x").unwrap_err().kind,
            SyncFailureKind::BadRequest
        );
        // The wrong id discarded the partial bundle, so the next end sees
        // nothing to finish.
        assert_eq!(
            handler.end(7).err().expect("no bundle").kind,
            SyncFailureKind::BadRequest
        );
        // An overflow does the same.
        handler
            .begin(
                7,
                WORKDIR,
                &format!("{SYNC_REF_PREFIX}{LABEL}"),
                Some(&sha),
                &sha,
                3,
            )
            .unwrap();
        handler.chunk(7, b"ab").unwrap();
        assert_eq!(
            handler.chunk(7, b"cd").unwrap_err().kind,
            SyncFailureKind::BadRequest
        );
        assert_eq!(
            handler.end(7).err().expect("no bundle").kind,
            SyncFailureKind::BadRequest
        );
        // A short bundle is refused at the end.
        handler
            .begin(
                9,
                WORKDIR,
                &format!("{SYNC_REF_PREFIX}{LABEL}"),
                Some(&sha),
                &sha,
                3,
            )
            .unwrap();
        handler.chunk(9, b"ab").unwrap();
        assert_eq!(
            handler.end(9).err().expect("the bundle was short").kind,
            SyncFailureKind::BadRequest
        );
    }

    #[test]
    fn a_second_sync_is_refused_while_one_runs() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("work");
        init(&root.join("repo"));
        let sha = "a".repeat(40);
        let mut handler = test_handler(&root);
        handler
            .begin(
                1,
                WORKDIR,
                &format!("{SYNC_REF_PREFIX}{LABEL}"),
                Some(&sha),
                &sha,
                1,
            )
            .unwrap();
        handler.chunk(1, b"x").unwrap();
        let job = handler.end(1).unwrap();
        assert_eq!(
            begin_error(
                &mut handler,
                WORKDIR,
                &format!("{SYNC_REF_PREFIX}{LABEL}"),
                Some(&sha),
                &sha,
                1
            )
            .kind,
            SyncFailureKind::BadRequest
        );
        drop(job);
    }

    #[test]
    fn commit_ids_are_exactly_40_or_64_hex_digits() {
        assert!(is_commit_id(&"a".repeat(40)));
        assert!(is_commit_id(&"A".repeat(64)));
        for bad in ["", "abc", &"a".repeat(39), &"g".repeat(40), &"a".repeat(41)] {
            assert!(!is_commit_id(bad), "{bad}");
        }
    }
}
