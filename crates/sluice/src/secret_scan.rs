//! The per-snapshot secret scan (D4).
//!
//! Sluice knows every literal value it injected into the guest; the agent
//! can still copy one into `/work`, where it would become a git object in
//! the user's repository. Every snapshot therefore scans the blobs it
//! published for the literal values, their base64 encodings and their
//! URL-encoded forms. A hit is a loud warning in the snapshot output,
//! before the user reviews the diff.
//!
//! What counts as an encoding: standard RFC 4648 base64 (`+` and `/`),
//! with and without padding. URL-safe base64 (`-`/`_`) and whitespace-
//! wrapped base64 are not matched. Percent-encoding uses upper-case RFC
//! 3986 hex; the form-encoding spellings (`+` for a space, lower-case hex)
//! are not matched.
//!
//! The scan only reads through git, and never prints the value.

use anyhow::{Context as _, Result, bail};
use std::fmt;
use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// Values shorter than this are not scanned: they match everywhere and
/// cannot be meaningfully distinguished from normal content.
pub const MIN_SECRET_BYTES: usize = 8;

/// Blobs larger than this are not read; a secret inside one is reported
/// as unscanned rather than silently ignored.
pub const MAX_SCAN_BLOB_BYTES: u64 = 8 * 1024 * 1024;

/// One value sluice injected into the guest.
#[derive(Clone, Eq, PartialEq)]
pub struct SecretValue {
    /// A non-secret name for the warning: the environment variable or the
    /// guest credential path.
    pub label: String,
    pub value: Vec<u8>,
}

/// Renders the label but never the value, so an accidental `{:?}` on the
/// driver or the scan never leaks a secret into a log.
impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretValue")
            .field("label", &self.label)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl SecretValue {
    #[must_use]
    pub fn new(label: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
        }
    }
}

/// Which encoding of the value matched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Form {
    Literal,
    Base64,
    UrlEncoded,
}

impl Form {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::Base64 => "base64",
            Self::UrlEncoded => "URL-encoded",
        }
    }
}

/// A published blob that carries a secret. One hit per value and path,
/// even when several encodings of that value appear in it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hit {
    /// The non-secret name of the matched value.
    pub label: String,
    /// Every encoding of the value found in the blob.
    pub forms: Vec<Form>,
    pub repository: String,
    /// Repository-relative path of the blob.
    pub path: String,
}

/// One repository pair to scan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepoRef {
    pub root: String,
    pub base: String,
    pub head: String,
}

/// What the scan covered and what it found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub hits: Vec<Hit>,
    /// Blobs that were read.
    pub blobs: usize,
    /// Blobs skipped as too large, with their repository and path.
    pub skipped: Vec<String>,
    /// Repositories or blobs the scan could not read.
    pub errors: Vec<String>,
}

impl Report {
    /// The warning block for the snapshot output; empty when clean.
    #[must_use]
    pub fn render(&self) -> Vec<String> {
        self.render_hits(
            "warning: a secret was copied into the work disk and published:",
            "the snapshot is in your repository's objects; treat the secret as \
             compromised and rotate it before sharing the review",
        )
    }

    /// The warning block for a sync's pending changes, before anything is
    /// sent to the guest.
    #[must_use]
    pub fn render_pending(&self) -> Vec<String> {
        self.render_hits(
            "warning: a secret from the host is in the changes a sync would send:",
            "treat the secret as compromised and rotate it before sharing the review",
        )
    }

    fn render_hits(&self, heading: &str, advice: &str) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.hits.is_empty() {
            lines.push(heading.to_owned());
            for hit in &self.hits {
                let forms = hit
                    .forms
                    .iter()
                    .map(|form| form.label())
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(format!(
                    "  {} ({forms}) in {} at {}",
                    hit.label, hit.repository, hit.path
                ));
            }
            lines.push(advice.to_owned());
        }
        for skipped in &self.skipped {
            lines.push(format!("note: not scanned (over the size cap): {skipped}"));
        }
        for error in &self.errors {
            lines.push(format!("warning: the secret scan could not run: {error}"));
        }
        lines
    }
}

/// Scans the blobs `base..head` added, copied or modified in every
/// repository. Deleted blobs cannot leak anything and are skipped.
#[must_use]
pub fn scan(repositories: &[RepoRef], secrets: &[SecretValue]) -> Report {
    let needles = needles(secrets);
    let mut report = Report::default();
    if needles.is_empty() {
        return report;
    }
    for repository in repositories {
        let blobs = match changed_blobs(repository) {
            Ok(blobs) => blobs,
            Err(error) => {
                report
                    .errors
                    .push(format!("{}: {error:#}", repository.root));
                continue;
            }
        };
        scan_blobs_of(&repository.root, &blobs, &needles, &mut report);
    }
    report
}

/// Scans a known list of `(path, blob)` pairs, without diffing any
/// refs. A sync uses it for the blobs its captured `wip` commit changed,
/// before the commit is ever sent to the guest.
#[must_use]
pub fn scan_blobs(repository: &str, blobs: &[(String, String)], secrets: &[SecretValue]) -> Report {
    let needles = needles(secrets);
    let mut report = Report::default();
    if needles.is_empty() {
        return report;
    }
    let blobs: Vec<ChangedBlob> = blobs
        .iter()
        .map(|(path, sha)| ChangedBlob {
            sha: sha.clone(),
            path: path.clone(),
        })
        .collect();
    scan_blobs_of(repository, &blobs, &needles, &mut report);
    report
}

/// The literal and encoded forms of every value worth scanning.
fn needles(secrets: &[SecretValue]) -> Vec<(String, Form, Vec<u8>)> {
    secrets
        .iter()
        .filter(|secret| secret.value.len() >= MIN_SECRET_BYTES)
        .flat_map(|secret| {
            forms(&secret.value)
                .into_iter()
                .map(move |(form, needle)| (secret.label.clone(), form, needle))
        })
        .collect()
}

/// Checks every blob in `blobs` for the needles, filling `report`.
fn scan_blobs_of(
    root: &str,
    blobs: &[ChangedBlob],
    needles: &[(String, Form, Vec<u8>)],
    report: &mut Report,
) {
    if blobs.is_empty() {
        return;
    }
    // A header-only pass first: an oversized blob is skipped without git
    // decompressing it into this process.
    let mut checker = match CatFile::open(root, true) {
        Ok(checker) => checker,
        Err(error) => {
            report.errors.push(format!("{root}: {error:#}"));
            return;
        }
    };
    let mut readable: Vec<&ChangedBlob> = Vec::new();
    for blob in blobs {
        match checker.header(&blob.sha) {
            Ok(Some((kind, _))) if kind != "blob" => {
                report.errors.push(format!(
                    "{root} at {}: the path is a {kind}, not a blob",
                    blob.path
                ));
            }
            Ok(Some((_, size))) if size > MAX_SCAN_BLOB_BYTES => {
                report
                    .skipped
                    .push(format!("{} in {root} ({size} bytes)", blob.path));
            }
            Ok(Some(_)) => readable.push(blob),
            Ok(None) => {
                report.errors.push(format!(
                    "{root} at {}: the blob is missing at head",
                    blob.path
                ));
            }
            Err(error) => {
                report.errors.push(format!("{root}: {error:#}"));
                return;
            }
        }
    }
    if readable.is_empty() {
        return;
    }
    // The header pass is over; reap it before starting the content pass so
    // only one cat-file child is alive at a time.
    drop(checker);
    let mut reader = match CatFile::open(root, false) {
        Ok(reader) => reader,
        Err(error) => {
            report.errors.push(format!("{root}: {error:#}"));
            return;
        }
    };
    for blob in readable {
        let content = match reader.read_blob(&blob.sha) {
            Ok(Some(content)) => content,
            Ok(None) => {
                report.errors.push(format!(
                    "{root} at {}: the blob is missing at head",
                    blob.path
                ));
                continue;
            }
            Err(error) => {
                // The batch protocol is out of step after an I/O error;
                // stop here instead of attributing later blobs to this path.
                report
                    .errors
                    .push(format!("{root} at {}: {error:#}", blob.path));
                return;
            }
        };
        report.blobs += 1;
        record_hits(needles, &content, root, &blob.path, report);
    }
}

/// Appends one hit per matching value, carrying every encoding that
/// matched: a blob holding both the literal and its base64 must not warn
/// twice.
fn record_hits(
    needles: &[(String, Form, Vec<u8>)],
    content: &[u8],
    root: &str,
    path: &str,
    report: &mut Report,
) {
    let mut matched: Vec<(&str, Vec<Form>)> = Vec::new();
    for (label, form, needle) in needles {
        if !contains(content, needle) {
            continue;
        }
        match matched.iter_mut().find(|(existing, _)| *existing == label) {
            Some((_, forms)) => {
                if !forms.contains(form) {
                    forms.push(*form);
                }
            }
            None => matched.push((label, vec![*form])),
        }
    }
    for (label, forms) in matched {
        report.hits.push(Hit {
            label: label.to_owned(),
            forms,
            repository: root.to_owned(),
            path: path.to_owned(),
        });
    }
}

/// A blob `base..head` added, copied, renamed or modified.
struct ChangedBlob {
    /// Addresses the blob at head. Hex, so it needs no quoting in the
    /// batch protocol and survives any file name.
    sha: String,
    /// Repository-relative path, for the warning. Lossy: a non-UTF-8 name
    /// is still scanned through its SHA; only its display is approximate.
    path: String,
}

fn changed_blobs(repository: &RepoRef) -> Result<Vec<ChangedBlob>> {
    let output = git(
        repository,
        &[
            "diff",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-ext-diff",
            // `T` covers a symlink replaced by a regular file (or vice
            // versa), whose new blob still needs scanning.
            "--diff-filter=AMRCT",
            &repository.base,
            &repository.head,
        ],
    )?;
    let mut fields = output.split(|byte| *byte == 0);
    let mut blobs = Vec::new();
    while let Some(header) = fields.next() {
        if header.is_empty() {
            continue;
        }
        let header = String::from_utf8_lossy(header);
        let mut parts = header.trim_start_matches(':').split(' ');
        let (Some(_old_mode), Some(new_mode), Some(_old_sha), Some(new_sha), Some(status)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        // A rename or copy carries the source path before the destination.
        let destination = if status.starts_with(['R', 'C']) {
            fields.next();
            fields.next()
        } else {
            fields.next()
        };
        let Some(destination) = destination else {
            break;
        };
        // A gitlink is a commit in another repository; its contents are
        // not part of this work disk.
        if new_mode != "160000" {
            blobs.push(ChangedBlob {
                sha: new_sha.to_owned(),
                path: String::from_utf8_lossy(destination).into_owned(),
            });
        }
    }
    Ok(blobs)
}

/// One long-lived `git cat-file` child: `--batch-check` answers headers
/// only, `--batch` also streams the object contents. One process per
/// repository replaces one per blob, and the header carries the size, so
/// an oversized blob is never decompressed.
struct CatFile {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl CatFile {
    fn open(root: &str, check_only: bool) -> Result<Self> {
        let mode = if check_only {
            "--batch-check"
        } else {
            "--batch"
        };
        let mut child = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["cat-file", mode])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Nothing reads stderr; a full pipe would stall the child.
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("cannot start git cat-file in {root}"))?;
        let stdin = child
            .stdin
            .take()
            .context("git cat-file left no standard input")?;
        let stdout = child
            .stdout
            .take()
            .context("git cat-file left no standard output")?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    /// Sends one object name and parses its header. `Ok(None)` means git
    /// reported the object missing. Only hex SHAs are sent, so the line
    /// protocol can never be split by a file name.
    fn header(&mut self, sha: &str) -> Result<Option<(String, u64)>> {
        writeln!(self.stdin, "{sha}")?;
        self.stdin.flush()?;
        let mut line = String::new();
        if self.stdout.read_line(&mut line)? == 0 {
            bail!("git cat-file {sha} ended unexpectedly");
        }
        let line = line.trim_end_matches(['\n', '\r']);
        let mut fields = line.split(' ');
        let _subject = fields.next();
        let kind = fields.next().unwrap_or_default();
        if kind == "missing" {
            return Ok(None);
        }
        let Some(size) = fields.next().and_then(|size| size.parse::<u64>().ok()) else {
            bail!("unexpected git cat-file header: {line}");
        };
        Ok(Some((kind.to_owned(), size)))
    }

    /// Reads one blob's contents; the caller has already seen its header
    /// size through a `--batch-check` process.
    fn read_blob(&mut self, sha: &str) -> Result<Option<Vec<u8>>> {
        match self.header(sha)? {
            None => Ok(None),
            Some((kind, size)) if kind != "blob" => {
                self.drain(size)?;
                bail!("{sha} is a {kind}, not a blob");
            }
            Some((_, size)) => Ok(Some(self.body(size)?)),
        }
    }

    fn body(&mut self, size: u64) -> Result<Vec<u8>> {
        let size = usize::try_from(size).context("the blob size does not fit in memory")?;
        let mut blob = vec![0; size];
        self.stdout.read_exact(&mut blob)?;
        self.expect_separator()?;
        Ok(blob)
    }

    /// Consumes a refused object's contents and its trailing newline.
    fn drain(&mut self, size: u64) -> Result<()> {
        let mut sink = std::io::sink();
        std::io::copy(&mut self.stdout.by_ref().take(size), &mut sink)?;
        self.expect_separator()
    }

    fn expect_separator(&mut self) -> Result<()> {
        let mut newline = [0u8; 1];
        self.stdout.read_exact(&mut newline)?;
        if newline[0] != b'\n' {
            bail!("unexpected git cat-file separator");
        }
        Ok(())
    }
}

impl Drop for CatFile {
    fn drop(&mut self) {
        // An unanswered `cat-file` would otherwise wait on stdin forever.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn git(repository: &RepoRef, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(&repository.root)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot run git in {}", repository.root))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("git {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(output.stdout)
}

/// Every encoding the scan looks for: the literal value, base64 with and
/// without padding, and the URL-encoded form.
fn forms(value: &[u8]) -> Vec<(Form, Vec<u8>)> {
    let padded = base64(value);
    let mut unpadded = padded.clone();
    while unpadded.last() == Some(&b'=') {
        unpadded.pop();
    }
    let mut forms: Vec<(Form, Vec<u8>)> = Vec::new();
    // An encoding that leaves the bytes unchanged (a value with only
    // unreserved characters is its own URL encoding, a 3-byte multiple has
    // no padding) would only duplicate the same hit.
    for (form, needle) in [
        (Form::Literal, value.to_vec()),
        (Form::Base64, padded),
        (Form::Base64, unpadded),
        (Form::UrlEncoded, url_encode(value)),
    ] {
        if !forms.iter().any(|(_, existing)| existing == &needle) {
            forms.push((form, needle));
        }
    }
    forms
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    let Some(&first) = needle.first() else {
        return false;
    };
    // Check the first byte before comparing a whole window; this skips
    // almost every position on multi-megabyte blobs.
    let Some(last_start) = haystack.len().checked_sub(needle.len()) else {
        return false;
    };
    (0..=last_start)
        .any(|start| haystack[start] == first && &haystack[start..start + needle.len()] == needle)
}

/// Standard base64 with padding. Hand-rolled to avoid a dependency for one
/// encoding.
fn base64(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b1 = chunk.first().copied().unwrap_or(0);
        let b2 = chunk.get(1).copied().unwrap_or(0);
        let b3 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[usize::from(b1 >> 2)]);
        out.push(ALPHABET[usize::from(((b1 & 0x03) << 4) | (b2 >> 4))]);
        out.push(if chunk.len() > 1 {
            ALPHABET[usize::from(((b2 & 0x0f) << 2) | (b3 >> 6))]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[usize::from(b3 & 0x3f)]
        } else {
            b'='
        });
    }
    out
}

/// RFC 3986 percent-encoding of everything outside the unreserved set.
fn url_encode(bytes: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(bytes.len() * 3);
    for byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(*byte);
        } else {
            out.push(b'%');
            out.push(HEX[usize::from(byte >> 4)]);
            out.push(HEX[usize::from(byte & 0x0f)]);
        }
    }
    out
}

/// The scan's target from the snapshot report: every repository that
/// published, with its base ref resolved from git.
pub fn published_repositories(
    repositories: &[(String, String)],
    label: &str,
) -> (Vec<RepoRef>, Vec<String>) {
    let mut refs = Vec::new();
    let mut errors = Vec::new();
    for (root, head) in repositories {
        let base = crate::repo::refs_for_label(Path::new(root), label)
            .ok()
            .and_then(|refs| {
                refs.into_iter()
                    .find(|(name, _)| name.ends_with("/base"))
                    .map(|(name, _)| name)
            });
        match base {
            Some(base) => refs.push(RepoRef {
                root: root.clone(),
                base,
                head: head.clone(),
            }),
            None => errors.push(format!("{root}: the base ref could not be resolved")),
        }
    }
    (refs, errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::tests::{commit_file, head_sha, init_repo, set_ref};
    use tempfile::TempDir;

    const SECRET: &[u8] = b"sk-ant-super-secret-value";

    fn repo_with_base(temp: &TempDir) -> std::path::PathBuf {
        let repo = init_repo(&temp.path().join("repo"));
        commit_file(&repo, "readme.md", b"nothing to see\n");
        let base = head_sha(&repo);
        set_ref(&repo, "refs/ext4kit/demo-3f9a1c/base", &base);
        repo
    }

    fn scan_with(repo: &Path, secret: &[u8]) -> Report {
        let head = head_sha(repo);
        scan(
            &[RepoRef {
                root: repo.display().to_string(),
                base: "refs/ext4kit/demo-3f9a1c/base".to_owned(),
                head,
            }],
            &[SecretValue::new("API_KEY", secret.to_vec())],
        )
    }

    /// Stages everything in `repo` and commits it.
    fn commit_all(repo: &Path) {
        for args in [
            vec!["add", "-A"],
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
    }

    #[test]
    fn a_literal_secret_in_a_new_blob_is_found() {
        let temp = TempDir::new().unwrap();
        let repo = repo_with_base(&temp);
        commit_file(
            &repo,
            "src/settings.json",
            &[b"key=", SECRET, b"\n"].concat(),
        );
        let report = scan_with(&repo, SECRET);
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert_eq!(report.hits[0].label, "API_KEY");
        assert_eq!(report.hits[0].path, "src/settings.json");
        assert_eq!(report.hits[0].forms, vec![Form::Literal]);
        let text = report.render().join("\n");
        assert!(text.contains("API_KEY"), "{text}");
        assert!(!text.contains("super-secret"), "the value leaked: {text}");
    }

    #[test]
    fn a_secret_in_a_path_with_spaces_is_found() {
        let temp = TempDir::new().unwrap();
        let repo = repo_with_base(&temp);
        commit_file(&repo, "my secret.txt", &[b"key=", SECRET, b"\n"].concat());
        let report = scan_with(&repo, SECRET);
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert_eq!(report.hits[0].path, "my secret.txt");
    }

    #[test]
    fn a_secret_in_a_renamed_blob_is_found() {
        let temp = TempDir::new().unwrap();
        let repo = init_repo(&temp.path().join("repo"));
        commit_file(&repo, "old.txt", b"line one\nline two\nline three\n");
        let base = head_sha(&repo);
        set_ref(&repo, "refs/ext4kit/demo-3f9a1c/base", &base);
        std::fs::rename(repo.join("old.txt"), repo.join("new name.txt")).unwrap();
        std::fs::write(
            repo.join("new name.txt"),
            [b"line one\nline two\nline three\nkey=", SECRET, b"\n"].concat(),
        )
        .unwrap();
        commit_all(&repo);

        let report = scan_with(&repo, SECRET);
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert_eq!(report.hits[0].path, "new name.txt");
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_in_a_typechanged_blob_is_found() {
        let temp = TempDir::new().unwrap();
        let repo = init_repo(&temp.path().join("repo"));
        std::fs::write(repo.join("target.txt"), b"target\n").unwrap();
        std::os::unix::fs::symlink("target.txt", repo.join("entry")).unwrap();
        commit_all(&repo);
        let base = head_sha(&repo);
        set_ref(&repo, "refs/ext4kit/demo-3f9a1c/base", &base);
        // Replace the symlink with a regular file: git reports this as `T`.
        std::fs::remove_file(repo.join("entry")).unwrap();
        std::fs::write(repo.join("entry"), [b"key=", SECRET, b"\n"].concat()).unwrap();
        commit_all(&repo);

        let report = scan_with(&repo, SECRET);
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert_eq!(report.hits[0].path, "entry");
    }

    #[test]
    fn one_blob_matching_several_encodings_is_one_hit() {
        let temp = TempDir::new().unwrap();
        let repo = repo_with_base(&temp);
        let secret: &[u8] = b"sk-ant/secret+value=";
        let mut blob = Vec::new();
        blob.extend_from_slice(b"literal=");
        blob.extend_from_slice(secret);
        blob.extend_from_slice(b"\nbase64=");
        blob.extend_from_slice(&base64(secret));
        blob.push(b'\n');
        commit_file(&repo, "both.txt", &blob);

        let head = head_sha(&repo);
        let report = scan(
            &[RepoRef {
                root: repo.display().to_string(),
                base: "refs/ext4kit/demo-3f9a1c/base".to_owned(),
                head,
            }],
            &[SecretValue::new("API_KEY", secret.to_vec())],
        );
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert!(report.hits[0].forms.contains(&Form::Literal), "{report:?}");
        assert!(report.hits[0].forms.contains(&Form::Base64), "{report:?}");
        let text = report.render().join("\n");
        assert_eq!(text.matches("API_KEY").count(), 1, "{text}");
    }

    #[test]
    fn base64_and_url_encoded_forms_are_found() {
        let temp = TempDir::new().unwrap();
        let repo = repo_with_base(&temp);
        // A value with characters outside the unreserved set, so its URL
        // encoding differs from the literal.
        let secret: &[u8] = b"sk-ant/secret+value=";
        commit_file(&repo, "b64.txt", &base64(secret));
        commit_file(&repo, "url.txt", &url_encode(secret));
        let head = head_sha(&repo);
        let report = scan(
            &[RepoRef {
                root: repo.display().to_string(),
                base: "refs/ext4kit/demo-3f9a1c/base".to_owned(),
                head,
            }],
            &[SecretValue::new("API_KEY", secret.to_vec())],
        );
        let forms: Vec<Form> = report
            .hits
            .iter()
            .flat_map(|hit| hit.forms.iter().copied())
            .collect();
        assert!(forms.contains(&Form::Base64), "{report:?}");
        assert!(forms.contains(&Form::UrlEncoded), "{report:?}");
    }

    #[test]
    fn a_secret_already_in_the_base_is_not_reported() {
        let temp = TempDir::new().unwrap();
        let repo = init_repo(&temp.path().join("repo"));
        commit_file(&repo, "old.txt", SECRET);
        let base = head_sha(&repo);
        set_ref(&repo, "refs/ext4kit/demo-3f9a1c/base", &base);
        commit_file(&repo, "readme.md", b"unrelated\n");
        assert_eq!(scan_with(&repo, SECRET).hits.len(), 0);
    }

    #[test]
    fn a_short_value_is_not_scanned() {
        let temp = TempDir::new().unwrap();
        let repo = repo_with_base(&temp);
        commit_file(&repo, "short.txt", b"secret=short\n");
        assert_eq!(scan_with(&repo, b"short").hits.len(), 0);
    }

    #[test]
    fn a_captured_blob_list_is_scanned_without_refs() {
        let temp = TempDir::new().unwrap();
        let repo = repo_with_base(&temp);
        commit_file(
            &repo,
            "src/settings.json",
            &[b"key=", SECRET, b"\n"].concat(),
        );
        let blob = String::from_utf8(
            Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(["rev-parse", "HEAD:src/settings.json"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_owned();
        let report = scan_blobs(
            &repo.display().to_string(),
            &[("src/settings.json".to_owned(), blob)],
            &[SecretValue::new("API_KEY", SECRET.to_vec())],
        );
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert_eq!(report.hits[0].path, "src/settings.json");
        let text = report.render_pending().join("\n");
        assert!(text.contains("changes a sync would send"), "{text}");
        assert!(!text.contains("super-secret"), "the value leaked: {text}");
    }

    #[test]
    fn a_deleted_blob_cannot_leak_and_is_skipped() {
        let temp = TempDir::new().unwrap();
        let repo = init_repo(&temp.path().join("repo"));
        commit_file(&repo, "gone.txt", SECRET);
        let base = head_sha(&repo);
        set_ref(&repo, "refs/ext4kit/demo-3f9a1c/base", &base);
        let output = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rm", "-q", "gone.txt"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let output = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args([
                "-c",
                "user.name=sluice-test",
                "-c",
                "user.email=sluice@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "remove",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(scan_with(&repo, SECRET).hits.len(), 0);
    }

    #[test]
    fn encodings_round_trip_through_their_known_examples() {
        assert_eq!(base64(b"hello"), b"aGVsbG8=".to_vec());
        assert_eq!(base64(b"he"), b"aGU=".to_vec());
        assert_eq!(base64(b"man"), b"bWFu".to_vec());
        assert_eq!(url_encode(b"a b/c"), b"a%20b%2Fc".to_vec());
        assert_eq!(url_encode(b"A-z_0.~"), b"A-z_0.~".to_vec());
        let forms = forms(SECRET);
        assert!(forms.iter().any(|(form, needle)| {
            *form == Form::Base64 && needle == "c2stYW50LXN1cGVyLXNlY3JldC12YWx1ZQ==".as_bytes()
        }));
    }

    #[test]
    fn a_blob_over_the_size_cap_is_reported_as_skipped() {
        let temp = TempDir::new().unwrap();
        let repo = repo_with_base(&temp);
        let cap = usize::try_from(MAX_SCAN_BLOB_BYTES).unwrap();
        let mut big = vec![b'x'; cap + 1];
        big[..SECRET.len()].copy_from_slice(SECRET);
        commit_file(&repo, "big.bin", &big);

        let report = scan_with(&repo, SECRET);
        assert!(report.hits.is_empty(), "{report:?}");
        assert_eq!(report.blobs, 0, "{report:?}");
        assert_eq!(report.skipped.len(), 1, "{report:?}");
        assert!(report.skipped[0].contains("big.bin"), "{report:?}");
    }

    #[test]
    fn an_unresolvable_base_ref_is_a_renderable_error() {
        let temp = TempDir::new().unwrap();
        let repo = repo_with_base(&temp);
        commit_file(&repo, "leak.txt", SECRET);
        let head = head_sha(&repo);
        let report = scan(
            &[RepoRef {
                root: repo.display().to_string(),
                base: "refs/ext4kit/demo-3f9a1c/missing".to_owned(),
                head,
            }],
            &[SecretValue::new("API_KEY", SECRET.to_vec())],
        );
        assert!(report.hits.is_empty(), "{report:?}");
        assert!(!report.errors.is_empty(), "{report:?}");
        let text = report.render().join("\n");
        assert!(text.contains("the secret scan could not run"), "{text}");
    }

    #[test]
    fn a_missing_base_ref_is_an_error_not_a_silent_skip() {
        let (refs, errors) =
            published_repositories(&[("/nowhere".to_owned(), "abc".to_owned())], "demo-3f9a1c");
        assert!(refs.is_empty(), "{refs:?}");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].contains("base ref could not be resolved"),
            "{errors:?}"
        );
    }

    #[test]
    fn debug_never_reveals_the_value() {
        let secret = SecretValue::new("API_KEY", SECRET.to_vec());
        let text = format!("{secret:?}");
        assert!(text.contains("API_KEY"), "{text}");
        assert!(text.contains("<redacted>"), "{text}");
        assert!(!text.contains("super-secret"), "{text}");
    }

    #[test]
    fn published_repositories_resolve_the_base_ref() {
        let temp = TempDir::new().unwrap();
        let repo = repo_with_base(&temp);
        let head = head_sha(&repo);
        let (refs, errors) =
            published_repositories(&[(repo.display().to_string(), head.clone())], "demo-3f9a1c");
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].head, head);
        assert_eq!(refs[0].base, "refs/ext4kit/demo-3f9a1c/base");
    }
}
