//! `sluice diff`: the reviewed work, straight from git.
//!
//! Review stays in git. Sluice shells
//! `git -C <repo> diff refs/ext4kit/<label>/base refs/ext4kit/<label>/head`,
//! using full ref names so a branch with the same name cannot shadow
//! them, and prints the apply command. It never touches a working tree.

use anyhow::{Context as _, Result, bail};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::context::Context;
use crate::repo;
use crate::state::Sandbox;
use crate::util::{normalize_host_path, shell_quote};

/// Renders the diff of every mapped repository, or of the one containing
/// `path`.
pub fn run(ctx: &Context, name: &str, path: Option<&str>) -> Result<String> {
    let sandbox = ctx.store.load(name)?;
    let selected = selected_repositories(&sandbox, path)?;
    let mut out = String::new();
    writeln!(out, "{} (label {})", sandbox.name, sandbox.label)?;
    for (repository, pathspecs) in selected {
        writeln!(out, "\n== {repository} ==")?;
        let refs = repo::refs_for_label(Path::new(&repository), &sandbox.label)
            .with_context(|| format!("cannot read the ext4kit refs in {repository}"))?;
        let has_head = refs.iter().any(|(refname, _)| refname.ends_with("/head"));
        let has_base = refs.iter().any(|(refname, _)| refname.ends_with("/base"));
        if !has_head || !has_base {
            writeln!(
                out,
                "no snapshots yet; run `sluice snapshot {}`",
                sandbox.name
            )?;
            continue;
        }
        let diff = repo::diff_for_label(Path::new(&repository), &sandbox.label, &pathspecs)?;
        if diff.trim().is_empty() {
            writeln!(out, "no changes between the base and head snapshots")?;
            continue;
        }
        out.push_str(&diff);
        if !diff.ends_with('\n') {
            out.push('\n');
        }
        // The apply hint repeats the reviewed range verbatim: `base..head`
        // covers every snapshot taken during the session, whereas
        // `head~1..head` would drop the earlier ones.
        let root = shell_quote(&repository);
        let label = &sandbox.label;
        writeln!(out, "\napply the head snapshot:")?;
        writeln!(
            out,
            "  git -C {root} diff refs/ext4kit/{label}/base refs/ext4kit/{label}/head"
        )?;
        writeln!(
            out,
            "  git -C {root} diff --binary --no-ext-diff refs/ext4kit/{label}/base \
             refs/ext4kit/{label}/head | git -C {root} apply -3"
        )?;
    }
    Ok(out)
}

/// The repositories to show, each with the pathspecs that restrict it. An
/// empty pathspec list means the whole repository.
fn selected_repositories(
    sandbox: &Sandbox,
    path: Option<&str>,
) -> Result<Vec<(String, Vec<String>)>> {
    let path = match path {
        Some(path) => Some(selection_path(path)?),
        None => None,
    };
    let mut repositories: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for folder in &sandbox.folders {
        let mapped = relative_under(&folder.host, &folder.repo).unwrap_or_default();
        match &path {
            None => {
                repositories.entry(folder.repo.clone()).or_default();
            }
            Some(path) => {
                let Some(rest) = relative_under(path, &folder.host) else {
                    continue;
                };
                let pathspec = match (mapped.is_empty(), rest.is_empty()) {
                    (_, true) => mapped.clone(),
                    (true, false) => rest.clone(),
                    (false, false) => format!("{mapped}/{rest}"),
                };
                repositories
                    .entry(folder.repo.clone())
                    .or_default()
                    .push(pathspec);
            }
        }
    }
    if path.is_some() && repositories.is_empty() {
        bail!(
            "--path must name a folder inside one of the sandbox's mappings; \
             `sluice inspect {}` shows them",
            sandbox.name
        );
    }
    Ok(repositories
        .into_iter()
        .map(|(repository, mut pathspecs)| {
            pathspecs.sort();
            pathspecs.dedup();
            // A path at the mapping root covers the whole repository; an
            // empty pathspec would otherwise be an argument to git.
            if pathspecs.iter().any(String::is_empty) {
                pathspecs.clear();
            }
            (repository, pathspecs)
        })
        .collect())
}

/// Canonicalizes and normalizes a `--path` value, so it compares with the
/// normalized mapping hosts. Unlike `new`'s folder specs, a review path may
/// be relative: `sluice diff demo --path .` resolves against the current
/// directory, as every other CLI expects.
fn selection_path(path: &str) -> Result<String> {
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    resolve_selection_path(path, &cwd)
}

/// [`selection_path`] with the working directory passed in, so the relative
/// case is testable without changing the process-wide directory.
fn resolve_selection_path(path: &str, cwd: &Path) -> Result<String> {
    let path = PathBuf::from(path);
    let path = if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    };
    let path = std::fs::canonicalize(&path)
        .with_context(|| format!("cannot resolve --path {}", path.display()))?;
    normalize_host_path(&path)
}

/// `path` relative to `root` (both normalized, `/`-separated), or `None`
/// when it is outside. An exact match is the empty string.
fn relative_under(path: &str, root: &str) -> Option<String> {
    if path == root {
        return Some(String::new());
    }
    let rest = path.strip_prefix(root)?;
    // "/" is the one normalized root that already ends in the separator.
    let rest = if root == "/" {
        rest
    } else {
        rest.strip_prefix('/')?
    };
    Some(rest.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::tests::{commit_file, head_sha, set_ref};
    use crate::test_support::{fixture, fixture_with_sandbox, options_for};
    use std::fs;
    use std::process::Command;

    /// Creates a sandbox, then publishes its base and a head one commit
    /// later, so the diff has content.
    fn fixture_with_snapshot() -> crate::test_support::Fixture {
        let fixture = fixture();
        crate::commands::new::run(&fixture.ctx, &options_for(&fixture.repo, "demo")).unwrap();
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        commit_file(&fixture.repo, "hello.txt", b"hello\n");
        let head = head_sha(&fixture.repo);
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/base", sandbox.label),
            &head,
        );
        commit_file(&fixture.repo, "hello.txt", b"hello from the agent\n");
        commit_file(&fixture.repo, "sub/agent.txt", b"agent work\n");
        let head = head_sha(&fixture.repo);
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/head", sandbox.label),
            &head,
        );
        fixture
    }

    #[test]
    fn the_diff_comes_from_the_full_ref_names() {
        let fixture = fixture_with_snapshot();
        let text = run(&fixture.ctx, "demo", None).unwrap();
        assert!(text.contains("hello from the agent"), "{text}");
        assert!(text.contains("+hello from the agent"), "{text}");
        assert!(text.contains("apply the head snapshot"), "{text}");
        assert!(
            text.contains("refs/ext4kit/"),
            "the footer names no ref: {text}"
        );
    }

    #[test]
    fn the_apply_hint_covers_the_whole_reviewed_range() {
        let fixture = fixture_with_snapshot();
        let text = run(&fixture.ctx, "demo", None).unwrap();
        assert!(
            text.contains("diff --binary --no-ext-diff refs/ext4kit/"),
            "{text}"
        );
        // `head~1..head` would silently drop everything before the last
        // snapshot of the session.
        assert!(!text.contains("~1"), "{text}");
    }

    #[test]
    fn a_missing_head_says_to_snapshot() {
        let fixture = fixture_with_sandbox("demo");
        let text = run(&fixture.ctx, "demo", None).unwrap();
        assert!(text.contains("no snapshots yet"), "{text}");
        assert!(text.contains("sluice snapshot demo"), "{text}");
    }

    #[test]
    fn an_unchanged_image_reports_no_changes() {
        let fixture = fixture_with_snapshot();
        let sandbox = fixture.ctx.store.load("demo").unwrap();
        let head = head_sha(&fixture.repo);
        set_ref(
            &fixture.repo,
            &format!("refs/ext4kit/{}/base", sandbox.label),
            &head,
        );
        let text = run(&fixture.ctx, "demo", None).unwrap();
        assert!(
            text.contains("no changes between the base and head"),
            "{text}"
        );
        // Nothing to apply, so the apply hint is not printed.
        assert!(!text.contains("apply the head snapshot"), "{text}");
    }

    #[test]
    fn a_path_inside_the_mapping_restricts_the_diff() {
        let fixture = fixture_with_snapshot();
        let path = fixture.repo.display().to_string();
        let text = run(&fixture.ctx, "demo", Some(&path)).unwrap();
        assert!(text.contains("hello from the agent"), "{text}");
    }

    #[test]
    fn a_relative_path_resolves_against_the_working_directory() {
        let fixture = fixture_with_snapshot();
        let resolved = resolve_selection_path("sub", &fixture.repo).unwrap();
        let expected =
            normalize_host_path(&fixture.repo.join("sub").canonicalize().unwrap()).unwrap();
        assert_eq!(resolved, expected);
    }

    #[test]
    fn relative_under_handles_the_filesystem_root() {
        assert_eq!(relative_under("/", "/").as_deref(), Some(""));
        assert_eq!(relative_under("/foo", "/").as_deref(), Some("foo"));
        assert_eq!(relative_under("/foo/bar", "/").as_deref(), Some("foo/bar"));
        assert_eq!(relative_under("/foo/bar", "/foo").as_deref(), Some("bar"));
        assert_eq!(relative_under("/foo", "/foo").as_deref(), Some(""));
        assert_eq!(relative_under("/foobar", "/foo"), None);
        assert_eq!(relative_under("/elsewhere", "/foo"), None);
    }

    #[test]
    fn a_path_outside_every_mapping_is_refused() {
        let fixture = fixture_with_snapshot();
        let outside = fixture.temp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let error = run(&fixture.ctx, "demo", Some(&outside.display().to_string()))
            .unwrap_err()
            .to_string();
        assert!(error.contains("--path must name a folder"), "{error}");
    }

    #[test]
    fn a_pathspec_from_a_subfolder_is_repo_relative() {
        let fixture = fixture_with_snapshot();
        let sub = fixture.repo.join("sub");
        // The fixture maps the repository root, so the pathspec is
        // relative to the repository. Only the subfolder's work is shown.
        let text = run(&fixture.ctx, "demo", Some(&sub.display().to_string())).unwrap();
        assert!(text.contains("agent work"), "{text}");
        assert!(!text.contains("hello from the agent"), "{text}");

        // A branch with the same name as the label must not shadow the
        // ref: create one and check the unrestricted diff is unchanged.
        let label = fixture.ctx.store.load("demo").unwrap().label;
        let output = Command::new("git")
            .arg("-C")
            .arg(&fixture.repo)
            .args(["branch", &label])
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = run(&fixture.ctx, "demo", None).unwrap();
        assert!(text.contains("hello from the agent"), "{text}");
    }
}
