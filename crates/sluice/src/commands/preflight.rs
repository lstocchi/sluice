//! `sluice preflight`: what is installed, what is missing, and which parts
//! are not wired yet.
//!
//! A check that cannot be answered before its step lands is reported as a
//! warning with the reason, never as a silent pass. Failures are things
//! every command needs (git, the linked ext4kit API, a writable state
//! root); they make the command exit non-zero. Nothing external is
//! required: `images pull` imports through the same linked API.

use std::fmt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::context::Context;

/// The outcome of one check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

impl Status {
    const fn tag(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// One line of the report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
}

impl Check {
    fn new(name: &str, status: Status, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_owned(),
            status,
            detail: detail.into(),
        }
    }
}

/// The whole report.
#[derive(Debug)]
pub struct Report {
    checks: Vec<Check>,
}

impl Report {
    #[cfg(test)]
    #[must_use]
    pub fn checks(&self) -> &[Check] {
        &self.checks
    }

    /// No failure means the implemented commands can run. Warnings do not
    /// make the report unhealthy.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.failures() == 0
    }

    /// The number of checks that block the implemented commands.
    #[must_use]
    pub fn failures(&self) -> usize {
        self.count(Status::Fail)
    }

    fn count(&self, status: Status) -> usize {
        self.checks
            .iter()
            .filter(|check| check.status == status)
            .count()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sluice preflight\n")?;
        let width = self
            .checks
            .iter()
            .map(|check| check.name.len())
            .max()
            .unwrap_or(0);
        for check in &self.checks {
            writeln!(
                f,
                "[{}] {:<width$}  {}",
                check.status.tag(),
                check.name,
                check.detail
            )?;
        }
        write!(
            f,
            "{} ok, {} warning(s), {} failure(s)",
            self.count(Status::Ok),
            self.count(Status::Warn),
            self.count(Status::Fail)
        )
    }
}

/// Runs every check. Order is deliberate: platform and storage first, then
/// the tools the commands shell out to, then the pieces of later steps.
pub fn run(ctx: &Context) -> Report {
    let mut checks = vec![
        platform_check(),
        state_check(ctx),
        config_check(ctx),
        git_check(),
        ext4kit_check(ctx),
        gvproxy_check(),
        egress_check(ctx),
        secrets_check(),
        images_check(ctx),
        sandboxes_check(ctx),
    ];
    checks.shrink_to_fit();
    Report { checks }
}

fn platform_check() -> Check {
    Check::new(
        "platform",
        Status::Ok,
        format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
    )
}

fn state_check(ctx: &Context) -> Check {
    let root = ctx.home.sandboxes_dir();
    let probe = root.join(".preflight-write-test");
    let result = std::fs::create_dir_all(&root)
        .and_then(|()| std::fs::write(&probe, b"probe"))
        .and_then(|()| std::fs::remove_file(&probe));
    match result {
        Ok(()) => Check::new(
            "state",
            Status::Ok,
            format!("{} is writable", root.display()),
        ),
        Err(error) => Check::new(
            "state",
            Status::Fail,
            format!("{} is not writable: {error}", root.display()),
        ),
    }
}

fn config_check(ctx: &Context) -> Check {
    let count = ctx.config.agents.len();
    if count == 0 {
        Check::new(
            "config",
            Status::Warn,
            format!(
                "{} defines no agents; add one or `new` cannot run",
                ctx.home.config_path().display()
            ),
        )
    } else {
        Check::new(
            "config",
            Status::Ok,
            format!("{count} agent(s); CPU, memory and work-disk size are per sandbox"),
        )
    }
}

fn git_check() -> Check {
    match Command::new("git")
        .arg("--version")
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            Check::new("git", Status::Ok, version)
        }
        Ok(output) => Check::new(
            "git",
            Status::Fail,
            format!("git --version exited with {}", output.status),
        ),
        Err(error) => Check::new(
            "git",
            Status::Fail,
            format!("cannot run git: {error}; repository discovery and refs need it"),
        ),
    }
}

fn ext4kit_check(ctx: &Context) -> Check {
    match ctx.ext4kit.check() {
        Ok(()) => Check::new(
            "ext4kit",
            Status::Ok,
            "work disks, snapshots, syncs and base-image imports are linked in",
        ),
        Err(error) => Check::new("ext4kit", Status::Fail, format!("{error:#}")),
    }
}

fn gvproxy_check() -> Check {
    match find_in_search_path(GVPROXY_NAMES) {
        Some(path) => {
            let version = Command::new(&path)
                .arg("-version")
                .stdin(Stdio::null())
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
                .filter(|version| !version.is_empty())
                .unwrap_or_else(|| "version unknown".to_owned());
            Check::new(
                "gvproxy",
                Status::Ok,
                format!(
                    "{} ({version}); the #687 filter is probed when a sandbox starts",
                    path.display()
                ),
            )
        }
        None => Check::new(
            "gvproxy",
            Status::Warn,
            "gvproxy not found; networking needs a #687 build (step 4)",
        ),
    }
}

fn egress_check(ctx: &Context) -> Check {
    use crate::egress::Policy;
    let mut allowed = 0usize;
    let mut disabled = 0usize;
    let mut sample: Option<String> = None;
    for (id, agent) in &ctx.config.agents {
        match Policy::parse(&agent.egress) {
            Ok(policy) if policy.is_disabled() => disabled += 1,
            Ok(policy) => {
                allowed += policy.patterns().len();
                if sample.is_none()
                    && let Some(first) = policy.patterns().first()
                {
                    sample = Some(first.source().to_owned());
                }
            }
            Err(error) => {
                return Check::new("egress", Status::Fail, format!("agents.{id}: {error:#}"));
            }
        }
    }
    let example = sample.map_or_else(String::new, |source| format!(" (e.g. {source})"));
    Check::new(
        "egress",
        Status::Ok,
        format!("{allowed} allow pattern(s){example}; {disabled} agent(s) with filtering off"),
    )
}

fn secrets_check() -> Check {
    #[cfg(windows)]
    {
        Check::new(
            "secrets",
            Status::Ok,
            "DPAPI (current user, sluice/v1 entropy)",
        )
    }
    #[cfg(not(windows))]
    {
        Check::new(
            "secrets",
            Status::Warn,
            "no secret backend on this platform yet; --env values will be refused",
        )
    }
}

fn images_check(ctx: &Context) -> Check {
    let mut count = 0;
    if let Ok(entries) = std::fs::read_dir(ctx.home.images_dir()) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().ends_with(".img") {
                count += 1;
            }
        }
    }
    if count == 0 {
        Check::new(
            "images",
            Status::Warn,
            "no cached root images; run `sluice images pull <agent>` (a local Podman/Docker image is imported without the network)",
        )
    } else {
        Check::new(
            "images",
            Status::Ok,
            format!("{count} cached root image(s)"),
        )
    }
}

fn sandboxes_check(ctx: &Context) -> Check {
    match ctx.store.list() {
        Ok(sandboxes) => Check::new(
            "sandboxes",
            Status::Ok,
            format!("{} sandbox(es)", sandboxes.len()),
        ),
        Err(error) => Check::new("sandboxes", Status::Fail, format!("{error:#}")),
    }
}

#[cfg(windows)]
const GVPROXY_NAMES: &[&str] = &["gvproxy.exe", "gvproxy"];
#[cfg(not(windows))]
const GVPROXY_NAMES: &[&str] = &["gvproxy"];

fn find_in_search_path(names: &[&str]) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map_or_else(Vec::new, |path| std::env::split_paths(&path).collect());
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        dirs.push(parent.to_path_buf());
    }
    find_in_dirs(names, &dirs)
}

fn find_in_dirs(names: &[&str], dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::fixture;
    use tempfile::TempDir;

    #[test]
    fn the_report_covers_the_tools_and_the_later_steps() {
        let fixture = fixture();
        let report = run(&fixture.ctx);
        let names: Vec<&str> = report
            .checks()
            .iter()
            .map(|check| check.name.as_str())
            .collect();
        for expected in [
            "platform",
            "state",
            "config",
            "git",
            "ext4kit",
            "gvproxy",
            "egress",
            "secrets",
            "images",
            "sandboxes",
        ] {
            assert!(names.contains(&expected), "missing {expected}: {names:?}");
        }
        let text = report.to_string();
        assert!(text.starts_with("sluice preflight"), "{text}");
        assert!(text.contains("warning(s)"), "{text}");
    }

    #[test]
    fn the_fixture_is_healthy_where_git_and_ext4kit_are_faked() {
        let fixture = fixture();
        // The fake ext4kit check always succeeds; git is required by the
        // fixture itself. Only the tools this step owns are asserted.
        let report = run(&fixture.ctx);
        let check = |name: &str| {
            report
                .checks()
                .iter()
                .find(|check| check.name == name)
                .unwrap()
        };
        assert_eq!(check("config").status, Status::Ok);
        assert_eq!(check("images").status, Status::Ok);
        assert_eq!(check("sandboxes").status, Status::Ok);
        assert_eq!(check("ext4kit").status, Status::Ok);
    }

    #[test]
    fn a_broken_image_importer_does_not_fail_preflight() {
        // `images pull` checks the importer itself when it runs. Nothing
        // else depends on it, so preflight must stay healthy.
        let mut fixture = fixture();
        fixture.ctx.images = Box::new(crate::ext4kit::FakeImagePuller::failing("offline"));
        let report = run(&fixture.ctx);
        let check = report
            .checks()
            .iter()
            .find(|check| check.name == "ext4kit")
            .unwrap();
        assert_eq!(check.status, Status::Ok, "{}", check.detail);
        assert!(report.is_healthy());
    }

    #[test]
    fn statuses_render_and_failures_make_the_report_unhealthy() {
        let report = Report {
            checks: vec![
                Check::new("a", Status::Ok, "fine"),
                Check::new("b", Status::Warn, "later"),
                Check::new("c", Status::Fail, "broken"),
            ],
        };
        let text = report.to_string();
        assert!(text.contains("[ok] a"), "{text}");
        assert!(text.contains("[warn] b"), "{text}");
        assert!(text.contains("[fail] c"), "{text}");
        assert!(text.contains("1 ok, 1 warning(s), 1 failure(s)"), "{text}");
        assert!(!report.is_healthy());
        assert_eq!(report.failures(), 1);
    }

    #[test]
    fn search_paths_find_libraries_and_ignore_missing_ones() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        assert_eq!(find_in_dirs(&["gvproxy"], std::slice::from_ref(&dir)), None);
        std::fs::write(dir.join("gvproxy"), b"x").unwrap();
        assert_eq!(
            find_in_dirs(&["gvproxy"], std::slice::from_ref(&dir)),
            Some(dir.join("gvproxy"))
        );
    }
}
