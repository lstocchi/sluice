//! The on-disk state layout.
//!
//! Sluice honors the XDG base directories when they are set: `config.toml`
//! under `$XDG_CONFIG_HOME/sluice`, cached images and kernels under
//! `$XDG_CACHE_HOME/sluice`, and sandboxes and secrets under
//! `$XDG_STATE_HOME/sluice`. The supervisor's PID file uses
//! `$XDG_RUNTIME_DIR/sluice` when it is available. Any directory whose
//! variable is unset falls back to `~/.sluice`, so without XDG variables
//! everything lives in that one directory as before. `--home` or
//! `$SLUICE_HOME` puts everything under one explicit root.

use anyhow::{Context as _, Result, bail};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::util::user_home;

/// Sluice's directories, with the derived paths the rest of the crate
/// uses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SluiceHome {
    config: PathBuf,
    cache: PathBuf,
    state: PathBuf,
    /// `$XDG_RUNTIME_DIR/sluice` when set; the state directory otherwise.
    runtime: Option<PathBuf>,
    /// The single root `--home`/`$SLUICE_HOME` selected, if any. The
    /// detached supervisor is spawned with the same value.
    root: Option<PathBuf>,
}

/// Device names Windows reserves in every directory, compared against the
/// part of a name before its first `.`.
const RESERVED_WINDOWS_NAMES: [&str; 22] = [
    "aux", "con", "nul", "prn", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

impl SluiceHome {
    /// Uses `root` for every directory, without creating or canonicalizing
    /// it. This is the `--home` / `$SLUICE_HOME` layout.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            config: root.clone(),
            cache: root.clone(),
            state: root.clone(),
            runtime: None,
            root: Some(root),
        }
    }

    /// Resolves the home from an explicit override, then `$SLUICE_HOME`
    /// (both single-root), then the XDG base directories, each defaulting
    /// to `~/.sluice`. The directories are created on first use by the
    /// writers, not here.
    pub fn discover(override_dir: Option<PathBuf>) -> Result<Self> {
        if let Some(root) = override_dir {
            return Ok(Self::new(root));
        }
        if let Some(root) = nonempty_path(std::env::var_os("SLUICE_HOME")) {
            return Ok(Self::new(root));
        }
        let home = user_home()?;
        Ok(Self::layout_from(&home, |var| std::env::var_os(var)))
    }

    /// The layout for `home`, reading base directories through `get`.
    /// Absolute paths only: the XDG spec says a relative value is invalid
    /// and must be treated as unset, which falls back to `~/.sluice`.
    fn layout_from(home: &Path, get: impl Fn(&str) -> Option<OsString>) -> Self {
        let legacy = home.join(".sluice");
        Self {
            config: xdg_base(&get, "XDG_CONFIG_HOME", &legacy),
            cache: xdg_base(&get, "XDG_CACHE_HOME", &legacy),
            state: xdg_base(&get, "XDG_STATE_HOME", &legacy),
            runtime: xdg_path(get("XDG_RUNTIME_DIR")).map(|dir| dir.join("sluice")),
            root: None,
        }
    }

    /// The explicit single root, when the layout came from `--home` or
    /// `$SLUICE_HOME`. The supervisor child is spawned with this value so
    /// it resolves the same directories as the caller.
    #[must_use]
    pub fn root_override(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.config.join("config.toml")
    }

    #[must_use]
    pub fn images_dir(&self) -> PathBuf {
        self.cache.join("images")
    }

    #[must_use]
    pub fn kernels_dir(&self) -> PathBuf {
        self.cache.join("kernels")
    }

    #[must_use]
    pub fn sandboxes_dir(&self) -> PathBuf {
        self.state.join("sandboxes")
    }

    #[must_use]
    pub fn secrets_dir(&self) -> PathBuf {
        self.state.join("secrets")
    }

    /// The directory of one sandbox. The name is validated before it gets
    /// here, so it is always one path component.
    #[must_use]
    pub fn sandbox_dir(&self, name: &str) -> PathBuf {
        self.sandboxes_dir().join(name)
    }

    #[must_use]
    pub fn sandbox_toml(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("sandbox.toml")
    }

    #[must_use]
    pub fn work_image(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("work.img")
    }

    /// The temporary bundle one sync builds and sends. It lives beside the
    /// sandbox state and is deleted when the run ends.
    #[must_use]
    pub fn sync_bundle(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("sync.bundle")
    }

    #[must_use]
    pub fn root_image(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("root.img")
    }

    /// ext4kit's sidecar beside the work image, as it names it.
    #[must_use]
    pub fn work_sidecar(&self, name: &str) -> PathBuf {
        PathBuf::from(format!(
            "{}.ext4kit-tracked",
            self.work_image(name).display()
        ))
    }

    #[must_use]
    pub fn supervisor_socket(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("supervisor.sock")
    }

    /// The directory for the supervisor's runtime files. It lives in
    /// `$XDG_RUNTIME_DIR` when XDG provides one, otherwise it is the
    /// sandbox directory itself.
    #[must_use]
    pub fn supervisor_dir(&self, name: &str) -> PathBuf {
        self.runtime
            .as_ref()
            .unwrap_or(&self.state)
            .join("sandboxes")
            .join(name)
    }

    /// The supervisor's PID file. It lives in the runtime directory when
    /// XDG provides one, otherwise beside the sandbox.
    #[must_use]
    pub fn supervisor_pid(&self, name: &str) -> PathBuf {
        self.supervisor_dir(name).join("supervisor.pid")
    }

    #[must_use]
    pub fn gvproxy_config(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("gvproxy.yaml")
    }

    #[must_use]
    pub fn gvproxy_qemu_socket(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("gvproxy.sock")
    }

    /// The endpoint the VMM child connects to when the guest opens the
    /// channel; the supervisor listens here.
    #[must_use]
    pub fn guest_socket(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("guest.sock")
    }

    #[must_use]
    pub fn gvproxy_services_socket(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("gvproxy-services.sock")
    }

    #[must_use]
    pub fn logs_dir(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("logs")
    }

    #[must_use]
    pub fn gvproxy_log(&self, name: &str) -> PathBuf {
        self.logs_dir(name).join("gvproxy.log")
    }

    #[must_use]
    pub fn vmm_log(&self, name: &str) -> PathBuf {
        self.logs_dir(name).join("vmm.log")
    }

    /// The console and VMM output of `rm`'s recovery boot.
    #[must_use]
    pub fn recovery_log(&self, name: &str) -> PathBuf {
        self.logs_dir(name).join("recovery.log")
    }

    /// The lock `__vmm` holds for the VM's lifetime, so two VMMs cannot
    /// attach the same disks read-write at once.
    #[must_use]
    pub fn vmm_lock(&self, name: &str) -> PathBuf {
        self.sandbox_dir(name).join("vmm.lock")
    }

    #[must_use]
    pub fn supervisor_log(&self, name: &str) -> PathBuf {
        self.logs_dir(name).join("supervisor.log")
    }

    #[must_use]
    pub fn console_log(&self, name: &str) -> PathBuf {
        self.logs_dir(name).join("console.log")
    }

    #[must_use]
    pub fn agent_log(&self, name: &str) -> PathBuf {
        self.logs_dir(name).join("agent.log")
    }

    #[must_use]
    pub fn egress_log(&self, name: &str) -> PathBuf {
        self.logs_dir(name).join("egress.log")
    }

    /// Rejects a sandbox name that is not a single, safe path component.
    /// The CLI accepts names that already satisfy this set; the check runs
    /// again at every boundary so a hand-edited state directory cannot
    /// escape the sandboxes root.
    pub fn validate_name(name: &str) -> Result<()> {
        if name.is_empty() {
            bail!("sandbox name cannot be empty");
        }
        if name.len() > 64 {
            bail!("sandbox name is longer than 64 characters: {name}");
        }
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            bail!("sandbox name cannot be empty");
        };
        if !first.is_ascii_alphanumeric() {
            bail!("sandbox name must start with a letter or digit: {name}");
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            bail!("sandbox name may contain only letters, digits, '-', '_' and '.': {name}");
        }
        if name.ends_with('.') {
            bail!("sandbox name cannot end with '.': {name}");
        }
        // Windows resolves these device names in every directory and even
        // with an extension (`con.txt`), so `sandboxes/con` fails with a
        // confusing Win32 error rather than creating a directory. Reject
        // them on every platform so the same name means the same thing.
        let stem = name
            .split_once('.')
            .map_or(name, |(stem, _)| stem)
            .to_ascii_lowercase();
        if RESERVED_WINDOWS_NAMES.contains(&stem.as_str()) {
            bail!("sandbox name '{name}' is a reserved Windows device name");
        }
        Ok(())
    }

    /// Whether a sandbox directory exists, regardless of whether its
    /// `sandbox.toml` is complete.
    #[must_use]
    pub fn sandbox_exists(&self, name: &str) -> bool {
        self.sandbox_dir(name).exists()
    }

    /// Creates the directories sluice writes to.
    pub fn ensure_layout(&self) -> Result<()> {
        let mut dirs = vec![
            self.config.clone(),
            self.images_dir(),
            self.kernels_dir(),
            self.sandboxes_dir(),
            self.secrets_dir(),
        ];
        if let Some(runtime) = &self.runtime {
            dirs.push(runtime.join("sandboxes"));
        }
        for dir in dirs {
            std::fs::create_dir_all(&dir)
                .with_context(|| format!("cannot create {}", dir.display()))?;
        }
        Ok(())
    }
}

/// A non-empty path, whether absolute or relative. Used for `$SLUICE_HOME`,
/// which keeps its historical single-root behavior.
fn nonempty_path(value: Option<OsString>) -> Option<PathBuf> {
    value.filter(|value| !value.is_empty()).map(PathBuf::from)
}

/// An absolute, non-empty path. A relative XDG value is invalid and is
/// ignored, as the spec requires.
fn xdg_path(value: Option<OsString>) -> Option<PathBuf> {
    nonempty_path(value).filter(|path| path.is_absolute())
}

/// `$VAR/sluice` when `VAR` is an absolute, non-empty path, otherwise the
/// legacy `~/.sluice` root. Keeping the XDG directories opt-in preserves
/// the historical layout as the default.
fn xdg_base(get: &impl Fn(&str) -> Option<OsString>, var: &str, legacy: &Path) -> PathBuf {
    xdg_path(get(var)).map_or_else(|| legacy.to_path_buf(), |base| base.join("sluice"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use tempfile::TempDir;

    fn get_from(values: Vec<(&'static str, PathBuf)>) -> impl Fn(&str) -> Option<OsString> {
        move |var| {
            values
                .iter()
                .find(|(name, _)| *name == var)
                .map(|(_, path)| path.clone().into_os_string())
        }
    }

    #[test]
    fn xdg_layout_splits_config_cache_state_and_runtime() {
        let temp = TempDir::new().unwrap();
        let home = temp.path().join("home");
        let config = temp.path().join("config");
        let cache = temp.path().join("cache");
        let state = temp.path().join("state");
        let runtime = temp.path().join("runtime");

        let sluice = SluiceHome::layout_from(
            &home,
            get_from(vec![
                ("XDG_CONFIG_HOME", config.clone()),
                ("XDG_CACHE_HOME", cache.clone()),
                ("XDG_STATE_HOME", state.clone()),
                ("XDG_RUNTIME_DIR", runtime.clone()),
            ]),
        );

        assert_eq!(sluice.config_path(), config.join("sluice/config.toml"));
        assert_eq!(sluice.images_dir(), cache.join("sluice/images"));
        assert_eq!(sluice.kernels_dir(), cache.join("sluice/kernels"));
        assert_eq!(sluice.sandboxes_dir(), state.join("sluice/sandboxes"));
        assert_eq!(sluice.secrets_dir(), state.join("sluice/secrets"));
        assert_eq!(
            sluice.supervisor_pid("demo"),
            runtime.join("sluice/sandboxes/demo/supervisor.pid")
        );
    }

    #[test]
    fn the_legacy_home_is_the_default_and_relative_values_are_ignored() {
        let temp = TempDir::new().unwrap();
        let home = temp.path().join("home");
        let legacy = home.join(".sluice");
        let sluice = SluiceHome::layout_from(
            &home,
            get_from(vec![
                ("XDG_CONFIG_HOME", PathBuf::from("relative")),
                ("XDG_CACHE_HOME", PathBuf::new()),
            ]),
        );

        assert_eq!(sluice.config_path(), legacy.join("config.toml"));
        assert_eq!(sluice.images_dir(), legacy.join("images"));
        assert_eq!(sluice.sandboxes_dir(), legacy.join("sandboxes"));
        // Without a runtime directory the PID file falls back to the state tree.
        assert_eq!(
            sluice.supervisor_pid("demo"),
            legacy.join("sandboxes/demo/supervisor.pid")
        );
    }

    #[test]
    fn only_a_single_root_is_reported_for_the_supervisor_child() {
        assert_eq!(
            SluiceHome::new("/state").root_override(),
            Some(Path::new("/state"))
        );
        let temp = TempDir::new().unwrap();
        let xdg = SluiceHome::layout_from(
            temp.path(),
            get_from(vec![("XDG_RUNTIME_DIR", temp.path().join("run"))]),
        );
        assert_eq!(xdg.root_override(), None);
        assert_eq!(
            xdg.supervisor_pid("demo"),
            temp.path().join("run/sluice/sandboxes/demo/supervisor.pid")
        );
    }

    #[test]
    fn a_single_root_keeps_every_directory_together() {
        let sluice = SluiceHome::new("/state");
        assert_eq!(sluice.config_path(), Path::new("/state/config.toml"));
        assert_eq!(sluice.images_dir(), Path::new("/state/images"));
        assert_eq!(sluice.kernels_dir(), Path::new("/state/kernels"));
        assert_eq!(sluice.sandboxes_dir(), Path::new("/state/sandboxes"));
        assert_eq!(sluice.secrets_dir(), Path::new("/state/secrets"));
        assert_eq!(
            sluice.supervisor_pid("demo"),
            Path::new("/state/sandboxes/demo/supervisor.pid")
        );
    }

    #[test]
    fn names_that_are_safe_path_components_pass() {
        for name in ["demo", "demo-2", "a_b.c", "A1", "console", "com0", "lpt0"] {
            assert!(SluiceHome::validate_name(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn windows_device_names_are_refused() {
        for name in [
            "con", "CON", "nul", "aux", "prn", "com1", "COM9", "lpt1", "con.txt", "nul.1",
        ] {
            assert!(SluiceHome::validate_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn traversal_and_separators_are_refused() {
        for name in [
            "", ".", "..", "../x", "a/b", r"a\b", "-demo", ".demo", "demo.", "démo",
        ] {
            assert!(SluiceHome::validate_name(name).is_err(), "{name}");
        }
        let long = "a".repeat(65);
        assert!(SluiceHome::validate_name(&long).is_err());
    }

    #[test]
    fn derived_paths_stay_under_the_root() {
        let home = SluiceHome::new("/state");
        assert_eq!(
            home.sandbox_toml("demo"),
            Path::new("/state/sandboxes/demo/sandbox.toml")
        );
        assert_eq!(
            home.work_image("demo"),
            Path::new("/state/sandboxes/demo/work.img")
        );
    }
}
