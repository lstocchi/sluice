//! `sandbox.toml`: everything needed to run and review one sandbox.
//!
//! The file holds references to secrets, never values. It is the
//! source of truth for the mapping table, the ext4kit label and the
//! resources the VMM child gets.

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::label;
use crate::paths::SluiceHome;
use crate::util::{
    atomic_write, normalize_credential_guest, normalize_image_path, require_work_target,
    targets_overlap,
};

/// One sandbox as persisted in `sandboxes/<name>/sandbox.toml`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Sandbox {
    pub name: String,
    /// `<sanitized-name>-<6 hex>`; unique per incarnation.
    pub label: String,
    /// The agent registry id.
    pub agent: String,
    /// The `--agent-tag` override, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_tag: Option<String>,
    /// The fully resolved OCI image reference.
    pub image: String,
    /// The work image's filesystem UUID as 32 lower-case hex digits, the
    /// compact form `blkid` hyphenates. The guest compares it against the
    /// mounted superblock (`sluice.work_uuid`) so it never formats a
    /// different disk.
    pub work_uuid: String,
    pub created_unix: u64,
    /// Whether the tracked baseline included gitignored files. A sync
    /// cannot reproduce such a baseline (a working-tree capture never
    /// contains ignored files), so it is refused for these sandboxes.
    #[serde(default)]
    pub include_ignored: bool,
    pub resources: Resources,
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub secrets: StoredSecrets,
}

/// Host→image mapping as created by `sluice new`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Folder {
    /// Normalized host directory.
    pub host: String,
    /// Absolute target inside the work disk, e.g. `/work/src`.
    pub target: String,
    /// Normalized repository root containing `host`.
    pub repo: String,
}

/// CPU, memory and work-disk size requested for the sandbox.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Resources {
    pub cpu: u8,
    pub mem_mib: u32,
    pub size_mib: u32,
}

/// Secret references, never values.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct StoredSecrets {
    #[serde(default)]
    pub env: Vec<EnvSecret>,
    #[serde(default)]
    pub credentials: Vec<CredentialRef>,
}

/// An environment variable whose value lives in the secret store.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EnvSecret {
    pub key: String,
    /// The secret store key, e.g. `sandbox/demo/env/ANTHROPIC_API_KEY`.
    pub store_key: String,
}

/// A host credential file copied to a guest tmpfs at boot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CredentialRef {
    pub host: String,
    pub guest: String,
}

impl Sandbox {
    /// Checks the invariants every reader relies on. Runs on load as well
    /// as before a write, so a hand-edited file cannot produce a mapping
    /// outside the work disk or a label that is not ref-safe.
    pub fn validate(&self) -> Result<()> {
        SluiceHome::validate_name(&self.name)?;
        validate_label(&self.label)?;
        validate_work_uuid(&self.work_uuid)?;
        if self.agent.is_empty() {
            bail!("sandbox agent cannot be empty");
        }
        if self.image.is_empty() {
            bail!("sandbox image cannot be empty");
        }
        if self.resources.cpu == 0 {
            bail!("sandbox resources.cpu must be at least 1");
        }
        if self.resources.mem_mib < 256 {
            bail!("sandbox resources.mem_mib must be at least 256");
        }
        if self.resources.size_mib < 16 {
            bail!("sandbox resources.size_mib must be at least 16");
        }
        if self.folders.is_empty() {
            bail!("sandbox must map at least one folder");
        }
        // The targets are compared in normalized form, so `"/work/src"`
        // and `"/work/src/"` collide and no target may nest inside another.
        // This mirrors what `new` enforces before it writes the file.
        let mut targets: Vec<String> = Vec::with_capacity(self.folders.len());
        for folder in &self.folders {
            if !Path::new(&folder.host).is_absolute() {
                bail!("folder host must be absolute: {}", folder.host);
            }
            if !Path::new(&folder.repo).is_absolute() {
                bail!("folder repo must be absolute: {}", folder.repo);
            }
            let target = normalize_image_path(&folder.target)?;
            require_work_target(&target)?;
            if let Some(existing) = targets
                .iter()
                .find(|existing| targets_overlap(existing, &target))
            {
                bail!("folder targets overlap: {existing} and {target}");
            }
            targets.push(target);
        }
        for env in &self.secrets.env {
            if env.store_key.is_empty() {
                bail!("secret {} has an empty store key", env.key);
            }
        }
        for credentials in &self.secrets.credentials {
            if !Path::new(&credentials.host).is_absolute() {
                bail!("credential host must be absolute: {}", credentials.host);
            }
            normalize_credential_guest(&credentials.guest).with_context(|| {
                format!(
                    "invalid credential guest path in sandbox.toml: {}",
                    credentials.guest
                )
            })?;
        }
        Ok(())
    }
}

/// The work image's filesystem UUID as `sluice.work_uuid` carries it: 32
/// lower-case hex digits, no hyphens. Also used by the VMM child before the
/// value becomes a kernel argument, because the command line's parser
/// splits on whitespace and anything else could add arguments such as a
/// different `init=`.
pub(crate) fn validate_work_uuid(uuid: &str) -> Result<()> {
    if uuid.len() == 32
        && uuid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Ok(());
    }
    bail!("work_uuid must be 32 lower-case hex digits: {uuid}")
}

/// A label is a git ref component and a directory component.
/// Checks a label is a safe ref component and carries its random suffix.
/// Also used by the VMM child before the label becomes a kernel argument.
pub(crate) fn validate_label(label: &str) -> Result<()> {
    if label.is_empty() || label.len() > 80 {
        bail!("invalid label: {label:?}");
    }
    if label.starts_with('-')
        || label.starts_with('.')
        || label.ends_with('.')
        || label.contains("..")
        || !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("label is not a safe ref component: {label}");
    }
    let Some((base, suffix)) = label.rsplit_once('-') else {
        bail!("label has no random suffix: {label}");
    };
    if base.is_empty() || suffix.len() != label::SUFFIX_BYTES * 2 {
        bail!("label has no six-hex-digit suffix: {label}");
    }
    if !suffix.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("label suffix is not hexadecimal: {label}");
    }
    Ok(())
}

/// Reads and writes sandboxes under the state directory's `sandboxes/`.
#[derive(Clone, Debug)]
pub struct SandboxStore {
    home: SluiceHome,
}

impl SandboxStore {
    #[must_use]
    pub fn new(home: SluiceHome) -> Self {
        Self { home }
    }

    /// Creates the sandbox directory and writes `sandbox.toml`. Fails if
    /// the sandbox already exists.
    pub fn create(&self, sandbox: &Sandbox) -> Result<()> {
        sandbox.validate()?;
        let dir = self.home.sandbox_dir(&sandbox.name);
        if self.home.sandbox_toml(&sandbox.name).exists() {
            bail!("sandbox '{}' already exists", sandbox.name);
        }
        fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let text = toml::to_string_pretty(sandbox)?;
        atomic_write(&self.home.sandbox_toml(&sandbox.name), text.as_bytes())
    }

    /// Loads and validates one sandbox.
    pub fn load(&self, name: &str) -> Result<Sandbox> {
        SluiceHome::validate_name(name)?;
        let path = self.home.sandbox_toml(name);
        let text =
            fs::read_to_string(&path).with_context(|| format!("no sandbox named '{name}'"))?;
        let sandbox: Sandbox = toml::from_str(&text)
            .with_context(|| format!("invalid sandbox state in {}", path.display()))?;
        if sandbox.name != name {
            bail!(
                "{} describes sandbox '{}', not '{name}'",
                path.display(),
                sandbox.name
            );
        }
        sandbox.validate()?;
        Ok(sandbox)
    }

    /// Every complete sandbox, sorted by name. An interrupted `new` can
    /// leave a directory without `sandbox.toml`; such directories are
    /// skipped rather than turned into a load error for every command.
    pub fn list(&self) -> Result<Vec<Sandbox>> {
        let dir = self.home.sandboxes_dir();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", dir.display()));
            }
        };
        let mut sandboxes = Vec::new();
        for entry in entries {
            let entry = entry.with_context(|| format!("cannot read {}", dir.display()))?;
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if SluiceHome::validate_name(&name).is_err() {
                continue;
            }
            if !self.home.sandbox_toml(&name).exists() {
                continue;
            }
            sandboxes.push(self.load(&name)?);
        }
        sandboxes.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(sandboxes)
    }

    /// Removes the sandbox directory recursively, plus the runtime
    /// directory that holds its PID file when `$XDG_RUNTIME_DIR` set one.
    pub fn delete(&self, name: &str) -> Result<()> {
        SluiceHome::validate_name(name)?;
        let dir = self.home.sandbox_dir(name);
        let runtime_dir = self.home.supervisor_dir(name);
        // Best-effort: it is the sandbox directory itself unless XDG gave
        // a runtime directory, and a leftover empty directory is harmless.
        if runtime_dir != dir {
            let _ = fs::remove_dir_all(&runtime_dir);
        }
        match fs::remove_dir_all(&dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("cannot remove {}", dir.display())),
        }
    }

    /// Whether any sandbox's sanitized name equals `candidate`'s. `new`
    /// refuses the collision after sanitizing.
    pub fn has_equivalent_name(&self, candidate: &str) -> Result<bool> {
        let wanted = label::sanitize(candidate)?;
        Ok(self
            .list()?
            .iter()
            .any(|sandbox| label::sanitize(&sandbox.name).is_ok_and(|name| name == wanted)))
    }

    /// Existing labels, used to keep a freshly generated one unique.
    pub fn labels(&self) -> Result<Vec<String>> {
        Ok(self
            .list()?
            .into_iter()
            .map(|sandbox| sandbox.label)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sandbox(name: &str, label: &str) -> Sandbox {
        let host = std::env::temp_dir().join("sluice-state-test");
        let host = host.display().to_string();
        Sandbox {
            name: name.to_owned(),
            label: label.to_owned(),
            agent: "claude-code".to_owned(),
            agent_tag: None,
            image: "ghcr.io/x/y:1".to_owned(),
            work_uuid: "0123456789abcdef0123456789abcdef".to_owned(),
            created_unix: 1,
            include_ignored: false,
            resources: Resources {
                cpu: 4,
                mem_mib: 4096,
                size_mib: 2048,
            },
            folders: vec![Folder {
                host: host.clone(),
                target: "/work/src".to_owned(),
                repo: host,
            }],
            secrets: StoredSecrets::default(),
        }
    }

    #[test]
    fn a_sandbox_round_trips_through_toml() {
        let temp = TempDir::new().unwrap();
        let home = SluiceHome::new(temp.path());
        let store = SandboxStore::new(home.clone());
        let mut original = sandbox("demo", "demo-3f9a1c");
        original.secrets.env.push(EnvSecret {
            key: "ANTHROPIC_API_KEY".to_owned(),
            store_key: "sandbox/demo/env/ANTHROPIC_API_KEY".to_owned(),
        });
        store.create(&original).unwrap();
        let loaded = store.load("demo").unwrap();
        assert_eq!(loaded.name, original.name);
        assert_eq!(loaded.label, original.label);
        assert_eq!(loaded.secrets, original.secrets);
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn duplicate_targets_and_unsafe_labels_are_refused() {
        let mut duplicate = sandbox("demo", "demo-3f9a1c");
        duplicate.folders.push(duplicate.folders[0].clone());
        assert!(duplicate.validate().is_err());

        for bad in [
            "demo",
            "demo-xyzxyz",
            "demo-12345",
            "-demo-123456",
            "a..b-123456",
        ] {
            let mut candidate = sandbox("demo", "demo-3f9a1c");
            candidate.label = bad.to_owned();
            assert!(candidate.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn hand_edited_mappings_cannot_nest_or_escape_their_confinement() {
        // The mount point is the image root, not a folder target.
        let mut root = sandbox("demo", "demo-3f9a1c");
        root.folders[0].target = "/work".to_owned();
        assert!(root.validate().is_err());

        let mut nested = sandbox("demo", "demo-3f9a1c");
        nested.folders[0].target = "/work/src".to_owned();
        nested.folders.push(Folder {
            host: nested.folders[0].host.clone(),
            target: "/work/src/nested".to_owned(),
            repo: nested.folders[0].repo.clone(),
        });
        assert!(nested.validate().is_err());

        let mut trailed = sandbox("demo", "demo-3f9a1c");
        trailed.folders.push(Folder {
            host: trailed.folders[0].host.clone(),
            target: "/work/src/".to_owned(),
            repo: trailed.folders[0].repo.clone(),
        });
        assert!(trailed.validate().is_err());

        let mut escaped = sandbox("demo", "demo-3f9a1c");
        escaped.secrets.credentials.push(CredentialRef {
            host: escaped.folders[0].host.clone(),
            guest: "/run/sluice/../etc/shadow".to_owned(),
        });
        assert!(escaped.validate().is_err());

        let mut valid = sandbox("demo", "demo-3f9a1c");
        valid.secrets.credentials.push(CredentialRef {
            host: valid.folders[0].host.clone(),
            guest: "/run/sluice/claude/.credentials.json".to_owned(),
        });
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn incomplete_directories_are_skipped_by_list() {
        let temp = TempDir::new().unwrap();
        let home = SluiceHome::new(temp.path());
        let store = SandboxStore::new(home.clone());
        fs::create_dir_all(home.sandbox_dir("partial")).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(store.load("partial").is_err());
    }

    #[test]
    fn sanitized_name_collisions_are_detected() {
        let temp = TempDir::new().unwrap();
        let home = SluiceHome::new(temp.path());
        let store = SandboxStore::new(home);
        store.create(&sandbox("demo", "demo-3f9a1c")).unwrap();
        assert!(store.has_equivalent_name("Demo").unwrap());
        assert!(!store.has_equivalent_name("demo2").unwrap());
    }

    #[test]
    fn missing_sandboxes_are_reported_by_name() {
        let temp = TempDir::new().unwrap();
        let store = SandboxStore::new(SluiceHome::new(temp.path()));
        let error = store.load("nope").unwrap_err().to_string();
        assert!(error.contains("no sandbox named 'nope'"), "{error}");
    }
}
