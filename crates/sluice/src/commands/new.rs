//! `sluice new`: create a sandbox's state directory, root disk and tracked
//! work disk.
//!
//! Everything is created under `sandboxes/<name>` in the state directory
//! (`$XDG_STATE_HOME/sluice` by default). A failure
//! removes what this run created, except ext4kit's refs: those live in the
//! user's repositories and carry a unique label, so leaving them is safe
//! and they are reported.

use anyhow::{Context as _, Result, bail};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{AgentConfig, Config, cache_name};
use crate::context::Context;
use crate::disk;
use crate::ext4kit::WorkDiskSpec;
use crate::label;
use crate::repo;
use crate::secrets::{env_key, sandbox_prefix};
use crate::state::{CredentialRef, EnvSecret, Folder, Resources, Sandbox, StoredSecrets};
use crate::util::{
    default_work_target, format_mib, last_component, normalize_credential_guest,
    normalize_host_path, now_unix, require_absolute_host, split_folder_spec, targets_overlap,
    work_target,
};

/// CPU count when `--cpu` is omitted.
const DEFAULT_CPU: u8 = 4;
/// Guest memory in MiB when `--mem` is omitted.
const DEFAULT_MEM_MIB: u32 = 4096;

/// The flags of `sluice new`, already parsed by clap.
#[derive(Clone, Debug, Default)]
pub struct NewOptions {
    pub name: String,
    pub agent: String,
    /// `HOST[:/PATH]` entries; `/PATH` names a directory inside the work
    /// disk, so `/app` is stored as `/work/app`.
    pub folders: Vec<String>,
    /// Work-disk size override in GiB.
    pub size_gib: Option<u32>,
    pub cpu: Option<u8>,
    pub mem_mib: Option<u32>,
    /// `KEY` (read from the host) or `KEY=VALUE`.
    pub env: Vec<String>,
    /// Agent image tag override; replaces the configured image's tag.
    pub agent_tag: Option<String>,
    pub include_ignored: bool,
}

/// What `new` created, ready to print.
#[derive(Debug)]
pub struct NewReport {
    name: String,
    agent: String,
    label: String,
    folders: Vec<Folder>,
    cpu: u8,
    mem_mib: u32,
    size_mib: u32,
    state_dir: PathBuf,
}

impl fmt::Display for NewReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "created sandbox '{}' ({}, label {})",
            self.name, self.agent, self.label
        )?;
        for folder in &self.folders {
            writeln!(
                f,
                "  {} → {} (repo {})",
                folder.host, folder.target, folder.repo
            )?;
        }
        writeln!(
            f,
            "resources: {} vCPU, {}, work.img {}",
            self.cpu,
            format_mib(u64::from(self.mem_mib)),
            format_mib(u64::from(self.size_mib))
        )?;
        writeln!(f, "state: {}", self.state_dir.display())?;
        write!(f, "next: sluice start {}", self.name)
    }
}

#[derive(Debug)]
struct PlannedFolder {
    host_path: PathBuf,
    folder: Folder,
}

/// The validated inputs and resolved resources for one `new`.
struct Plan {
    image: String,
    cache: PathBuf,
    folders: Vec<PlannedFolder>,
    env: EnvPlan,
    credentials: Vec<CredentialRef>,
    size_mib: u32,
    cpu: u8,
    mem_mib: u32,
}

/// Creates the sandbox.
pub fn run(ctx: &Context, options: &NewOptions) -> Result<NewReport> {
    let plan = plan(ctx, options)?;
    let label = unique_label(ctx, &options.name, &plan.folders)?;
    let dir = claim_sandbox_dir(ctx, &options.name)?;

    let mut refs_may_exist = false;
    let result = materialize(ctx, options, &plan, &label, &mut refs_may_exist);
    if let Err(error) = result {
        if let Err(cleanup) = ctx.secrets.remove_prefix(&sandbox_prefix(&options.name)) {
            eprintln!("warning: cannot remove the sandbox's secrets: {cleanup}");
        }
        if let Err(cleanup) = fs::remove_dir_all(&dir) {
            eprintln!("warning: cannot remove {}: {cleanup}", dir.display());
        }
        if refs_may_exist {
            eprintln!(
                "warning: ext4kit may have left refs/ext4kit/{label}/ in the source \
                 repositories; they are safe to delete with git update-ref -d"
            );
        }
        return Err(error);
    }

    Ok(NewReport {
        name: options.name.clone(),
        agent: options.agent.clone(),
        label,
        folders: plan
            .folders
            .into_iter()
            .map(|planned| planned.folder)
            .collect(),
        cpu: plan.cpu,
        mem_mib: plan.mem_mib,
        size_mib: plan.size_mib,
        state_dir: dir,
    })
}

fn plan(ctx: &Context, options: &NewOptions) -> Result<Plan> {
    crate::paths::SluiceHome::validate_name(&options.name)?;
    if ctx.store.has_equivalent_name(&options.name)? {
        bail!(
            "a sandbox named '{}' already exists (names are compared after sanitizing)",
            options.name
        );
    }
    if ctx.home.sandbox_exists(&options.name) {
        bail!(
            "{} already exists; remove it first",
            ctx.home.sandbox_dir(&options.name).display()
        );
    }

    let agent = ctx.config.agent(&options.agent)?.clone();
    let image = Config::tagged_image(&agent.image, options.agent_tag.as_deref())?;
    let cache = ctx
        .home
        .images_dir()
        .join(cache_name(&options.agent, &image));
    if !cache.is_file() {
        bail!(
            "the root image for {} at {} is not cached; run `sluice images pull {}` first (it imports from a local Podman/Docker image when present)",
            image,
            cache.display(),
            options.agent
        );
    }
    ctx.ext4kit.check()?;

    let folders = plan_folders(&options.folders)?;
    let env = plan_env(&options.name, &options.env)?;
    for key in &env.explicit {
        eprintln!(
            "warning: --env {key}=VALUE puts the value in shell history; \
             prefer --env {key} and an environment variable"
        );
    }
    let credentials = plan_credentials(&agent)?;

    let size_mib = match options.size_gib {
        Some(size_gib) => size_mib_from_gib(size_gib)?,
        None => estimate_work_size_mib(&folders)?,
    };
    let cpu = options.cpu.unwrap_or(DEFAULT_CPU);
    let mem_mib = options.mem_mib.unwrap_or(DEFAULT_MEM_MIB);
    if cpu == 0 {
        bail!("--cpu must be at least 1");
    }
    if mem_mib < 256 {
        bail!("--mem must be at least 256 MiB");
    }

    Ok(Plan {
        image,
        cache,
        folders,
        env,
        credentials,
        size_mib,
        cpu,
        mem_mib,
    })
}

/// Atomically claims the sandbox directory. Unlike `create_dir_all`,
/// `create_dir` fails when the directory already exists, so only the
/// invocation that created it ever removes it in the rollback below. This
/// matters for two concurrent `new`s of the same name: the loser must not
/// delete the winner's directory or secrets.
fn claim_sandbox_dir(ctx: &Context, name: &str) -> Result<PathBuf> {
    let dir = ctx.home.sandbox_dir(name);
    let parent = ctx.home.sandboxes_dir();
    fs::create_dir_all(&parent).with_context(|| format!("cannot create {}", parent.display()))?;
    match fs::create_dir(&dir) {
        Ok(()) => Ok(dir),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("{} already exists; remove it first", dir.display())
        }
        Err(error) => Err(error).with_context(|| format!("cannot create {}", dir.display())),
    }
}

/// Generates a label that no sandbox and no repository ref already uses.
fn unique_label(ctx: &Context, name: &str, folders: &[PlannedFolder]) -> Result<String> {
    let labels = ctx.store.labels()?;
    let repos: Vec<&str> = folders
        .iter()
        .map(|planned| planned.folder.repo.as_str())
        .collect();
    label::generate(name, label::system_suffix, |candidate| {
        if labels.iter().any(|existing| existing == candidate) {
            return Ok(true);
        }
        for repository in &repos {
            let refs = repo::refs_for_label(Path::new(repository), candidate)
                .with_context(|| format!("cannot check ext4kit refs in {repository}"))?;
            if !refs.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    })
}

/// Writes the root disk, work disk, secrets and `sandbox.toml`, in an
/// order that puts the state file last: its presence means the sandbox is
/// complete.
fn materialize(
    ctx: &Context,
    options: &NewOptions,
    plan: &Plan,
    label: &str,
    refs_may_exist: &mut bool,
) -> Result<()> {
    disk::sparse_copy(&plan.cache, &ctx.home.root_image(&options.name))?;

    let spec = WorkDiskSpec {
        image: ctx.home.work_image(&options.name),
        size_mib: plan.size_mib,
        label: label.to_owned(),
        include_ignored: options.include_ignored,
        folders: plan
            .folders
            .iter()
            .map(|planned| planned.folder.clone())
            .collect(),
    };
    *refs_may_exist = true;
    // The UUID identifies the work filesystem to the guest, so it has to be
    // in `sandbox.toml` before the sandbox counts as complete.
    let work_uuid = ctx.ext4kit.create(&spec)?.work_uuid;

    let mut secret_refs = Vec::with_capacity(plan.env.values.len());
    for (key, value) in &plan.env.values {
        let store_key = env_key(&options.name, key);
        ctx.secrets.put(&store_key, value.as_bytes())?;
        secret_refs.push(EnvSecret {
            key: key.clone(),
            store_key,
        });
    }

    let sandbox = Sandbox {
        name: options.name.clone(),
        label: label.to_owned(),
        agent: options.agent.clone(),
        agent_tag: options.agent_tag.clone(),
        image: plan.image.clone(),
        work_uuid,
        created_unix: now_unix(),
        include_ignored: options.include_ignored,
        resources: Resources {
            cpu: plan.cpu,
            mem_mib: plan.mem_mib,
            size_mib: plan.size_mib,
        },
        folders: plan
            .folders
            .iter()
            .map(|planned| planned.folder.clone())
            .collect(),
        secrets: StoredSecrets {
            env: secret_refs,
            credentials: plan.credentials.clone(),
        },
    };
    ctx.store.create(&sandbox)
}

fn plan_folders(specs: &[String]) -> Result<Vec<PlannedFolder>> {
    if specs.is_empty() {
        bail!("at least one --folder is required");
    }
    let mut planned: Vec<PlannedFolder> = Vec::with_capacity(specs.len());
    let mut hosts = HashSet::new();
    for spec in specs {
        let (host, target) = split_folder_spec(spec);
        if host.is_empty() {
            bail!("--folder {spec} has an empty host path");
        }
        let host_path = PathBuf::from(host);
        require_absolute_host(&host_path)?;
        let host_path = fs::canonicalize(&host_path)
            .with_context(|| format!("cannot resolve the host folder {}", host_path.display()))?;
        let metadata = fs::metadata(&host_path)
            .with_context(|| format!("cannot read {}", host_path.display()))?;
        if !metadata.is_dir() {
            bail!("--folder must name a directory: {}", host_path.display());
        }
        if !hosts.insert(normalize_host_path(&host_path)?) {
            bail!("--folder {} is listed twice", host_path.display());
        }
        let repository = repo::discover_repo(&host_path)?;

        // A target names a guest path without the work disk's mount point;
        // `work_target` places it below that mount point. Omitting the
        // target names the host folder's basename there.
        let name = last_component(&host_path)?;
        let target = match target {
            Some(target) => work_target(target)?.with_context(|| {
                format!(
                    "--folder {spec} needs a directory name: a folder cannot be the \
                     root of the work disk; use {host}:/{name} (the default) or \
                     {host}:/app, for example"
                )
            })?,
            None => default_work_target(name)?,
        };
        for existing in &planned {
            if targets_overlap(&existing.folder.target, &target) {
                bail!(
                    "folder targets overlap: {} and {}; each mapping needs its own directory",
                    existing.folder.target,
                    target
                );
            }
        }
        planned.push(PlannedFolder {
            folder: Folder {
                host: normalize_host_path(&host_path)?,
                target,
                repo: normalize_host_path(&repository)?,
            },
            host_path,
        });
    }
    Ok(planned)
}

struct EnvPlan {
    values: BTreeMap<String, String>,
    explicit: Vec<String>,
}

fn plan_env(name: &str, specs: &[String]) -> Result<EnvPlan> {
    let mut values = BTreeMap::new();
    let mut explicit = Vec::new();
    for spec in specs {
        let (key, value) = match spec.split_once('=') {
            Some((key, value)) => (key, Some(value.to_owned())),
            None => (spec.as_str(), None),
        };
        validate_env_key(key)?;
        // Reject a key the store cannot name before any disk image or git
        // ref exists, instead of failing halfway through `materialize`.
        crate::secrets::validate_key(&env_key(name, key))
            .with_context(|| format!("--env {key} is too long for sandbox '{name}'"))?;
        let value = match value {
            Some(value) => {
                explicit.push(key.to_owned());
                value
            }
            None => std::env::var(key).with_context(|| {
                format!("--env {key} was given without a value and {key} is not set on the host")
            })?,
        };
        if values.insert(key.to_owned(), value).is_some() {
            bail!("--env {key} is specified more than once");
        }
    }
    Ok(EnvPlan { values, explicit })
}

fn validate_env_key(key: &str) -> Result<()> {
    let mut chars = key.chars();
    let valid_start = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if !valid_start || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        bail!("--env variable name is not a shell identifier: {key:?}");
    }
    Ok(())
}

fn plan_credentials(agent: &AgentConfig) -> Result<Vec<CredentialRef>> {
    let Some(credentials) = &agent.credentials else {
        return Ok(Vec::new());
    };
    let host = crate::util::expand_tilde(&credentials.file)?;
    // Canonicalize so `sandbox.toml` does not depend on the working
    // directory `new` (or a later `sluice start`) happens to run in.
    let host = fs::canonicalize(&host).with_context(|| {
        format!(
            "cannot resolve the configured credential file {}; \
             log in on the host or remove agents.*.credentials",
            host.display()
        )
    })?;
    if !host.is_file() {
        bail!(
            "the configured credential file {} is not a file; \
             log in on the host or remove agents.*.credentials",
            host.display()
        );
    }
    let guest = normalize_credential_guest(&credentials.guest)
        .with_context(|| format!("invalid credential guest path: {}", credentials.guest))?;
    Ok(vec![CredentialRef {
        host: normalize_host_path(&host)?,
        guest,
    }])
}

/// Converts the user-facing GiB value into the MiB the disks and state
/// use.
fn size_mib_from_gib(size_gib: u32) -> Result<u32> {
    if size_gib == 0 {
        bail!("work-disk size must be at least 1 GiB");
    }
    size_gib
        .checked_mul(1024)
        .with_context(|| format!("work-disk size {size_gib} GiB is too large"))
}

/// Sizes the work disk from the folders plus headroom. The agent's
/// `node_modules` and `target/` live in the image but are ignored by the
/// snapshot, so the fixed-size image needs room for them.
fn estimate_work_size_mib(folders: &[PlannedFolder]) -> Result<u32> {
    let mut bytes = 0u64;
    let mut stack: Vec<PathBuf> = folders
        .iter()
        .map(|planned| planned.host_path.clone())
        .collect();
    while let Some(dir) = stack.pop() {
        let entries =
            fs::read_dir(&dir).with_context(|| format!("cannot read {}", dir.display()))?;
        for entry in entries {
            let entry = entry.with_context(|| format!("cannot read {}", dir.display()))?;
            // `file_type` does not follow symlinks, so a link loop cannot
            // make this walk unbounded.
            let file_type = entry
                .file_type()
                .with_context(|| format!("cannot stat {}", entry.path().display()))?;
            if file_type.is_dir() {
                // Directory records, names and allocation slack.
                bytes = bytes.saturating_add(4096);
                stack.push(entry.path());
            } else if file_type.is_file() {
                let metadata = entry
                    .metadata()
                    .with_context(|| format!("cannot stat {}", entry.path().display()))?;
                bytes = bytes.saturating_add(metadata.len());
            }
        }
    }
    let used_mib = bytes.div_ceil(1024 * 1024);
    let with_headroom = used_mib
        .saturating_add(used_mib / 4)
        .saturating_add(512)
        .max(1024);
    u32::try_from(with_headroom).with_context(|| {
        format!(
            "the work folders need {with_headroom} MiB, more than the largest supported \
             work disk; pass a smaller --size or map smaller folders"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::Context;
    use crate::ext4kit::{FakeImagePuller, FakeSnapshotter, FakeWorkDiskBuilder};
    use crate::paths::SluiceHome;
    use crate::repo::tests::init_repo;
    use crate::secrets::{InMemorySecretStore, SecretStore};
    use crate::state::SandboxStore;
    use crate::supervisor::FakeProbe;
    use crate::supervisor::vmm::FakeRecoveryBoot;
    use crate::test_support::{TEST_CONFIG, fixture};
    use std::sync::Arc;
    use tempfile::TempDir;

    fn options(repo: &Path, name: &str) -> NewOptions {
        NewOptions {
            name: name.to_owned(),
            agent: "test".to_owned(),
            folders: vec![format!("{}:/work/src", repo.display())],
            cpu: Some(2),
            mem_mib: Some(1024),
            ..NewOptions::default()
        }
    }

    /// Fails on the second `put`, after the first value is stored, so the
    /// rollback has a secret to remove.
    struct FailOnSecondPut {
        inner: Arc<InMemorySecretStore>,
        puts: std::sync::atomic::AtomicUsize,
    }

    impl SecretStore for FailOnSecondPut {
        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            if self.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                self.inner.put(key, value)
            } else {
                bail!("secret store is full")
            }
        }

        fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
            self.inner.get(key)
        }

        fn remove(&self, key: &str) -> Result<()> {
            self.inner.remove(key)
        }

        fn remove_prefix(&self, prefix: &str) -> Result<()> {
            self.inner.remove_prefix(prefix)
        }
    }

    #[test]
    fn new_creates_state_disks_and_a_unique_label() {
        let fixture = fixture();
        let report = run(&fixture.ctx, &options(&fixture.repo, "demo")).unwrap();
        let text = report.to_string();
        assert!(text.contains("created sandbox 'demo'"), "{text}");
        assert!(text.contains("/work/src"), "{text}");

        let sandbox = fixture.ctx.store.load("demo").unwrap();
        assert_eq!(sandbox.resources.cpu, 2);
        assert_eq!(sandbox.resources.mem_mib, 1024);
        assert_eq!(sandbox.folders.len(), 1);
        assert_eq!(sandbox.folders[0].target, "/work/src");
        assert!(sandbox.label.starts_with("demo-"));
        assert_eq!(sandbox.label.len(), "demo-".len() + 6);
        assert!(fixture.home.root_image("demo").is_file());
        assert_eq!(
            fs::read(fixture.home.root_image("demo")).unwrap(),
            fs::read(&fixture.cache).unwrap()
        );
        assert!(fixture.home.work_image("demo").is_file());
        // The UUID the builder returned is what `start` puts on the kernel
        // command line, so it must be in the state file rather than read
        // back out of ext4kit's sidecar.
        assert_eq!(sandbox.work_uuid, crate::ext4kit::FAKE_WORK_UUID);
        let state = fs::read_to_string(fixture.home.sandbox_toml("demo")).unwrap();
        assert!(state.contains("work_uuid"), "{state}");

        let calls = fixture.ext4kit.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].label, sandbox.label);
        assert_eq!(calls[0].size_mib, sandbox.resources.size_mib);
        assert!(calls[0].size_mib >= 1024);
    }

    #[test]
    fn env_values_are_stored_by_reference_without_leaking_into_state() {
        let fixture = fixture();
        let mut options = options(&fixture.repo, "demo");
        options.env = vec!["SLUICE_TEST_KEY=super-secret".to_owned()];
        run(&fixture.ctx, &options).unwrap();

        let sandbox = fixture.ctx.store.load("demo").unwrap();
        assert_eq!(sandbox.secrets.env.len(), 1);
        assert_eq!(sandbox.secrets.env[0].key, "SLUICE_TEST_KEY");
        assert_eq!(
            fixture
                .secrets
                .get(&sandbox.secrets.env[0].store_key)
                .unwrap()
                .as_deref(),
            Some(&b"super-secret"[..])
        );
        let state = fs::read_to_string(fixture.home.sandbox_toml("demo")).unwrap();
        assert!(!state.contains("super-secret"));
    }

    #[test]
    fn new_refuses_a_name_that_is_already_used() {
        let fixture = fixture();
        run(&fixture.ctx, &options(&fixture.repo, "demo")).unwrap();
        let error = run(&fixture.ctx, &options(&fixture.repo, "demo"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("already exists"), "{error}");
    }

    #[test]
    fn an_existing_directory_is_never_reused_or_deleted() {
        let fixture = fixture();
        let dir = fixture.home.sandbox_dir("demo");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("leftover"), b"keep").unwrap();

        let error = run(&fixture.ctx, &options(&fixture.repo, "demo"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("already exists"), "{error}");
        assert_eq!(fs::read(dir.join("leftover")).unwrap(), b"keep");

        // `plan` refuses first; `claim_sandbox_dir` is the guard that
        // catches a directory created between `plan` and the claim, as two
        // concurrent `new`s would.
        let error = claim_sandbox_dir(&fixture.ctx, "demo")
            .unwrap_err()
            .to_string();
        assert!(error.contains("already exists"), "{error}");
        assert_eq!(fs::read(dir.join("leftover")).unwrap(), b"keep");
    }

    #[test]
    fn a_folder_outside_a_repository_is_refused() {
        let fixture = fixture();
        let outside = fixture.temp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let options = NewOptions {
            name: "demo".to_owned(),
            agent: "test".to_owned(),
            folders: vec![outside.display().to_string()],
            ..NewOptions::default()
        };
        let error = run(&fixture.ctx, &options).unwrap_err().to_string();
        assert!(error.contains("not inside a git repository"), "{error}");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_missing_root_image_points_at_images_pull() {
        let fixture = fixture();
        fs::remove_file(&fixture.cache).unwrap();
        let error = run(&fixture.ctx, &options(&fixture.repo, "demo"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("sluice images pull"), "{error}");
    }

    #[test]
    fn an_ext4kit_failure_cleans_the_sandbox_and_secrets() {
        let temp = TempDir::new().unwrap();
        let home = SluiceHome::new(temp.path().join("state"));
        home.ensure_layout().unwrap();
        let repo = init_repo(&temp.path().join("repo"));
        let cache = home.images_dir().join("test-1.img");
        fs::write(&cache, b"root").unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        let ctx = Context {
            home: home.clone(),
            config: Config::parse(TEST_CONFIG).unwrap(),
            store: SandboxStore::new(home.clone()),
            ext4kit: Box::new(FakeWorkDiskBuilder::failing("boom")),
            images: Box::new(FakeImagePuller::new()),
            secrets: Box::new(secrets.clone()),
            supervisor: Box::new(FakeProbe::stopped()),
            snapshotter: Box::new(FakeSnapshotter::new()),
            recovery: Box::new(FakeRecoveryBoot::new()),
        };
        // A secret left behind by an earlier, interrupted run must be
        // removed too, so this assertion is not vacuous.
        secrets.put(&env_key("demo", "STALE"), b"old").unwrap();
        let mut options = options(&repo, "demo");
        options.env = vec!["SLUICE_TEST_KEY=secret".to_owned()];
        let error = run(&ctx, &options).unwrap_err().to_string();
        assert!(error.contains("boom"), "{error}");
        assert!(!home.sandbox_exists("demo"));
        assert!(secrets.is_empty());
    }

    #[test]
    fn a_failure_after_secrets_are_written_rolls_them_back() {
        let fixture = fixture();
        let inner = Arc::new(InMemorySecretStore::new());
        let ctx = Context {
            home: fixture.home.clone(),
            config: Config::parse(TEST_CONFIG).unwrap(),
            store: SandboxStore::new(fixture.home.clone()),
            ext4kit: Box::new(FakeWorkDiskBuilder::new()),
            images: Box::new(FakeImagePuller::new()),
            secrets: Box::new(FailOnSecondPut {
                inner: inner.clone(),
                puts: std::sync::atomic::AtomicUsize::new(0),
            }),
            supervisor: Box::new(FakeProbe::stopped()),
            snapshotter: Box::new(FakeSnapshotter::new()),
            recovery: Box::new(FakeRecoveryBoot::new()),
        };
        let mut options = options(&fixture.repo, "demo");
        options.env = vec!["FIRST=one".to_owned(), "SECOND=two".to_owned()];

        let error = run(&ctx, &options).unwrap_err().to_string();
        assert!(error.contains("secret store is full"), "{error}");
        assert!(inner.is_empty(), "the first secret was not rolled back");
        assert!(!fixture.home.sandbox_exists("demo"));
    }

    #[test]
    fn a_guest_path_is_placed_inside_the_work_disk() {
        let fixture = fixture();
        for (given, stored) in [
            ("/app", "/work/app"),
            ("/app/sub", "/work/app/sub"),
            // A path that merely starts with the mount point is a name of
            // its own, not an already-qualified target.
            ("/workspace", "/work/workspace"),
            // An already-qualified target is kept as it is.
            ("/work/app", "/work/app"),
        ] {
            let planned = plan_folders(&[format!("{}:{given}", fixture.repo.display())]).unwrap();
            assert_eq!(planned[0].folder.target, stored, "{given}");
        }
    }

    #[test]
    fn the_work_disk_root_cannot_be_a_folder_target() {
        let fixture = fixture();
        // The root is the filesystem itself and holds lost+found, so a
        // folder cannot become it.
        for target in ["/", "//", "/work", "/work/"] {
            let spec = format!("{}:{target}", fixture.repo.display());
            let error = plan_folders(std::slice::from_ref(&spec))
                .unwrap_err()
                .to_string();
            assert!(error.contains("root of the work disk"), "{target}: {error}");
            // The message names the offending mapping and suggests the
            // default, without asking the user to know the mount point.
            assert!(error.contains(&format!("--folder {spec}")), "{error}");
            assert!(error.contains(":/repo (the default)"), "{error}");
        }
    }

    #[test]
    fn a_host_folder_named_work_defaults_below_the_mount_point() {
        let fixture = fixture();
        let host = fixture.repo.join("work");
        fs::create_dir(&host).unwrap();
        let planned = plan_folders(&[host.display().to_string()]).unwrap();
        assert_eq!(planned[0].folder.target, "/work/work");
    }

    #[test]
    fn an_empty_folder_host_is_reported_clearly() {
        let error = plan_folders(&[":/work/src".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(error.contains("empty host path"), "{error}");
    }

    #[test]
    fn an_env_key_too_long_for_the_store_fails_before_materializing() {
        let fixture = fixture();
        let mut options = options(&fixture.repo, "demo");
        options.env = vec![format!("{}={}", "K".repeat(100), "value")];
        let error = run(&fixture.ctx, &options).unwrap_err().to_string();
        assert!(error.contains("too long"), "{error}");
        assert!(!fixture.home.sandbox_exists("demo"));
        assert_eq!(fixture.ext4kit.calls().len(), 0);
    }

    #[test]
    fn credentials_are_canonicalized_and_confined_to_run_sluice() {
        let temp = TempDir::new().unwrap();
        let file = temp.path().join("credentials.json");
        fs::write(&file, b"{}").unwrap();
        let mut agent = AgentConfig {
            image: "example.invalid/test:1".to_owned(),
            command: vec!["agent".to_owned()],
            egress: Vec::new(),
            credentials: Some(crate::config::Credentials {
                file: file.display().to_string(),
                guest: "/run/sluice/../etc/shadow".to_owned(),
            }),
        };
        let error = plan_credentials(&agent).unwrap_err().to_string();
        assert!(error.contains("invalid credential guest path"), "{error}");

        agent.credentials.as_mut().unwrap().guest = "/run/sluice/".to_owned();
        assert!(plan_credentials(&agent).is_err());

        agent.credentials.as_mut().unwrap().guest =
            "/run/sluice/claude/.credentials.json".to_owned();
        let refs = plan_credentials(&agent).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].guest, "/run/sluice/claude/.credentials.json");
        assert_eq!(
            refs[0].host,
            normalize_host_path(&fs::canonicalize(&file).unwrap()).unwrap()
        );
    }

    #[test]
    fn overlapping_targets_and_duplicate_folders_are_refused() {
        let fixture = fixture();
        let mut options = options(&fixture.repo, "demo");
        options
            .folders
            .push(format!("{}:/work/src/nested", fixture.repo.display()));
        // Two mappings of the same host are rejected before the overlap check.
        let error = run(&fixture.ctx, &options).unwrap_err().to_string();
        assert!(error.contains("listed twice"), "{error}");

        let nested = fixture.temp.path().join("repo/nested");
        fs::create_dir_all(&nested).unwrap();
        let options = NewOptions {
            name: "demo".to_owned(),
            agent: "test".to_owned(),
            folders: vec![
                format!("{}:/work/repo", fixture.repo.display()),
                format!("{}:/work/repo/nested", nested.display()),
            ],
            ..NewOptions::default()
        };
        let error = run(&fixture.ctx, &options).unwrap_err().to_string();
        assert!(error.contains("overlap"), "{error}");
    }

    #[test]
    fn env_keys_must_be_shell_identifiers() {
        for key in ["", "1KEY", "A-B", "A B"] {
            assert!(validate_env_key(key).is_err(), "{key:?}");
        }
        assert!(validate_env_key("ANTHROPIC_API_KEY").is_ok());
    }

    #[test]
    fn size_estimation_has_generous_headroom() {
        let fixture = fixture();
        let folders = plan_folders(&[fixture.repo.display().to_string()]).unwrap();
        let size = estimate_work_size_mib(&folders).unwrap();
        assert!(size >= 1024, "{size}");
        assert!(size < 2048);
    }

    #[test]
    fn gib_sizes_convert_to_mib() {
        assert_eq!(size_mib_from_gib(2).unwrap(), 2048);
        assert!(size_mib_from_gib(0).is_err());
        assert!(size_mib_from_gib(u32::MAX).is_err());
    }
}
