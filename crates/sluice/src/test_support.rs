//! Shared fixtures for the unit tests: a temporary state root, a real git
//! repository, a cached root image and fake ext4kit/secret/supervisor
//! backends.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::TempDir;

use crate::commands::new::{self, NewOptions};
use crate::config::Config;
use crate::context::Context;
use crate::ext4kit::{FakeImagePuller, FakeSnapshotter, FakeWorkDiskBuilder};
use crate::paths::SluiceHome;
use crate::repo::tests::init_repo;
use crate::secrets::InMemorySecretStore;
use crate::state::SandboxStore;
use crate::supervisor::FakeProbe;
use crate::supervisor::vmm::FakeRecoveryBoot;

pub const TEST_CONFIG: &str = r#"
[defaults]
freeze_host_timeout_ms = 30000
freeze_guest_deadline_ms = 45000

[agents.test]
image = "example.invalid/test:1"
command = ["agent"]
egress = []
"#;

pub struct Fixture {
    /// Held so the directory outlives the fixture.
    pub temp: TempDir,
    pub home: SluiceHome,
    pub repo: PathBuf,
    /// The cached root image the fixture's config points at.
    pub cache: PathBuf,
    /// The fake backend inside `ctx`, kept to inspect its recorded calls.
    pub ext4kit: Arc<FakeWorkDiskBuilder>,
    /// The fake image puller inside `ctx`, kept to inspect its recorded calls.
    pub images: Arc<FakeImagePuller>,
    /// The fake store inside `ctx`, kept to inspect stored values.
    pub secrets: Arc<InMemorySecretStore>,
    pub ctx: Context,
}

pub fn fixture() -> Fixture {
    let temp = TempDir::new().unwrap();
    let home = SluiceHome::new(temp.path().join("state"));
    home.ensure_layout().unwrap();
    let repo = init_repo(&temp.path().join("repo"));
    fs::write(repo.join("file.txt"), b"hello").unwrap();
    let cache = home.images_dir().join("test-1.img");
    fs::write(&cache, vec![7u8; 64 * 1024]).unwrap();
    let config = Config::parse(TEST_CONFIG).unwrap();
    let ext4kit = Arc::new(FakeWorkDiskBuilder::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let images = Arc::new(FakeImagePuller::new());
    let ctx = Context {
        home: home.clone(),
        config,
        store: SandboxStore::new(home.clone()),
        ext4kit: Box::new(ext4kit.clone()),
        images: Box::new(images.clone()),
        secrets: Box::new(secrets.clone()),
        supervisor: Box::new(FakeProbe::stopped()),
        snapshotter: Box::new(FakeSnapshotter::new()),
        recovery: Box::new(FakeRecoveryBoot::new()),
    };
    Fixture {
        temp,
        home,
        repo,
        cache,
        ext4kit,
        images,
        secrets,
        ctx,
    }
}

/// `HOST:/work/src` for the fixture repository.
pub fn options_for(repo: &Path, name: &str) -> NewOptions {
    NewOptions {
        name: name.to_owned(),
        agent: "test".to_owned(),
        folders: vec![format!("{}:/work/src", repo.display())],
        ..NewOptions::default()
    }
}

/// Creates a fixture and one completed sandbox in it.
pub fn fixture_with_sandbox(name: &str) -> Fixture {
    let fixture = fixture();
    new::run(&fixture.ctx, &options_for(&fixture.repo, name)).unwrap();
    fixture
}

/// Retries `attempt` until it succeeds, then fails the test after a while.
///
/// The file-lock tests expect the kernel to report a lock free as soon as
/// the handle drops. A test running in parallel can fork in that window:
/// the child inherits the descriptor (`O_CLOEXEC` closes it at `exec`) and
/// keeps the lock alive until it execs, which the kernel cannot tell apart
/// from a live holder. The window is short, so retry instead of racing it.
pub fn retry_until_ok<T>(what: &str, mut attempt: impl FnMut() -> anyhow::Result<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match attempt() {
            Ok(value) => return value,
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "{what} still failed after 5s: {error:#}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixture_keeps_its_directory_alive() {
        let fixture = fixture();
        assert!(fixture.temp.path().is_dir());
        assert!(fixture.home.sandboxes_dir().is_dir());
    }
}
