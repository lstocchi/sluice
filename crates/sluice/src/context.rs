//! The dependencies one CLI invocation needs, assembled in one place so
//! every command is testable with fakes.

use anyhow::Result;
use std::path::PathBuf;

use crate::config::Config;
use crate::ext4kit::{
    Ext4kitImagePuller, Ext4kitSnapshotter, Ext4kitWorkDisk, ImagePuller, Snapshotter,
    WorkDiskBuilder,
};
use crate::paths::SluiceHome;
use crate::secrets::{SecretStore, open_store};
use crate::state::SandboxStore;
use crate::supervisor::vmm::{ExternalRecoveryBoot, RecoveryBoot};
use crate::supervisor::{LocalProbe, SupervisorProbe};

/// Everything a command may touch. Boxed trait objects keep the command
/// signatures free of generics and let tests swap in fakes.
pub struct Context {
    pub home: SluiceHome,
    pub config: Config,
    pub store: SandboxStore,
    pub ext4kit: Box<dyn WorkDiskBuilder>,
    pub images: Box<dyn ImagePuller>,
    pub secrets: Box<dyn SecretStore>,
    pub supervisor: Box<dyn SupervisorProbe>,
    /// The ext4kit snapshot boundary. The supervisor owns the running
    /// guest's snapshots; `rm` uses this for the final snapshot of a
    /// stopped image, where there is nothing to freeze.
    pub snapshotter: Box<dyn Snapshotter>,
    /// `rm`'s recovery boot, which replays a crashed image's journal.
    pub recovery: Box<dyn RecoveryBoot>,
}

impl Context {
    /// Loads the real dependencies for a CLI invocation.
    pub fn load(home_override: Option<PathBuf>) -> Result<Self> {
        let home = SluiceHome::discover(home_override)?;
        let config = Config::load(&home)?;
        let store = SandboxStore::new(home.clone());
        let ext4kit = Box::new(Ext4kitWorkDisk::new());
        let images = Box::new(Ext4kitImagePuller::from_env());
        let secrets = open_store(&home);
        let supervisor = Box::new(LocalProbe::new(home.clone()));
        Ok(Self {
            home,
            config,
            store,
            ext4kit,
            images,
            secrets,
            supervisor,
            snapshotter: Box::new(Ext4kitSnapshotter::new()),
            recovery: Box::new(ExternalRecoveryBoot),
        })
    }
}
