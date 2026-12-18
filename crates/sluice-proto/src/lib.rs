//! Types shared by sluice's processes: the CLI, the per-sandbox supervisor
//! and `sluice-guest`.
//!
//! The types here describe *state*; the length-prefixed JSON framing that
//! carries them over a socket lives in [`channel`], so this crate depends
//! only on `serde` and `serde_json`.

use serde::{Deserialize, Serialize};

pub mod attach;
pub mod channel;
pub mod rpc;

pub use channel::{
    AgentSpec, GuestMode, LogStream, MAX_FRAME_LEN, MAX_SYNC_BUNDLE_BYTES, Message,
    PROTOCOL_VERSION, SYNC_BRANCH, SYNC_CHUNK_BYTES, SYNC_REF_PREFIX, SyncFailureKind, read_frame,
    write_frame,
};

/// The vsock port the guest connects to and the supervisor serves the
/// channel on. The VMM child also writes it into the kernel command line
/// as `sluice.vsock_port`, so both ends read one constant.
pub const GUEST_VSOCK_PORT: u32 = 1024;

/// The guest directory the work disk is mounted at. Folder targets and the
/// agent's working directory are paths below it, and the host maps a target
/// to its image path by stripping this prefix. The guest mounts the disk
/// here and the host stores every target below it, so both ends name the
/// mount point through this constant rather than repeating the literal.
pub const WORK_MOUNT_POINT: &str = "/work";

/// The state of a sandbox's VM, as the supervisor reports it.
///
/// The first three variants are the supervisor's own state; `Crashed` is
/// entered when the VMM child exits in a way its exit-code contract cannot
/// explain (or the guest channel goes silent past its deadline), and
/// `Unknown` means the sandbox exists on disk but no live supervisor could
/// be reached.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    /// No VMM child is running and the work image is expected to be clean.
    #[default]
    Stopped,
    /// A supervisor is starting the VMM child or waiting for the guest's
    /// channel handshake.
    Starting,
    /// The guest channel has completed its handshake.
    Running,
    /// The VMM child exited unexpectedly, or the channel went silent.
    Crashed,
    /// The sandbox is on disk but no supervisor answered.
    Unknown,
}

impl VmState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Crashed => "crashed",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for VmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The state of the agent process inside the guest.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    /// The guest has not reported starting the agent yet.
    #[default]
    NotStarted,
    /// The agent process is running in the guest.
    Running,
    /// The agent exited; the code is the guest's report, if it had one.
    Exited { code: Option<i32> },
    /// No live guest channel is available to ask.
    Unknown,
}

impl AgentState {
    /// The short label used in `sluice list`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::NotStarted => "not-started".to_owned(),
            Self::Running => "running".to_owned(),
            Self::Exited { code: Some(code) } => format!("exited({code})"),
            Self::Exited { code: None } => "exited".to_owned(),
            Self::Unknown => "unknown".to_owned(),
        }
    }
}

/// One host→guest folder mapping as the CLI displays it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MappingView {
    /// The host directory, as recorded in `sandbox.toml`.
    pub host: String,
    /// The mount point inside the work disk, e.g. `/work/src`.
    pub target: String,
    /// The repository root that receives the `refs/ext4kit/<label>` refs.
    pub repo: String,
}

/// A point-in-time view of one sandbox, returned by the supervisor for
/// `list` and `inspect`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SandboxStatus {
    pub name: String,
    pub agent: String,
    pub label: String,
    pub vm: VmState,
    pub agent_state: AgentState,
    pub mappings: Vec<MappingView>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_states_round_trip_through_json() {
        for state in [
            VmState::Stopped,
            VmState::Starting,
            VmState::Running,
            VmState::Crashed,
            VmState::Unknown,
        ] {
            let json = serde_json::to_string(&state).unwrap();
            assert_eq!(serde_json::from_str::<VmState>(&json).unwrap(), state);
            assert_eq!(json, format!("\"{}\"", state.as_str()));
        }
    }

    #[test]
    fn agent_state_labels_are_stable() {
        assert_eq!(AgentState::NotStarted.label(), "not-started");
        assert_eq!(AgentState::Running.label(), "running");
        assert_eq!(AgentState::Exited { code: Some(7) }.label(), "exited(7)");
        assert_eq!(AgentState::Exited { code: None }.label(), "exited");
    }
}
