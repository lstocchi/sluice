//! The CLI's requests to a sandbox supervisor, and its replies.
//!
//! The transport is the per-sandbox `AF_UNIX` socket; framing is the same as
//! the guest channel (length-prefixed JSON). The sender is always the CLI.

use serde::{Deserialize, Serialize};

use crate::SandboxStatus;

/// The switches one `sluice snapshot` run may set. They mirror the
/// ext4kit flags the user can pass.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SnapshotRequest {
    /// Publish even when ext4kit's stability gates fired, recording what
    /// fired in the report.
    pub allow_unstable: bool,
    /// Publish even when the image UUID does not match the sidecar.
    pub ignore_uuid: bool,
    /// Per-blob limit in MiB; `None` uses the ext4kit default.
    pub max_blob_size_mib: Option<u64>,
    /// Per-run byte budget in MiB; `None` uses the image size.
    pub max_total_size_mib: Option<u64>,
}

/// One request from the CLI.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Ask for the live state of the sandbox.
    Status,
    /// Stop the VM, its network and the supervisor.
    Stop,
    /// Freeze the guest, snapshot the work disk, unfreeze and report.
    Snapshot(SnapshotRequest),
    /// List the runtime egress allowlist.
    EgressList,
    /// Add one domain to the runtime allowlist.
    EgressAdd { domain: String },
    /// Remove one domain from the runtime allowlist.
    EgressRemove { domain: String },
    /// Attach an interactive terminal to the running agent, passing the
    /// terminal's size so the agent's PTY can be resized before the first
    /// output (the guest opens it 80x24).
    ///
    /// The supervisor answers with exactly one [`Response`]. On
    /// [`Response::Ok`] the connection switches to the attach protocol: the
    /// CLI sends [`crate::attach::Client`] frames and the supervisor sends
    /// [`crate::attach::Server`] frames until the session ends. On
    /// [`Response::Error`] — the VM is not running, the agent already
    /// exited, or another client is already attached — it does not upgrade;
    /// the supervisor writes the error and closes the connection.
    Attach { cols: u16, rows: u16 },
    /// Capture the host's working tree and make it the guest's `/work`,
    /// restarting the review chain. `force` carries the sync on when the
    /// pre-sync snapshot fails.
    ///
    /// `target` restricts the sync to the repository mapped at that guest
    /// directory (a normalized `/work/...` path); `None` syncs every
    /// repository mapped at its root. `commit` replaces the working-tree
    /// capture with that host commit (a full id), so the guest is reset to
    /// exactly it; it requires `target`.
    ///
    /// The supervisor owns the whole flow: the pre-sync snapshot, the
    /// capture, the bundle, the guest round-trip and the tracking rebase.
    Sync {
        force: bool,
        target: Option<String>,
        commit: Option<String>,
    },
}

/// One reply from the supervisor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Status(SandboxStatus),
    /// The request succeeded; `message` is printable.
    Ok {
        message: String,
    },
    /// The request failed; `message` is the reason.
    Error {
        message: String,
    },
}

impl Response {
    #[must_use]
    pub fn ok(message: impl Into<String>) -> Self {
        Self::Ok {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn error(message: impl Into<String>) -> Self {
        Self::Error {
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AgentState, MappingView, VmState};

    #[test]
    fn every_request_and_response_round_trips() {
        let requests = [
            Request::Status,
            Request::Stop,
            Request::Snapshot(SnapshotRequest {
                allow_unstable: true,
                ignore_uuid: false,
                max_blob_size_mib: Some(100),
                max_total_size_mib: None,
            }),
            Request::EgressList,
            Request::EgressAdd {
                domain: "api.anthropic.com".to_owned(),
            },
            Request::EgressRemove {
                domain: "api.anthropic.com".to_owned(),
            },
            Request::Attach {
                cols: 120,
                rows: 40,
            },
            Request::Sync {
                force: true,
                target: None,
                commit: None,
            },
            Request::Sync {
                force: false,
                target: Some("/work/app".to_owned()),
                commit: Some("a".repeat(40)),
            },
        ];
        for request in requests {
            let json = serde_json::to_vec(&request).unwrap();
            assert_eq!(serde_json::from_slice::<Request>(&json).unwrap(), request);
        }

        let responses = [
            Response::Status(SandboxStatus {
                name: "demo".to_owned(),
                agent: "claude-code".to_owned(),
                label: "demo-3f9a1c".to_owned(),
                vm: VmState::Running,
                agent_state: AgentState::Running,
                mappings: vec![MappingView {
                    host: "C:/src".to_owned(),
                    target: "/work/src".to_owned(),
                    repo: "C:/src".to_owned(),
                }],
            }),
            Response::ok("stopped"),
            Response::error("not running"),
        ];
        for response in responses {
            let json = serde_json::to_vec(&response).unwrap();
            assert_eq!(serde_json::from_slice::<Response>(&json).unwrap(), response);
        }
    }
}
