//! The CLI's requests to a sandbox supervisor, and its replies.
//!
//! The transport is the per-sandbox `AF_UNIX` socket; framing is the same as
//! the guest channel (length-prefixed JSON). The sender is always the CLI.

use serde::{Deserialize, Serialize};

use crate::SandboxStatus;

/// One request from the CLI.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Ask for the live state of the sandbox.
    Status,
    /// Stop the VM, its network and the supervisor.
    Stop,
    /// List the runtime egress allowlist.
    EgressList,
    /// Add one domain to the runtime allowlist.
    EgressAdd { domain: String },
    /// Remove one domain from the runtime allowlist.
    EgressRemove { domain: String },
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
            Request::EgressList,
            Request::EgressAdd {
                domain: "api.anthropic.com".to_owned(),
            },
            Request::EgressRemove {
                domain: "api.anthropic.com".to_owned(),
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
