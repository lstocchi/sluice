//! The CLI half of the supervisor RPC.

use anyhow::{Context as _, Result, bail};
use sluice_proto::rpc::{Request, Response};
use sluice_proto::{read_frame, write_frame};
use std::path::Path;
use std::time::Duration;

/// Sends one request and returns the reply.
pub fn call(socket: &Path, request: &Request, timeout: Duration) -> Result<Response> {
    let mut stream = super::socket::connect(socket, timeout)?;
    write_frame(&mut stream, request).context("cannot send the request to the supervisor")?;
    let reply = read_frame(&mut stream)
        .context("cannot read the supervisor's reply")?
        .context("the supervisor closed the connection without a reply")?;
    Ok(reply)
}

/// A short probe for `list` and `inspect`: never waits more than 300 ms.
pub fn status(socket: &Path) -> Result<Response> {
    call(socket, &Request::Status, Duration::from_millis(300))
}

/// Sends a stop request. The supervisor replies after its orderly
/// power-off path, which waits for the guest to unmount `/work`, so this
/// timeout covers the power-off grace plus the kill escalation.
pub fn stop(socket: &Path) -> Result<Response> {
    call(socket, &Request::Stop, Duration::from_secs(20))
}

/// Sends a snapshot request. The reply arrives after the guest is thawed
/// and the image has been walked, streamed and published, which can take
/// minutes on a large work disk; the supervisor's own freeze timeouts
/// bound the pathological cases.
pub fn snapshot(socket: &Path, request: &sluice_proto::rpc::SnapshotRequest) -> Result<Response> {
    call(
        socket,
        &Request::Snapshot(request.clone()),
        Duration::from_secs(600),
    )
}

/// Sends a sync request. One run holds a pre-sync snapshot and then a
/// guest round-trip per repository, each bounded by the supervisor's
/// `sync_timeout_ms`; the CLI's timeout only has to outlast the sum.
pub fn sync(
    socket: &Path,
    force: bool,
    target: Option<String>,
    commit: Option<String>,
) -> Result<Response> {
    call(
        socket,
        &Request::Sync {
            force,
            target,
            commit,
        },
        Duration::from_mins(30),
    )
}

/// Unwraps a response, turning `Error` into the propagated message.
pub fn expect_ok(response: Response) -> Result<String> {
    match response {
        Response::Ok { message } => Ok(message),
        Response::Error { message } => bail!("{message}"),
        Response::Status(_) => bail!("unexpected status reply where an action reply was expected"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_messages_pass_through_and_errors_propagate() {
        assert_eq!(expect_ok(Response::ok("done")).unwrap(), "done");
        assert_eq!(
            expect_ok(Response::error("nope")).unwrap_err().to_string(),
            "nope"
        );
        assert!(
            expect_ok(Response::Status(sluice_proto::SandboxStatus {
                name: "x".to_owned(),
                agent: "a".to_owned(),
                label: "x-000000".to_owned(),
                vm: sluice_proto::VmState::Stopped,
                agent_state: sluice_proto::AgentState::NotStarted,
                mappings: Vec::new(),
            }))
            .is_err()
        );
    }
}
