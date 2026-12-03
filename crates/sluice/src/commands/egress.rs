//! `sluice egress add|rm|ls`: runtime changes to a running sandbox's
//! filter, through the supervisor.
//!
//! The supervisor owns the gvproxy child, so the CLI never dials
//! `gvproxy-services.sock` itself. The changes last until the sandbox
//! stops; the generated config from the agent's `egress` list is what
//! survives a restart.

use anyhow::{Context as _, Result, bail};
use sluice_proto::rpc::Request;
use std::time::Duration;

use crate::cli::EgressCommand;
use crate::context::Context;
use crate::supervisor::{client, socket};

/// The filter changes are small; a slow reply means a wedged supervisor.
const EGRESS_TIMEOUT: Duration = Duration::from_secs(10);

pub fn run(ctx: &Context, command: &EgressCommand) -> Result<String> {
    let (name, request) = match command {
        EgressCommand::Add { name, domain } => (
            name,
            Request::EgressAdd {
                domain: domain.clone(),
            },
        ),
        EgressCommand::Remove { name, domain } => (
            name,
            Request::EgressRemove {
                domain: domain.clone(),
            },
        ),
        EgressCommand::List { name } => (name, Request::EgressList),
    };
    ctx.store.load(name)?;
    let socket_path = ctx.home.supervisor_socket(name);
    match client::call(&socket_path, &request, EGRESS_TIMEOUT) {
        Ok(reply) => Ok(format!("{}\n", client::expect_ok(reply)?)),
        Err(error) => {
            let pid_path = ctx.home.supervisor_pid(name);
            if let Some(pid) = socket::read_pid(&pid_path)
                && socket::process_alive(pid)
            {
                return Err(error).context(format!(
                    "the supervisor for '{name}' is alive (pid {pid}) but did not answer"
                ));
            }
            bail!("sandbox '{name}' is not running; start it first")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Fixture, fixture_with_sandbox};
    use sluice_proto::rpc::Response;
    use std::thread::JoinHandle;

    /// Binds the supervisor socket and answers one request, so `run` can
    /// be exercised without a real supervisor.
    fn serving_once(fixture: &Fixture, reply: Response) -> JoinHandle<Request> {
        let path = fixture.home.supervisor_socket("demo");
        let listener = socket::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = sluice_proto::read_frame::<Request>(&mut stream)
                .unwrap()
                .expect("a request frame");
            sluice_proto::write_frame(&mut stream, &reply).unwrap();
            request
        })
    }

    #[test]
    fn changing_a_stopped_sandbox_reports_that_it_is_not_running() {
        let fixture = fixture_with_sandbox("demo");
        let error = run(
            &fixture.ctx,
            &EgressCommand::Add {
                name: "demo".to_owned(),
                domain: "example.com".to_owned(),
            },
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("not running"), "{error}");
        assert!(error.contains("start it first"), "{error}");
    }

    #[test]
    fn a_successful_reply_is_printed_with_one_trailing_newline() {
        let fixture = fixture_with_sandbox("demo");
        let server = serving_once(
            &fixture,
            Response::ok("allowed example.com and its subdomains at runtime"),
        );
        let text = run(
            &fixture.ctx,
            &EgressCommand::Add {
                name: "demo".to_owned(),
                domain: "example.com".to_owned(),
            },
        )
        .unwrap();
        assert_eq!(text, "allowed example.com and its subdomains at runtime\n");
        assert!(matches!(
            server.join().unwrap(),
            Request::EgressAdd { domain } if domain == "example.com"
        ));
    }

    #[test]
    fn a_refusal_from_the_supervisor_is_propagated() {
        let fixture = fixture_with_sandbox("demo");
        let server = serving_once(
            &fixture,
            Response::error("cannot read the egress allowlist: the filter said no"),
        );
        let error = run(
            &fixture.ctx,
            &EgressCommand::List {
                name: "demo".to_owned(),
            },
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("the filter said no"), "{error}");
        assert!(matches!(server.join().unwrap(), Request::EgressList));
    }

    #[test]
    fn an_unknown_sandbox_is_a_store_error() {
        let fixture = fixture_with_sandbox("demo");
        assert!(
            run(
                &fixture.ctx,
                &EgressCommand::List {
                    name: "missing".to_owned(),
                },
            )
            .is_err()
        );
    }
}
