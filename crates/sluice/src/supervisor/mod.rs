//! The per-sandbox supervisor: its socket, RPC, lifecycle and process
//! boundaries.

use sluice_proto::rpc::Response;
use sluice_proto::{AgentState, VmState};

use crate::paths::SluiceHome;
use crate::state::Sandbox;

/// What a supervisor says about one sandbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Probe {
    pub vm: VmState,
    pub agent: AgentState,
}

/// Answers "is anything running?" for a sandbox.
pub trait SupervisorProbe: Send + Sync {
    fn probe(&self, sandbox: &Sandbox) -> Probe;
}

impl<T: SupervisorProbe + ?Sized> SupervisorProbe for std::sync::Arc<T> {
    fn probe(&self, sandbox: &Sandbox) -> Probe {
        (**self).probe(sandbox)
    }
}

/// Probes a sandbox by asking its supervisor over the socket; when
/// nothing answers, a live PID distinguishes a wedged supervisor from a
/// stopped sandbox. A stale PID file (process gone) reads as stopped, so
/// `rm` is not blocked by a crash.
#[derive(Clone, Debug)]
pub struct LocalProbe {
    home: SluiceHome,
}

impl LocalProbe {
    #[must_use]
    pub fn new(home: SluiceHome) -> Self {
        Self { home }
    }
}

impl SupervisorProbe for LocalProbe {
    fn probe(&self, sandbox: &Sandbox) -> Probe {
        let socket = self.home.supervisor_socket(&sandbox.name);
        if let Ok(Response::Status(status)) = client::status(&socket) {
            return Probe {
                vm: status.vm,
                agent: status.agent_state,
            };
        }
        let alive = socket::read_pid(&self.home.supervisor_pid(&sandbox.name))
            .is_some_and(socket::process_alive);
        if alive {
            Probe {
                vm: VmState::Unknown,
                agent: AgentState::Unknown,
            }
        } else {
            Probe {
                vm: VmState::Stopped,
                agent: AgentState::NotStarted,
            }
        }
    }
}

/// A fixed probe for command tests.
#[cfg(test)]
pub struct FakeProbe {
    probe: Probe,
}

#[cfg(test)]
impl FakeProbe {
    /// Reports `vm` with an agent that never started, for state-specific
    /// tests such as `rm`'s refusal paths.
    #[must_use]
    pub fn with_vm(vm: VmState) -> Self {
        Self {
            probe: Probe {
                vm,
                agent: AgentState::NotStarted,
            },
        }
    }

    #[must_use]
    pub fn stopped() -> Self {
        Self::with_vm(VmState::Stopped)
    }

    #[must_use]
    pub fn running() -> Self {
        Self {
            probe: Probe {
                vm: VmState::Running,
                agent: AgentState::Running,
            },
        }
    }
}

#[cfg(test)]
impl SupervisorProbe for FakeProbe {
    fn probe(&self, _sandbox: &Sandbox) -> Probe {
        self.probe
    }
}

pub mod attach;
pub mod client;
pub mod guest;
pub mod network;
pub mod runtime;
pub mod snapshot;
pub mod socket;
pub mod sync;
pub mod vmm;
