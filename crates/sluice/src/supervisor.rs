//! The CLI's view of a sandbox's supervisor.
//!
//! The real supervisor and its `AF_UNIX` RPC arrive with `start`/`stop`; in
//! the state-and-lifecycle skeleton a probe only distinguishes "no
//! supervisor" from "something on disk", so `list` and `inspect` can be
//! built and tested against a fake.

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

/// The on-disk probe used before RPC exists: a PID file means a supervisor
/// was started, but nothing has verified it is alive. The real probe checks
/// the PID against the process start time.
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
        if self.home.supervisor_pid(&sandbox.name).exists() {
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
