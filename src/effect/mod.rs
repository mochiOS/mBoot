mod boot;
mod cbor;
mod control;
mod dispatch;
mod wire;

pub use wire::{
    AuthenticatedRequest, ControlEndpoint, ControlRequest, Deadline, DomainGeneration,
    EndpointIdentity, Execute, Plan, PlanKey, Publish, Reference, WireError,
};

pub use control::{
    ClockSample, ControlError, ControlScope, FrozenCandidate, Handoff, PermitState, PublishedState,
    ScopeBinding, ScopePhase,
};

pub use dispatch::{ControlBackend, ControlReply, TimedBoundary};

#[cfg(test)]
mod tests;

pub use boot::{BootAuthorizationError, ModuleCatalog, VerifiedModules};
