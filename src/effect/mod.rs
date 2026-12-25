mod block;
mod boot;
mod cbor;
mod control;
mod dispatch;
mod mapping;
#[cfg(target_arch = "x86_64")]
pub mod isolated;
mod wire;

pub use wire::{
    AuthenticatedRequest, ControlEndpoint, ControlRequest, Deadline, DomainGeneration,
    EndpointIdentity, Execute, Plan, PlanKey, Publish, Reference, WireError,
};

pub use control::{
    ClockSample, ControlError, ControlScope, ControlView, FrozenCandidate, Handoff, PermitState,
    PlanView, PublishedState, ScopeBinding, ScopePhase, StopPhase, ValidatedPlan,
};

pub use mapping::{MappingProfile, ResourceRef, SealedMapping};

pub use dispatch::{ControlBackend, ControlReply, TimedBoundary};

#[cfg(test)]
mod tests;

pub use block::BlockAccess;
pub use boot::{verify_code_rule, BootAuthorizationError, ModuleCatalog, VerifiedModules};
