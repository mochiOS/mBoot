mod admission;
mod block;
mod boot;
mod cbor;
mod control;
mod flush;
mod dispatch;
pub mod data;
pub mod lease;
pub mod linux_module;
pub mod surface;
mod mapping;
pub mod media;
mod resume;
mod logical;
#[cfg(target_arch = "x86_64")]
pub mod isolated;
#[cfg(target_arch = "x86_64")]
pub mod device_window;
mod wire;

pub use wire::{
    AuthenticatedRequest, ControlEndpoint, ControlRequest, Deadline, DomainGeneration,
    EndpointIdentity, Execute, Plan, PlanKey, Publish, Reference, WireError,
};

pub use flush::FlushTicket;

pub(crate) use control::BoundaryClock;

pub use control::{
    ClockSample, ControlError, ControlScope, ControlView, FrozenCandidate, Handoff, PermitState,
    MappingStop, PlanView, PublishedState, ScopeBinding, ScopePhase, StopPhase, ValidatedPlan,
};

pub use logical::{LogicalSlot, LogicalStop};
pub use mapping::{MappingProfile, ResourceRef, SealedMapping};

pub use dispatch::{ControlBackend, ControlReply, TimedBoundary};

#[cfg(test)]
mod tests;

pub use admission::{read_exec_list, ExecReview, ExecState, MAX_EXEC_PAGES};
pub use block::BlockAccess;
pub use boot::{
    extended_code_list, write_code_member, system_disk, verify_code_rule, verify_exec_catalog, verify_exec_pages, verify_linux_exec_pages, verify_transfer_manifest, BootAuthorizationError,
    verify_linux_exec_catalog, ExecCatalog, LinuxExecCatalog, ModuleCatalog,
    SystemDisk, VerifiedModules,
};
