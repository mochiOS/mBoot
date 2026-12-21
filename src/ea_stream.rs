//! A pair of single-writer pages on an existing protected System/IPM channel.
use super::{
    grant_window_contains_range, grant_window_start, halt_with_error, DomainId, DomainRole,
    DomainState, EventChannelTable, RuntimeDomain, HYPERCALL_INVALID_ARGUMENT, HYPERCALL_SUCCESS,
};

pub const BIND: u64 = 0x4541_010d;
pub const NOTIFY: u64 = 0x4541_010e;
const VERSION: u64 = 1;
const PAGE: u64 = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    Unbound,
    Offered(u32),
    Connected(DomainId, u32),
}

pub fn bind(
    domains: &mut [RuntimeDomain],
    channels: &EventChannelTable,
    index: usize,
    exit: mboot::VmExit,
) -> u64 {
    let caller = &domains[index];
    let Ok(port) = u32::try_from(exit.arg0) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };
    let id = caller.domain.id();
    let Some((peer, remote)) = channels.peer(id, port) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };
    let Some(other) = domains.iter().position(|item| item.domain.id() == peer) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };
    let target = &domains[other];
    let memory = caller.domain.nested_pages();
    if exit.arg2 != VERSION
        || exit.arg1 != grant_window_start(memory)
        || !grant_window_contains_range(memory, exit.arg1, 2)
        || caller.stream != Binding::Unbound
        || caller.virtualization.owner() == target.virtualization.owner()
        || target.domain.state() != DomainState::Running
    {
        return HYPERCALL_INVALID_ARGUMENT;
    }

    match (caller.domain.role(), target.domain.role()) {
        (DomainRole::Ipm, DomainRole::System) if !caller.ready => {
            domains[index].stream = Binding::Offered(port);
        }
        (DomainRole::System, DomainRole::Ipm)
            if target.ready && target.stream == Binding::Offered(remote) =>
        {
            // Both endpoints explicitly reserved the first two grant pages.
            // Legacy grants are disabled while the monitor owns dispatch.
            for (writer, reader) in [(index, other), (other, index)] {
                let source = domains[writer].domain.nested_pages();
                let destination = domains[reader].domain.nested_pages();
                let out = grant_window_start(source);
                let input = grant_window_start(destination) + PAGE;
                let Some(backing) = source.owned_page_host_address(out) else {
                    halt_with_error("EA stream backing", mboot::Error::InvalidPage)
                };
                // SAFETY: Management runs with both vCPUs stopped. Each page
                // has a single writer and neither view permits execution.
                unsafe {
                    core::ptr::write_bytes(backing as *mut u8, 0, PAGE as usize);
                    if source.map_shared_page(out, backing, true).is_err()
                        || destination.map_shared_page(input, backing, false).is_err()
                    {
                        halt_with_error("EA stream mapping", mboot::Error::InvalidPage)
                    }
                }
            }
            domains[index].stream = Binding::Connected(peer, port);
            domains[other].stream = Binding::Connected(id, remote);
            flush(&mut domains[index]);
            flush(&mut domains[other]);
        }
        _ => return HYPERCALL_INVALID_ARGUMENT,
    }
    HYPERCALL_SUCCESS
}

fn flush(runtime: &mut RuntimeDomain) {
    let root = runtime.domain.nested_pages().hardware_root();
    // SAFETY: The backend is stopped and retains its original nested root.
    if let Err(error) = unsafe { runtime.virtualization.flush_nested(root) } {
        halt_with_error("EA stream translation flush", error)
    }
}

pub fn disconnect(domains: &mut [RuntimeDomain], index: usize) {
    let Binding::Connected(peer, _) = domains[index].stream else {
        domains[index].stream = Binding::Unbound;
        return;
    };
    let id = domains[index].domain.id();
    for item in domains {
        if item.domain.id() != id && item.domain.id() != peer {
            continue;
        }
        let memory = item.domain.nested_pages();
        let base = grant_window_start(memory);
        // SAFETY: Both endpoints are stopped before either backing is retired.
        if let Err(error) = unsafe { memory.restore_owned_range(base, 2) } {
            halt_with_error("EA stream cleanup", error)
        }
        item.stream = Binding::Unbound;
        flush(item);
    }
}
