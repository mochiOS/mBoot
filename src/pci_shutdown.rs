//! PCI の停止。全体停止では全機器の DMA を遮断してから最初のリセットに進む。

use super::{halt_with_error, iommu, pci, restore_pci_mapping, serial, DeviceTable, RuntimeDomain};

use alloc::vec::Vec;

struct Detached {
    index: usize,
    descriptor: pci::PciDescriptor,
}

fn detach(
    index: usize,
    domain_id: u32,
    requester: u16,
    assignments: &mut pci::AssignmentTable,
    dma_remapper: &mut Option<iommu::DmaRemapper>,
) -> Detached {
    // 所有権の確認後は、停止に失敗した機器をゲストに戻さない。
    let Some(remapper) = dma_remapper.as_mut() else {
        halt_with_error("PCI DMA remapper missing", mboot::Error::InvalidState)
    };
    let descriptor =
        unsafe { assignments.deactivate(domain_id, requester) }.unwrap_or_else(|error| {
            log!(
                "PCI requester {:04x} shutdown failed: {:?}",
                requester,
                error
            );
            halt_with_error("PCI device shutdown", mboot::Error::InvalidState)
        });

    if let Err(error) = unsafe { remapper.detach(0, requester, domain_id) } {
        log!(
            "PCI requester {:04x} DMA revocation failed: {:?}",
            requester,
            error
        );
        halt_with_error("PCI DMA revocation incomplete", mboot::Error::InvalidState)
    }
    Detached { index, descriptor }
}

fn finish(
    stopped: Detached,
    runtime_domains: &mut [RuntimeDomain],
    devices: &mut DeviceTable,
    assignments: &mut pci::AssignmentTable,
) {
    let Detached { index, descriptor } = stopped;
    let domain_id = runtime_domains[index].domain.id().get();
    let requester = descriptor.requester;
    if !restore_pci_mapping(index, runtime_domains, descriptor.guest_bars()) {
        halt_with_error("PCI mapping restore", mboot::Error::InvalidState)
    }

    // DMA とゲストのレジスタ割り当てを解除した後でのみリセットする。
    let reset = unsafe { pci::function_level_reset(&descriptor) };
    let reusable = !cfg!(feature = "ea-protected")
        && reset == pci::ResetStatus::Responsive
        && unsafe { pci::restore_descriptor(&descriptor) }.is_ok();
    let release = if !reusable {
        serial::print(format_args!(
            "[mBoot] PCI requester {:04x} retired until reboot; FLR {:?}\n",
            requester, reset
        ));
        devices.retire(domain_id, requester)
    } else {
        devices.release(domain_id, requester)
    };
    if assignments.remove(domain_id, requester).is_err() || release.is_err() {
        halt_with_error("PCI release state", mboot::Error::InvalidState)
    }
}

pub(super) fn release_pci_device(
    index: usize,
    runtime_domains: &mut [RuntimeDomain],
    devices: &mut DeviceTable,
    assignments: &mut pci::AssignmentTable,
    dma_remapper: &mut Option<iommu::DmaRemapper>,
    requester: u16,
) -> bool {
    let domain_id = runtime_domains[index].domain.id().get();
    if devices.can_release(domain_id, requester).is_err() {
        return false;
    }
    let stopped = detach(index, domain_id, requester, assignments, dma_remapper);
    finish(stopped, runtime_domains, devices, assignments);
    true
}

pub(super) struct Shutdown {
    joint: bool,
    pending: Vec<Detached>,
}

impl Shutdown {
    // ファームウェアのメモリ割り当てが使える起動時に、機器の登録数だけ予約する。
    pub fn new(count: usize) -> Self {
        Self {
            joint: count != 0,
            pending: Vec::with_capacity(count),
        }
    }

    pub fn stop(
        &mut self,
        domains: &mut [RuntimeDomain],
        devices: &mut DeviceTable,
        assignments: &mut pci::AssignmentTable,
        remapper: &mut Option<iommu::DmaRemapper>,
    ) {
        if !self.joint {
            return;
        }
        let inventory = &*devices;
        let claimed = domains.iter().enumerate().flat_map(|(index, runtime)| {
            let owner = runtime.domain.id().get();
            inventory
                .claimed_requesters(owner)
                .map(move |id| (index, owner, id))
        });
        for (index, owner, requester) in claimed {
            if self.pending.len() == self.pending.capacity()
                || devices.can_release(owner, requester).is_err()
            {
                halt_with_error("PCI shutdown inventory", mboot::Error::InvalidState);
            }
            self.pending
                .push(detach(index, owner, requester, assignments, remapper));
        }

        if self.pending.is_empty() {
            return;
        }
        serial::print(format_args!(
            "[mBoot] PCI DMA detached before reset: {}\n",
            self.pending.len()
        ));
        for stopped in self.pending.drain(..) {
            finish(stopped, domains, devices, assignments);
        }
    }
}
