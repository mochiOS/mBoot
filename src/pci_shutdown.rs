//! PCI の停止。全体停止では全機器の DMA を遮断してから最初のリセットに進む。

use super::{halt_with_error, iommu, pci, restore_pci_mapping, serial, DeviceTable, RuntimeDomain};

use alloc::vec::Vec;

use pci::revocation::{self, Failure, Request};

fn failed(error: Failure) -> ! {
    serial::print(format_args!("[mBoot] PCI revocation failed: {:?}\n", error));
    halt_with_error("PCI DMA revocation incomplete", mboot::Error::InvalidState)
}

fn finish(
    index: usize,
    descriptor: pci::PciDescriptor,
    runtime_domains: &mut [RuntimeDomain],
    devices: &mut DeviceTable,
    assignments: &mut pci::AssignmentTable,
) -> u64 {
    let domain_id = runtime_domains[index].domain.id().get();
    let requester = descriptor.requester;
    if !restore_pci_mapping(index, runtime_domains, descriptor.guest_bars()) {
        halt_with_error("PCI mapping restore", mboot::Error::InvalidState)
    }

    // 返却後の隔離確認にはリセットの時間も含める。
    let revoked = super::timer::now();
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
    revoked
}

pub(super) fn release_pci_device(
    index: usize,
    runtime_domains: &mut [RuntimeDomain],
    devices: &mut DeviceTable,
    assignments: &mut pci::AssignmentTable,
    dma_remapper: &mut Option<iommu::DmaRemapper>,
    requester: u16,
) -> Option<u64> {
    let domain_id = runtime_domains[index].domain.id().get();
    if devices.can_release(domain_id, requester).is_err() {
        return None;
    }
    let mut one = [Request::new(index, domain_id, requester)];
    // 所有者を確認済み。停止が完了するまでゲストへ戻らない。
    let stopped =
        unsafe { revocation::revoke(&mut one, devices, assignments, dma_remapper.as_mut()) }
            .unwrap_or_else(|error| failed(error));
    let (index, descriptor) = stopped.into_iter().next()?;
    Some(finish(index, descriptor, runtime_domains, devices, assignments))
}

pub(super) struct Shutdown {
    joint: bool,
    pending: Vec<Request>,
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
        self.stop_with(domains, devices, assignments, remapper, |_| ());
    }

    // 全 vCPU が停止中。機器が未使用でも、公開した共有領域は必ず解除する。
    pub fn stop_with<T>(
        &mut self,
        domains: &mut [RuntimeDomain],
        devices: &mut DeviceTable,
        assignments: &mut pci::AssignmentTable,
        remapper: &mut Option<iommu::DmaRemapper>,
        before_reset: impl FnOnce(&mut [RuntimeDomain]) -> T,
    ) -> (Option<u64>, T) {
        if !self.joint {
            return (None, before_reset(domains));
        }
        let inventory = &*devices;
        let claimed = domains.iter().enumerate().flat_map(|(index, runtime)| {
            let owner = runtime.domain.id().get();
            inventory
                .claimed_requesters(owner)
                .map(move |id| (index, owner, id))
        });
        for (index, owner, requester) in claimed {
            if self.pending.len() == self.pending.capacity() {
                halt_with_error("PCI shutdown inventory", mboot::Error::InvalidState);
            }
            self.pending.push(Request::new(index, owner, requester));
        }

        if self.pending.is_empty() {
            return (None, before_reset(domains));
        }
        let count = self.pending.len();
        // 専用 VM の実行はすべて停止済み。失敗時はリセットにも隔離完了通知にも進まない。
        let stopped = unsafe {
            revocation::revoke(&mut self.pending, devices, assignments, remapper.as_mut())
        }
        .unwrap_or_else(|error| failed(error));
        let detached = super::timer::now();
        let result = before_reset(domains);
        serial::print(format_args!(
            "[mBoot] PCI DMA detached before reset: {}\n",
            count
        ));
        for (index, descriptor) in stopped {
            finish(index, descriptor, domains, devices, assignments);
        }
        self.pending.clear();
        (Some(detached), result)
    }
}
