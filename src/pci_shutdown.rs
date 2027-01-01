//! PCI の停止。全体停止では全機器の DMA を遮断してから最初のリセットに進む。

use super::{halt_with_error, iommu, pci, restore_pci_mapping, serial, DeviceTable, RuntimeDomain};

use alloc::vec::Vec;

use pci::revocation::{self, Failure, Request};

pub(super) fn failed(
    error: Failure,
    devices: &DeviceTable,
    assignments: &pci::AssignmentTable,
    remapper: Option<&mut iommu::DmaRemapper>,
) -> ! {
    // 通常の解除に失敗したら、他の所有者も含めて全 VM を停止したままにする。
    if let Some(unit) = remapper {
        let targets = assignments.assigned_devices()
            .filter(|&(id, owner)| devices.can_release(owner, id).is_ok());
        let (changed, confirmed) = unsafe { unit.contain_before_halt(targets) };
        serial::print(format_args!(
            "[mBoot] terminal DMA containment: entries={} invalidations={}\n", changed, confirmed
        ));
    }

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
    if assignments.cancel_stopped_interrupts(domain_id, requester, &mut runtime_domains[index].interrupts).is_err() {
        halt_with_error("PCI pending interrupts", mboot::Error::InvalidState)
    }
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
            .unwrap_or_else(|error| failed(error, devices, assignments, dma_remapper.as_mut()));
    let (index, descriptor) = stopped.into_iter().next()?;
    Some(finish(index, descriptor, runtime_domains, devices, assignments))
}

#[derive(Clone, Copy)]
pub(super) struct Cutoff {
    pub start: u64,
    pub masked: u64,
    pub detached: u64,
}

pub(super) struct Shutdown {
    pending_cutoff: Option<Cutoff>,
    plan: Option<revocation::Plan>,
    slots: Vec<Request>,
}

impl Shutdown {
    // ファームウェア終了後は拡張しない。予約できなければ機器を公開しない。
    pub fn reserve(count: usize) -> Result<Vec<Request>, alloc::collections::TryReserveError> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(count)?;
        slots.resize_with(count, || Request::new(0, 0, 0));
        Ok(slots)
    }

    pub fn bind(
        slots: Vec<Request>,
        devices: &DeviceTable,
        domains: &[super::PreparedDomain],
    ) -> Self {
        let plan = if slots.is_empty() {
            None
        } else {
            Some(
                revocation::Plan::bind(devices, slots.len(), |owner| {
                    domains.iter().position(|domain| domain.id == owner)
                })
                .unwrap_or_else(|_| {
                    halt_with_error("PCI shutdown reservation", mboot::Error::InvalidManifest)
                }),
            )
        };
        Self { plan, slots, pending_cutoff: None }
    }

    pub fn stop(
        &mut self,
        domains: &mut [RuntimeDomain],
        devices: &mut DeviceTable,
        assignments: &mut pci::AssignmentTable,
        remapper: &mut Option<iommu::DmaRemapper>,
    ) {
        // 障害時は共有を解除する前の退出処理で、機器だけを先に止める。
        let (sample, ()) = self.stop_with(super::timer::now(), domains, devices, assignments, remapper, |_| ());
        self.pending_cutoff = sample;
    }

    // 全 vCPU が停止中。機器が未使用でも、公開した共有領域は必ず解除する。
    pub fn stop_with<T>(
        &mut self,
        start: u64,
        domains: &mut [RuntimeDomain],
        devices: &mut DeviceTable,
        assignments: &mut pci::AssignmentTable,
        remapper: &mut Option<iommu::DmaRemapper>,
        before_reset: impl FnOnce(&mut [RuntimeDomain]) -> T,
    ) -> (Option<Cutoff>, T) {
        let Some(plan) = &self.plan else {
            return (self.pending_cutoff.take(), before_reset(domains));
        };
        let pending = plan
            .pending(devices, &mut self.slots, |index| {
                domains.get(index).map(|runtime| runtime.domain.id().get())
            })
            .unwrap_or_else(|_| failed(Failure::Inventory, devices, assignments, remapper.as_mut()));
        if pending.is_empty() {
            return (self.pending_cutoff.take(), before_reset(domains));
        }
        let count = pending.len();
        // 専用 VM の実行はすべて停止済み。失敗時はリセットにも隔離完了通知にも進まない。
        let stopped =
            unsafe { revocation::revoke(pending, devices, assignments, remapper.as_mut()) }
                .unwrap_or_else(|error| failed(error, devices, assignments, remapper.as_mut()));
        let masked = stopped.masked;
        let detached = super::timer::now();
        let result = before_reset(domains);
        serial::print(format_args!(
            "[mBoot] PCI DMA detached before reset: {}\n",
            count
        ));
        for (index, descriptor) in stopped {
            finish(index, descriptor, domains, devices, assignments);
        }
        let start = self.pending_cutoff.take().map_or(start, |prior| prior.start);
        let sample = Cutoff { start, masked, detached };
        if sample.start > sample.masked || sample.masked > sample.detached {
            serial::print(format_args!("[mBoot] PCI shutdown clock moved backwards\n"));
        }
        (Some(sample), result)
    }
}
