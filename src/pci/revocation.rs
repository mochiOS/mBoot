//! 一台の停止失敗が他の機器のバスマスター停止を妨げないようにする。

use super::{AssignmentTable, PciDescriptor, PciError, MAX_ASSIGNMENTS};
use crate::{device::DeviceTable, iommu};

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Inventory,
    Device(u16, PciError),
    MissingRemapper,
    Dma(u16, iommu::Error),
}

pub struct Request {
    index: usize,
    owner: u32,
    requester: u16,
    stopped: Option<PciDescriptor>,
}

impl Request {
    pub const fn new(index: usize, owner: u32, requester: u16) -> Self {
        Self {
            index,
            owner,
            requester,
            stopped: None,
        }
    }
}

#[derive(Clone, Copy)]
struct Target {
    slot: usize,
    index: usize,
    owner: u32,
    requester: u16,
}

/// 割り当て前に確定する停止先。機器の取得・返却では予約を消費しない。
pub struct Plan {
    targets: [Option<Target>; MAX_ASSIGNMENTS],
    count: usize,
}

impl Plan {
    pub fn bind(
        devices: &DeviceTable,
        capacity: usize,
        mut domain_index: impl FnMut(u32) -> Option<usize>,
    ) -> Result<Self, PciError> {
        let mut plan = Self {
            targets: [None; MAX_ASSIGNMENTS],
            count: 0,
        };
        for (slot, owner, requester) in devices.permitted_devices() {
            if plan.count == capacity || plan.count == plan.targets.len() {
                return Err(PciError::DeviceWindowExhausted);
            }
            let index = domain_index(owner).ok_or(PciError::InvalidState)?;
            plan.targets[plan.count] = Some(Target {
                slot,
                index,
                owner,
                requester,
            });
            plan.count += 1;
        }
        Ok(plan)
    }

    // 実行中の一覧は固定長。未取得・返却済みを除き、有効化前の機器も含める。
    pub fn pending<'a>(
        &self,
        devices: &DeviceTable,
        slots: &'a mut [Request],
        owner_at: impl Fn(usize) -> Option<u32>,
    ) -> Result<&'a mut [Request], PciError> {
        if slots.len() < self.count {
            return Err(PciError::DeviceWindowExhausted);
        }
        let mut count = 0;
        for target in &self.targets[..self.count] {
            let target = target.ok_or(PciError::InvalidState)?;
            let owner = devices
                .owner_at(target.slot, target.requester)
                .ok_or(PciError::InvalidState)?;
            if owner == 0 {
                continue;
            }
            if owner != target.owner || owner_at(target.index) != Some(owner) {
                return Err(PciError::InvalidState);
            }
            slots[count] = Request::new(target.index, owner, target.requester);
            count += 1;
        }
        Ok(&mut slots[..count])
    }
}

/// 全件の遮断に成功した場合だけ、リセット対象を返す。
///
/// # Safety
/// 全 vCPU の停止中に、PCI 設定空間と IOMMU を排他的に操作すること。
/// 失敗後にゲストを再開したり、対象メモリを再利用してはならない。
pub unsafe fn revoke<'a>(
    requests: &'a mut [Request],
    devices: &DeviceTable,
    assignments: &mut AssignmentTable,
    remapper: Option<&mut iommu::DmaRemapper>,
) -> Result<Stopped<'a>, Failure> {
    let mut remapper = remapper;
    let disable = |owner, id| {
        devices
            .can_release(owner, id)
            .map_err(|_| PciError::InvalidState)?;
        unsafe { assignments.deactivate(owner, id) }
    };
    let detach = |owner, id| {
        let unit = remapper.as_deref_mut().ok_or(Failure::MissingRemapper)?;
        unsafe { unit.detach(0, id, owner) }.map_err(|e| Failure::Dma(id, e))
    };
    apply(requests, disable, detach)
}

fn apply(
    requests: &mut [Request],
    mut disable: impl FnMut(u32, u16) -> Result<PciDescriptor, PciError>,
    mut detach: impl FnMut(u32, u16) -> Result<(), Failure>,
) -> Result<Stopped<'_>, Failure> {
    let mut failure = None;
    for request in &mut *requests {
        let id = request.requester;
        request.stopped = disable(request.owner, id)
            .map_err(|error| {
                failure.get_or_insert(Failure::Device(id, error));
            })
            .ok();
    }

    let masked = crate::arch::x86_64::timer::now();

    // バスマスター停止を確認した機器に限る。変換キャッシュの失効に失敗した
    // IOMMU は detach 自身が以後の操作を拒否する。最初の失敗は消さない。
    for request in requests.iter().filter(|request| request.stopped.is_some()) {
        if let Err(error) = detach(request.owner, request.requester) {
            failure.get_or_insert(error);
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(Stopped { requests: requests.iter_mut(), masked })
}

pub struct Stopped<'a> {
    requests: core::slice::IterMut<'a, Request>,
    pub masked: u64,
}

impl Iterator for Stopped<'_> {
    type Item = (usize, PciDescriptor);

    fn next(&mut self) -> Option<Self::Item> {
        let request = self.requests.next()?;
        Some((
            request.index,
            request.stopped.take().expect("PCI shutdown invariant"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    fn requests() -> [Request; 3] {
        [
            Request::new(0, 2, 24),
            Request::new(1, 5, 40),
            Request::new(2, 6, 56),
        ]
    }

    fn descriptor(id: u16) -> PciDescriptor {
        PciDescriptor {
            requester: id,
            ..PciDescriptor::default()
        }
    }

    fn inventory(count: usize) -> DeviceTable {
        use crate::manifest::{
            ManifestDevice, ManifestDeviceKind, AUTO_REQUESTER, DEVICE_FLAG_REQUIRED,
        };
        use crate::pci::PciFunction;

        let functions: [_; MAX_ASSIGNMENTS + 1] = core::array::from_fn(|index| PciFunction {
            requester: (index as u16 + 1) * 8,
            class: 0x01,
            subclass: 0x08,
            ..PciFunction::default()
        });
        let policy = ManifestDevice {
            physical_id: None,
            segment: 0,
            requester: AUTO_REQUESTER,
            kind: ManifestDeviceKind::Nvme,
            flags: DEVICE_FLAG_REQUIRED,
            domain_id: 5,
            storage_disk_guid: [0; 16],
            storage_partition_type_guid: [0; 16],
            storage_partition_guid: [0; 16],
        };
        DeviceTable::from_pci(&functions[..count], None, &[policy]).unwrap()
    }

    #[test]
    fn bind_checks_resolved_devices_before_claim() {
        let devices = inventory(2);
        assert_eq!(
            Plan::bind(&devices, 1, |_| Some(0)).err(),
            Some(PciError::DeviceWindowExhausted)
        );
        assert_eq!(
            Plan::bind(&devices, 2, |_| None).err(),
            Some(PciError::InvalidState)
        );

        let excess = MAX_ASSIGNMENTS + 1;
        assert_eq!(
            Plan::bind(&inventory(excess), excess, |_| Some(0)).err(),
            Some(PciError::DeviceWindowExhausted)
        );
    }

    #[test]
    fn full_assignment_table_keeps_every_shutdown_slot() {
        const COUNT: usize = MAX_ASSIGNMENTS;
        let mut devices = inventory(COUNT);
        let plan = Plan::bind(&devices, COUNT, |owner| (owner == 5).then_some(2)).unwrap();
        let owner = |index| (index == 2).then_some(5);
        let mut slots = [const { Request::new(0, 0, 0) }; COUNT];
        assert!(plan
            .pending(&devices, &mut slots, owner)
            .unwrap()
            .is_empty());

        // 未有効化の機器にも、既に DMA の割り当てがある。
        for index in 1..=COUNT {
            let id = index as u16 * 8;
            devices.claim(5, id).unwrap();
            if index % 2 == 0 {
                devices.activate(5, id).unwrap();
            }
        }
        assert_eq!(
            plan.pending(&devices, &mut slots[..COUNT - 1], owner).err(),
            Some(PciError::DeviceWindowExhausted)
        );
        assert_eq!(
            plan.pending(&devices, &mut slots, |_| Some(6)).err(),
            Some(PciError::InvalidState)
        );

        let active = plan.pending(&devices, &mut slots, owner).unwrap();
        let mut detached = 0;
        let stopped = apply(
            active,
            |_, id| Ok(descriptor(id)),
            |domain, id| {
                detached += 1;
                assert_eq!((domain, id), (5, detached * 8));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(usize::from(detached), COUNT);
        assert_eq!(stopped.count(), COUNT);

        devices.retire(5, 8).unwrap();
        devices.release(5, 16).unwrap();
        let rest = plan.pending(&devices, &mut slots, owner).unwrap();
        assert_eq!(rest.len(), COUNT - 2);
        assert!(rest
            .iter()
            .all(|request| request.requester > 16 && request.stopped.is_none()));
        devices.claim(5, 16).unwrap();
        assert_eq!(
            plan.pending(&devices, &mut slots, owner).unwrap().len(),
            COUNT - 1
        );
    }

    #[test]
    fn only_a_complete_batch_returns_reset_targets() {
        let mut group = requests();
        let mut detached = 0;
        let mut stopped = apply(
            &mut group,
            |_, id| Ok(descriptor(id)),
            |_, _| {
                detached += 1;
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(detached, 3);
        for (index, id) in [24, 40, 56].into_iter().enumerate() {
            assert_eq!(stopped.next(), Some((index, descriptor(id))));
        }
        assert!(stopped.next().is_none());
    }

    #[test]
    fn a_failed_shutdown_cannot_reuse_a_previous_stop() {
        let mut group = requests();
        group[0].stopped = Some(descriptor(24));
        let result = apply(
            &mut group,
            |_, _| Err(PciError::RegisterWriteFailed),
            |_, _| panic!("stale stop"),
        );
        assert_eq!(
            result.err(),
            Some(Failure::Device(24, PciError::RegisterWriteFailed))
        );
    }

    #[test]
    fn every_bus_master_stops_before_first_invalidation() {
        let disabled = Cell::new(0);
        let mut detached = 0;
        let mut group = requests();
        let result = apply(
            &mut group,
            |_, _| {
                disabled.set(disabled.get() + 1);
                Ok(PciDescriptor::default())
            },
            |_, id| {
                assert_eq!(disabled.get(), 3);
                detached += 1;
                if id == 24 {
                    return Err(Failure::Dma(id, iommu::Error::CommandTimeout));
                }
                Err(Failure::Dma(id, iommu::Error::InvalidResources))
            },
        );
        assert_eq!(detached, 3);
        assert_eq!(
            result.err(),
            Some(Failure::Dma(24, iommu::Error::CommandTimeout))
        );
    }

    #[test]
    fn unconfirmed_device_skips_normal_detach_without_blocking_peers() {
        for blocked in [24, 40, 56] {
            let mut group = requests();
            let mut count = 0;
            let result = apply(
                &mut group,
                |_, id| {
                    if id == blocked {
                        return Err(PciError::RegisterWriteFailed);
                    }
                    Ok(PciDescriptor::default())
                },
                |owner, id| {
                    assert_ne!(id, blocked);
                    assert!(matches!((owner, id), (2, 24) | (5, 40) | (6, 56)));
                    count += 1;
                    Ok(())
                },
            );
            assert_eq!(count, 2);
            assert_eq!(
                result.err(),
                Some(Failure::Device(blocked, PciError::RegisterWriteFailed))
            );
        }
    }
}
