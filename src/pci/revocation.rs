//! 一台の停止失敗が他の機器のバスマスター停止を妨げないようにする。

use super::{AssignmentTable, PciDescriptor, PciError};
use crate::{device::DeviceTable, iommu};

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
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
    pub fn new(index: usize, owner: u32, requester: u16) -> Self {
        Self {
            index,
            owner,
            requester,
            stopped: None,
        }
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
    Ok(Stopped(requests.iter_mut()))
}

pub struct Stopped<'a>(core::slice::IterMut<'a, Request>);

impl Iterator for Stopped<'_> {
    type Item = (usize, PciDescriptor);

    fn next(&mut self) -> Option<Self::Item> {
        let request = self.0.next()?;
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
    fn failed_device_is_never_detached_and_peers_are_still_processed() {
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
