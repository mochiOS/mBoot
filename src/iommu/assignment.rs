//! 一つの機器に対応する全ユニットに同じ所有者を登録する。

use super::*;

pub(super) struct Assignment<'a> {
    pub segment: u16,
    pub requester: u16,
    pub domain: u16,
    pub base: u64,
    pub size: u64,
    pub code: &'a CodeRanges,
}

impl DmaRemapper {
    pub(super) unsafe fn attach_units(&mut self, request: Assignment<'_>) -> Result<(), Error> {
        let mut matched = false;
        for index in 0..self.topology.unit_count {
            if !self.unit_handles(index, request.segment, request.requester) {
                continue;
            }
            if let Err(error) = unsafe { self.attach_unit(index, &request) } {
                unsafe { self.rollback_units(index, &request) };
                return Err(error);
            }
            matched = true;
        }
        if matched { Ok(()) } else { Err(Error::DeviceNotCovered) }
    }

    unsafe fn attach_unit(&mut self, index: usize, request: &Assignment<'_>) -> Result<(), Error> {
        let unit = &self.topology.units[index];
        let runtime = &mut self.units[index];
        let kind = self.topology.kind;
        let capabilities = if kind == IommuKind::IntelVtd {
            Some(unsafe { request.intel_limits(unit, self.topology.intel_host_address_width)? })
        } else {
            None
        };
        let root = ensure_domain_mapping(
            kind, runtime, request.domain, request.base, request.size, request.code,
        )?;
        let id = request.requester;
        let domain = request.domain;
        let result = match capabilities {
            Some(limits) => unsafe {
                request.prepare_reserved(&self.topology, unit, runtime, root, limits.supports_2m_pages)?;
                attach_intel_requester(unit, runtime, id, domain, root)
            },
            None => unsafe { attach_amd_requester(unit, runtime, id, domain, root) },
        };
        // 公開後の無効化が未確認なら、再発行せずに対象の変換を閉じる。
        if runtime.revocation_error.is_some() {
            unsafe { containment::contain_unit(kind, unit, runtime, core::iter::once((id, domain))) };
        }
        result
    }

    // 失敗した位置より前の対象は、今回の呼び出しが登録したものだけ。
    // 一台の解除失敗で別のユニットの解除を打ち切らない。
    pub(super) unsafe fn rollback_units(&mut self, end: usize, request: &Assignment<'_>) {
        for index in 0..end {
            if !self.unit_handles(index, request.segment, request.requester) {
                continue;
            }
            let result = unsafe { self.detach_unit(index, request.requester, request.domain) };
            if let Err(error) = result {
                self.units[index].revocation_error.get_or_insert(error);
            }
        }
    }
}

impl Assignment<'_> {
    unsafe fn intel_limits(&self, unit: &IommuUnit, width: u8) -> Result<IntelVtdCapabilities, Error> {
        let limits = unsafe { read_intel_capabilities(unit, width)? };
        if self.domain > limits.maximum_domain_id
            || !limits.accepts_host_range(self.base, self.size)
            || !limits.accepts_guest_range(0, self.size)
        {
            return Err(Error::InvalidResources);
        }
        Ok(limits)
    }

    // ファームウェアが同じ機器に予約した範囲だけを、通常の IOVA と重ならない位置に残す。
    unsafe fn prepare_reserved(
        &self,
        topology: &IommuTopology,
        unit: &IommuUnit,
        runtime: &mut UnitRuntime,
        root: u64,
        large_pages: bool,
    ) -> Result<(), Error> {
        let mut reserved = false;
        for mapping in topology.reserved_mappings() {
            if mapping.segment != self.segment || mapping.requester != self.requester {
                continue;
            }
            if mapping.base < self.size {
                return Err(Error::ReservedDevice);
            }
            unsafe { map_domain_reserved_identity(runtime, root, mapping.base, mapping.limit, large_pages)? };
            reserved = true;
        }

        // バスマスター停止中に限り、起動時の予約用ドメインから所有権を移す。
        if reserved {
            unsafe { detach_intel_requester(unit, runtime, self.requester, 1)? };
        }
        Ok(())
    }
}
