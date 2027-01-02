//! 署名済みの専用領域を行単位で管理する。通常 RAM や DMA には戻さない。

use super::{EffectGuestRange, Error, NestedPageTable, PAGE_SIZE};
use crate::effect::linux_module::{Catalog, measure};
use core::ptr::{read_volatile, write_bytes, write_volatile};

pub struct ModuleReservation<'a> {
    active: u32,
    generations: [u64; 32],
    catalog: &'a Catalog<'a>,
    root: u64,
    base: u64,
}

impl<'a> ModuleReservation<'a> {
    pub(super) fn new(table: &NestedPageTable, catalog: &'a Catalog<'a>) -> Self {
        Self {
            active: 0, generations: [0; 32],
            catalog, root: table.root, base: table.guest_base,
        }
    }

    /// # Safety
    /// 予約を作成した VM の全 vCPU を停止し、DMA の対象外に保つ。
    /// 表の更新中に異常が起きた場合は VM を再開しない。
    pub unsafe fn begin(&mut self, table: &NestedPageTable, index: usize) -> Result<ModulePages, Error> {
        let (range, expected) = self.catalog.placement(index).ok_or(Error::InvalidPage)?;
        let bit = 1u32 << index;
        if self.active & bit != 0 {
            return Err(Error::InvalidState);
        }
        // 公開前に取り消した場合も、使用した世代を巻き戻さない。
        let generation = self.generations[index].checked_add(1).ok_or(Error::InvalidState)?;
        let mut pages = ModulePages {
            index, generation, root: self.root, base: self.base, range, expected, state: State::Absent,
        };
        unsafe { pages.check(table)? };
        self.active |= bit;
        self.generations[index] = generation;
        unsafe { pages.clear() };
        unsafe { pages.change(table, State::Writing)? };
        Ok(pages)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Absent,
    Writing,
    Frozen,
    Measured,
    Executable,
    Detached,
}

pub struct ModulePages {
    index: usize,
    generation: u64,
    root: u64,
    base: u64,
    range: EffectGuestRange,
    expected: [u8; 32],
    state: State,
}

impl ModulePages {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn range(&self) -> EffectGuestRange {
        self.range
    }

    fn addresses(&self) -> impl Iterator<Item = u64> {
        (self.range.start..self.range.end).step_by(PAGE_SIZE as usize)
    }

    fn entry(&self, table: &NestedPageTable, page: u64, state: State) -> (u64, u64) {
        let (frozen, executable, writable, accessed) = table.exec_permissions();
        let host = self.base + page;
        match state {
            State::Absent | State::Detached => (0, 0),
            State::Writing => (host | writable, table.translation_bits()),
            State::Frozen | State::Measured => (host | frozen, accessed),
            State::Executable => (host | executable, accessed),
        }
    }

    unsafe fn check(&self, table: &NestedPageTable) -> Result<(), Error> {
        if table.root != self.root || table.guest_base != self.base {
            return Err(Error::InvalidState);
        }
        table.verify_ram_links(self.range)?;
        for page in self.addresses() {
            let (leaf, slot) = table.page_entry(page)?;
            let actual = unsafe { read_volatile((leaf as *const u64).add(slot)) };
            let (expected, history) = self.entry(table, page, self.state);
            if actual & !history != expected {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    unsafe fn change(&mut self, table: &NestedPageTable, next: State) -> Result<(), Error> {
        // 末尾に不一致があっても、途中まで権限を付けない。
        unsafe { self.check(table)? };
        for page in self.addresses() {
            let (leaf, slot) = table.page_entry(page)?;
            let value = self.entry(table, page, next).0;
            unsafe { write_volatile((leaf as *mut u64).add(slot), value) };
        }
        self.state = next;
        unsafe { self.check(table) }
    }

    unsafe fn clear(&self) {
        let start = (self.base + self.range.start) as *mut u8;
        unsafe { write_bytes(start, 0, self.range.length() as usize) };
    }

    /// # Safety
    /// 全 vCPU と表の変更を停止する。測定の前に古い書き込み変換を失効させる。
    pub unsafe fn freeze(&mut self, table: &NestedPageTable) -> Result<(), Error> {
        if self.state != State::Writing {
            return Err(Error::InvalidState);
        }
        unsafe { self.change(table, State::Frozen) }
    }

    /// # Safety
    /// 凍結後の変換失効を確認し、DMA を含む全ての書き込みを停止したまま呼ぶ。
    pub unsafe fn measure(&mut self, table: &NestedPageTable) -> Result<[u8; 32], Error> {
        if self.state != State::Frozen {
            return Err(Error::InvalidState);
        }
        unsafe { self.check(table)? };
        let pages = self.addresses().map(|page| {
            let bytes = unsafe { &*((self.base + page) as *const [u8; 4096]) };
            (page, bytes)
        });
        let (digest, _) = measure(pages).map_err(|_| Error::InvalidImage)?;
        if digest != self.expected {
            return Err(Error::InvalidImage);
        }
        self.state = State::Measured;
        Ok(digest)
    }

    /// # Safety
    /// 測定した行と世代について IPM が承認した場合だけ、停止中に呼ぶ。
    pub unsafe fn publish(&mut self, table: &NestedPageTable, index: usize, generation: u64) -> Result<(), Error> {
        if self.state != State::Measured || self.index != index || self.generation != generation {
            return Err(Error::InvalidState);
        }
        unsafe { self.change(table, State::Executable) }
    }

    /// # Safety
    /// IPM が停止を認めた場合または公開前の取消時に全 vCPU を止めて呼ぶ。
    pub unsafe fn detach(&mut self, table: &NestedPageTable) -> Result<(), Error> {
        if matches!(self.state, State::Absent | State::Detached) {
            return Err(Error::InvalidState);
        }
        unsafe { self.change(table, State::Detached) }
    }

    /// # Safety
    /// 切り離した後、全 CPU で旧変換の失効を確認してから呼ぶ。
    pub unsafe fn retire(self, table: &NestedPageTable, reservation: &mut ModuleReservation<'_>) -> Result<(), Error> {
        let bit = 1u32 << self.index;
        if self.state != State::Detached || reservation.root != self.root
            || reservation.base != self.base || reservation.active & bit == 0
            || reservation.generations[self.index] != self.generation
        {
            return Err(Error::InvalidState);
        }
        unsafe { self.check(table)? };
        unsafe { self.clear() };
        reservation.active &= !bit;
        Ok(())
    }
}
