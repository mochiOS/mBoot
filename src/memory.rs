use core::ptr::{read_volatile, write_bytes, write_volatile};

use crate::{BackendKind, Error};

mod linux_module;
mod offer;
mod staging;
pub use linux_module::{ModulePages, ModuleReservation};
pub use offer::ShareWindow;
pub use staging::{CodeStaging, CodeTarget, PublishedCode};

const PAGE_SIZE: u64 = 4096;
const ENTRY_COUNT: usize = 512;
const EPT_READ_WRITE_EXECUTE: u64 = 0b111;
const EPT_LEAF_WRITE_BACK: u64 = EPT_READ_WRITE_EXECUTE | (6 << 3);
const EPT_DEVICE_READ_WRITE: u64 = 0b011;
const EPT_WRITE_BACK: u64 = 6;
const EPT_WALK_LENGTH_4: u64 = 3 << 3;
const NPT_PRESENT_WRITE_USER: u64 = 0b111;
const NPT_PRESENT_USER_NO_EXECUTE: u64 = 0b101 | (1 << 63);
const NPT_DEVICE_READ_WRITE: u64 = NPT_PRESENT_WRITE_USER | (1 << 3) | (1 << 4) | (1 << 63);
// Native Domains start in ring 0. Their initial identity map must remain
// supervisor-only; the guest kernel creates user-accessible mappings explicitly
// when it constructs a process address space.
const GUEST_PAGE_TABLE_FLAGS: u64 = 0b011;
const GUEST_LARGE_PAGE_FLAGS: u64 = GUEST_PAGE_TABLE_FLAGS | (1 << 7);
const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
const NESTED_LARGE_PAGE: u64 = 1 << 7;

/// A nonempty, page-aligned GPA range reserved for an EA memory mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectGuestRange {
    start: u64,
    end: u64,
}

impl EffectGuestRange {
    pub fn new(start: u64, length: u64) -> Result<Self, Error> {
        if length == 0 || (start | length) & (PAGE_SIZE - 1) != 0 {
            return Err(Error::InvalidPage);
        }
        let end = start.checked_add(length).ok_or(Error::InvalidPage)?;
        Ok(Self { start, end })
    }

    pub const fn start(self) -> u64 {
        self.start
    }

    pub const fn length(self) -> u64 {
        self.end - self.start
    }
}

/// Linux の実行候補用。機器を直接所有する VM には DMA 範囲外の領域を使う。
#[derive(Clone, Copy)]
pub struct LinuxExecMemory {
    base: u64,
    pages: usize,
}

impl LinuxExecMemory {
    /// # Safety
    /// 起動時に確保した専用領域を VM の寿命まで保持し、機器や他の VM に公開しないこと。
    pub unsafe fn new(base: u64, pages: usize) -> Result<Self, Error> {
        let bytes = (pages as u64).checked_mul(PAGE_SIZE).ok_or(Error::InvalidPage)?;
        let end = base.checked_add(bytes).ok_or(Error::InvalidPage)?;
        if base == 0 || pages == 0 || base & (PAGE_SIZE - 1) != 0 || end > 1 << 52 {
            return Err(Error::InvalidPage);
        }
        Ok(Self { base, pages })
    }

    /// 先に公開したコードを上書きしないよう、プログラムごとに領域を分ける。
    pub fn split_at(self, pages: usize) -> Result<(Self, Self), Error> {
        if pages == 0 || pages >= self.pages {
            return Err(Error::InvalidPage);
        }
        let next = self.address(pages).ok_or(Error::InvalidPage)?;
        Ok((Self { base: self.base, pages }, Self { base: next, pages: self.pages - pages }))
    }

    fn check(self, table: &NestedPageTable, count: usize) -> Result<(), Error> {
        let end = self.base + self.pages as u64 * PAGE_SIZE;
        if self.pages != count || (self.base < table.guest_base + table.guest_memory_size()
            && end > table.guest_base)
        {
            return Err(Error::InvalidPage);
        }
        Ok(())
    }

    pub const fn allocation(self) -> (u64, usize) {
        (self.base, self.pages)
    }

    pub fn address(self, slot: usize) -> Option<u64> {
        (slot < self.pages).then(|| self.base + slot as u64 * PAGE_SIZE)
    }
}

/// 同じゲスト範囲に対する二つの私有領域。実アドレスはホスト内だけで照合する。
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct MappingBacking {
    range: EffectGuestRange,
    source: u64,
    target: u64,
}

impl MappingBacking {
    /// # Safety
    /// 照合が終わるまで両ドメインとページテーブルの変更を停止する。
    pub unsafe fn inspect(
        source: &NestedPageTable,
        target: &NestedPageTable,
        range: EffectGuestRange,
    ) -> Result<Self, Error> {
        let source = unsafe { source.verified_private_range(range)? };
        let target = unsafe { target.verified_private_range(range)? };
        if source.abs_diff(target) < range.length() {
            return Err(Error::InvalidState);
        }
        Ok(Self { range, source, target })
    }

    /// 再開試験で末尾の私有ページ2枚の位置だけを入れ替え、照合後に元の対応を戻す。
    ///
    /// # Safety
    /// 退避から復元の確認まで、両ドメインの全 vCPU とページテーブルの更新を止める。
    #[cfg(any(test, feature = "ea-recovery-backing-test", feature = "ea-publication-backing-test", feature = "ea-seal-backing-test",
              feature = "ea-process-share-test"))]
    pub unsafe fn inspect_moved_tail(
        source: &NestedPageTable,
        target: &NestedPageTable,
        range: EffectGuestRange,
    ) -> Result<Option<Self>, Error> {
        if range.length() < 2 * PAGE_SIZE {
            return Err(Error::InvalidPage);
        }
        let before = unsafe { Self::inspect(source, target, range)? };
        let leaf = |page| {
            let (table, index) = target.page_entry(page)?;
            Ok::<_, Error>(unsafe { (table as *mut u64).add(index) })
        };
        let left = leaf(range.end - 2 * PAGE_SIZE)?;
        let right = leaf(range.end - PAGE_SIZE)?;

        // 連続した2枚の実アドレスだけを交換し、権限と参照・更新ビットは各位置に残す。
        unsafe {
            let a = read_volatile(left);
            let b = read_volatile(right);
            let moved_a = a.checked_add(PAGE_SIZE).ok_or(Error::InvalidPage)?;
            let moved_b = b.checked_sub(PAGE_SIZE).ok_or(Error::InvalidPage)?;
            write_volatile(left, moved_a);
            write_volatile(right, moved_b);
            let moved = read_volatile(left) == moved_a && read_volatile(right) == moved_b;
            let observed = Self::inspect(source, target, range);
            write_volatile(left, a);
            write_volatile(right, b);
            if !moved || Self::inspect(source, target, range)? != before {
                return Err(Error::InvalidState);
            }
            Ok(observed.ok())
        }
    }

    /// 発行記録にある部分だけが読み取り専用で、残りが元の私有ページであることを確認する。
    ///
    /// # Safety
    /// 両側の vCPU とページテーブルの更新を停止した状態で呼び出す。
    pub unsafe fn verify_live(
        self,
        source: &NestedPageTable,
        target: &NestedPageTable,
        mappings: impl Iterator<Item = EffectGuestRange> + Clone,
    ) -> Result<(), Error> {
        let start = self.range.start;
        let length = self.range.length();
        if unsafe { source.verified_private_range(self.range)? } != self.source
            || target.guest_host_address(start, length) != Some(self.target)
            || mappings.clone().any(|part| part.start < start || part.end > self.range.end)
        {
            return Err(Error::InvalidState);
        }

        target.check_shared_range(start, self.target, length)?;
        // 私有部分と共有部分が混在しても、上位表の照合は範囲全体で一度だけ行う。
        target.verify_ram_links(self.range)?;
        for page in (start..self.range.end).step_by(PAGE_SIZE as usize) {
            let range = EffectGuestRange::new(page, PAGE_SIZE)?;
            let offset = page - start;
            let count = mappings.clone().filter(|part| part.start <= page && page < part.end).count();
            match count {
                0 => {
                    if unsafe { target.private_leaves(range)? } != self.target + offset {
                        return Err(Error::InvalidState);
                    }
                }
                1 => unsafe { target.readonly_leaves(range, self.source + offset)? },
                _ => return Err(Error::InvalidState),
            }
        }
        Ok(())
    }

    /// # Safety
    /// 旧アクセス停止後に両側の対応を再検査し、消去中は全 CPU と DMA のアクセスを止める。
    pub unsafe fn clear_source(self) {
        unsafe { core::ptr::write_bytes(self.source as *mut u8, 0, self.range.length() as usize) };
    }

    /// # Safety
    /// 再照合済みの共有元全体を読み出せる状態で、検査中の CPU と DMA の書き込みを止める。
    pub unsafe fn source_zeroed(self) -> bool {
        let words = self.range.length() as usize / core::mem::size_of::<u64>();
        let source = unsafe { core::slice::from_raw_parts(self.source as *const u64, words) };
        source.iter().all(|&word| word == 0)
    }

    pub fn source_for(self, part: Self) -> Option<u64> {
        self.contains(part).then_some(part.source)
    }

    /// 部分的な引き渡しでも、初回に固定した両側の位置から逸脱させない。
    fn contains(self, part: Self) -> bool {
        self.addresses(part.range) == Some((part.source, part.target))
    }

    fn addresses(self, range: EffectGuestRange) -> Option<(u64, u64)> {
        if range.start < self.range.start || range.end > self.range.end {
            return None;
        }
        let offset = range.start - self.range.start;
        Some((self.source + offset, self.target + offset))
    }

    /// 予約した範囲だけを読み取り専用・実行不可で公開する。変更前の不一致は未発行。
    ///
    /// # Safety
    /// 両側の vCPU と表の更新を止める。変更後は変換を無効化し、エラー時は再入場させない。
    pub unsafe fn install_readonly(
        self, source: &NestedPageTable, target: &NestedPageTable, range: EffectGuestRange,
    ) -> Result<bool, Error> {
        let Ok(pages) = u32::try_from(range.length() / PAGE_SIZE) else {
            return Ok(false);
        };
        let observed = unsafe { Self::inspect(source, target, range) };
        let Some(host) = observed.ok().and_then(|part| self.source_for(part)) else {
            return Ok(false);
        };

        unsafe { self.install_checked(target, range, host, pages)? };
        Ok(true)
    }

    unsafe fn install_checked(
        self, target: &NestedPageTable, range: EffectGuestRange, host: u64, pages: u32,
    ) -> Result<(), Error> {
        unsafe {
            target.map_shared_range(range.start, host, pages, false)?;
            self.verify_revocation(target, range, host)
        }
    }

    /// # Safety
    /// 旧アクセスの停止と変換の無効化を確認するまで、対象を再入場させない。
    pub unsafe fn remove_readonly(
        self, target: &NestedPageTable, range: EffectGuestRange, source: u64,
    ) -> Result<(), Error> {
        let pages = u32::try_from(range.length() / PAGE_SIZE).map_err(|_| Error::InvalidPage)?;
        unsafe {
            self.verify_revocation(target, range, source)?;
            target.restore_owned_range(range.start, pages)
        }
    }

    /// 解除対象と復元先の両方を、発行時に固定した実ページと照合する。
    ///
    /// # Safety
    /// 検査から復元まで対象の vCPU とページテーブル更新を停止すること。
    pub unsafe fn verify_revocation(
        self, target: &NestedPageTable, range: EffectGuestRange, source: u64,
    ) -> Result<(), Error> {
        let current = target.guest_host_address(range.start, range.length()).ok_or(Error::InvalidPage)?;
        if self.addresses(range) != Some((source, current)) {
            return Err(Error::InvalidState);
        }
        unsafe { target.verify_readonly_range(range, source) }
    }

    /// # Safety
    /// 復元後の検査が終わるまで対象の vCPU とページテーブル更新を停止すること。
    pub unsafe fn verify_restored(self, target: &NestedPageTable, range: EffectGuestRange) -> Result<(), Error> {
        let (_, expected) = self.addresses(range).ok_or(Error::InvalidState)?;
        if unsafe { target.verified_private_range(range)? } != expected {
            return Err(Error::InvalidState);
        }
        Ok(())
    }
}

/// 起動時に固定する実行可能な物理区間。登録上限を超えた範囲は切り捨てない。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CodeRanges {
    ranges: [Option<EffectGuestRange>; 8],
    count: usize,
}

impl CodeRanges {
    pub fn insert(&mut self, start: u64, length: u64) -> Result<(), Error> {
        let first = start & !(PAGE_SIZE - 1);
        let end = start.checked_add(length)
            .and_then(|end| end.checked_add(PAGE_SIZE - 1))
            .ok_or(Error::InvalidPage)? & !(PAGE_SIZE - 1);
        if length == 0 || self.count == self.ranges.len() {
            return Err(Error::InvalidPage);
        }
        self.ranges[self.count] = Some(EffectGuestRange::new(first, end - first)?);
        self.count += 1;
        Ok(())
    }

    pub fn coalesce(&mut self) -> Result<(), Error> {
        self.ranges[..self.count].sort_unstable_by_key(|range| range.map(|range| range.start));
        let mut next = 0;
        for index in 0..self.count {
            let range = self.ranges[index].ok_or(Error::InvalidPage)?;
            if next != 0 {
                let last = self.ranges[next - 1].ok_or(Error::InvalidPage)?;
                if range.start <= last.end {
                    let end = range.end.max(last.end);
                    self.ranges[next - 1] = Some(EffectGuestRange::new(last.start, end - last.start)?);
                    continue;
                }
            }
            self.ranges[next] = Some(range);
            next += 1;
        }
        self.ranges[next..].fill(None);
        self.count = next;
        Ok(())
    }

    pub fn range_count(&self) -> usize {
        self.count
    }

    pub fn range_at(&self, index: usize) -> Option<EffectGuestRange> {
        self.ranges.get(index).copied().flatten()
    }

    pub fn page_count(&self) -> usize {
        self.ranges[..self.count].iter().flatten()
            .map(|range| (range.length() / PAGE_SIZE) as usize)
            .sum()
    }

    pub fn page_at(&self, mut index: usize) -> Option<u64> {
        for range in self.ranges[..self.count].iter().flatten() {
            let pages = (range.length() / PAGE_SIZE) as usize;
            if index < pages {
                return Some(range.start + index as u64 * PAGE_SIZE);
            }
            index -= pages;
        }
        None
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn fits(&self, size: u64) -> bool {
        self.ranges[..self.count].iter().flatten().all(|range| range.end <= size)
    }

    pub fn covers(&self, start: u64, end: u64) -> bool {
        self.ranges[..self.count].iter().flatten().any(|range| {
            range.start <= start && end <= range.end
        })
    }

    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        self.ranges[..self.count].iter().flatten().any(|range| {
            range.start < end && start < range.end
        })
    }
}

/// Exact EPT mapping of authorized normal RAM. The trusted resource allocator
/// supplies the physical address and checked CPU address width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectRamMapping {
    range: EffectGuestRange,
    host: u64,
    flags: u64,
}

impl EffectRamMapping {
    pub fn new(
        range: EffectGuestRange,
        host: u64,
        rights: u8,
        physical_address_bits: u8,
    ) -> Result<Self, Error> {
        // Only R, R/W and R/X are supported. An execute-only leaf would
        // require a separate EPT capability check.
        if !matches!(rights, 0b001 | 0b011 | 0b101)
            || !(32..=52).contains(&physical_address_bits)
            || host == 0
            || host & (PAGE_SIZE - 1) != 0
        {
            return Err(Error::InvalidPage);
        }
        let limit = 1u64 << physical_address_bits;
        if host
            .checked_add(range.length())
            .filter(|end| *end <= limit)
            .is_none()
        {
            return Err(Error::InvalidPage);
        }
        Ok(Self {
            range,
            host,
            flags: (EPT_WRITE_BACK << 3) | u64::from(rights),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedPageResources {
    pub root: u64,
    pub level3: u64,
    pub level3_pages: usize,
    pub level2: u64,
    pub level2_pages: usize,
    /// A zero address and count select fixed 2 MiB leaves for private AMD RAM.
    pub level1: u64,
    pub level1_pages: usize,
    pub device_level1: u64,
    pub device_level1_pages: usize,
    pub device_state: u64,
    pub guest_base: u64,
    pub guest_pages: usize,
}

/// 起動時に確保したホスト物理範囲を開始位置順に照合する。
/// 未使用の表だけは開始位置とページ数をともにゼロとする。
pub fn validate_page_allocations(runs: &mut [(u64, usize)]) -> Result<(), Error> {
    runs.sort_unstable_by_key(|&(start, _)| start);
    let mut end = 0;
    for &(start, pages) in runs.iter() {
        if (start, pages) == (0, 0) {
            continue;
        }
        if start == 0 || start < end || start % PAGE_SIZE != 0 || pages == 0 {
            return Err(Error::InvalidPage);
        }
        let bytes = (pages as u64).checked_mul(PAGE_SIZE).ok_or(Error::InvalidPage)?;
        end = start.checked_add(bytes).ok_or(Error::InvalidPage)?;
    }
    Ok(())
}

impl NestedPageResources {
    pub fn allocations(&self) -> [(u64, usize); 7] {
        [
            (self.root, 1),
            (self.level3, self.level3_pages),
            (self.level2, self.level2_pages),
            (self.level1, self.level1_pages),
            (self.device_level1, self.device_level1_pages),
            (self.device_state, 1),
            (self.guest_base, self.guest_pages),
        ]
    }

    pub fn validate(self) -> Result<(), Error> {
        let required_level1_pages = self.guest_pages.div_ceil(ENTRY_COUNT);
        let required_level3_pages = self.level2_pages.div_ceil(ENTRY_COUNT);
        if self.guest_pages == 0
            || required_level1_pages > ENTRY_COUNT
            || required_level3_pages == 0
            || required_level3_pages > ENTRY_COUNT
            || self.level3_pages != required_level3_pages
            || self.level2_pages == 0
            || self.level2_pages > ENTRY_COUNT * ENTRY_COUNT
            || self.device_level1_pages == 0
        {
            return Err(Error::InvalidPage);
        }

        if self.level1_pages == 0 {
            if self.level1 != 0 || !Self::supports_large_ram(self.guest_base, self.guest_pages) {
                return Err(Error::InvalidPage);
            }
        } else if self.level1_pages != required_level1_pages {
            return Err(Error::InvalidPage);
        }
        validate_page_allocations(&mut self.allocations())
    }

    /// Table pages covering RAM from GPA zero and one compact external BAR window.
    pub fn compact_device_tables(start: u64, bytes: u64) -> Option<(usize, usize, usize)> {
        let last = start.checked_add(bytes.checked_sub(1)?)?;
        if last >= 1 << 48 {
            return None;
        }

        let level2 = 1 + (last >> 30) as usize;
        let device_level1 = 1 + (last / LARGE_PAGE_SIZE - start / LARGE_PAGE_SIZE) as usize;
        Some((level2.div_ceil(ENTRY_COUNT), level2, device_level1))
    }

    pub fn supports_large_ram(base: u64, pages: usize) -> bool {
        base.is_multiple_of(LARGE_PAGE_SIZE) && pages.is_multiple_of(ENTRY_COUNT)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedPageTable {
    staging: Option<EffectGuestRange>,
    code: Option<EffectGuestRange>,
    linux_code: CodeRanges,
    backend: BackendKind,
    root: u64,
    level3: u64,
    level3_pages: usize,
    level1: u64,
    level1_pages: usize,
    level2: u64,
    level2_pages: usize,
    device_level1: u64,
    device_level1_pages: usize,
    device_state: u64,
    guest_base: u64,
    guest_pages: usize,
}

unsafe fn copy_dma_page(source: u64, target: u64) {
    for word in 0..ENTRY_COUNT {
        let value = unsafe { read_volatile((source as *const u64).add(word)) };
        unsafe { (target as *mut u64).add(word).write(value) };
    }
}

fn private_flags(backend: BackendKind, code: Option<EffectGuestRange>, linux_code: &CodeRanges, page: u64) -> u64 {
    if !linux_code.is_empty() {
        let (frozen, _, writable, _) = staging::code_permissions(backend);
        return if linux_code.covers(page, page + PAGE_SIZE) { frozen } else { writable };
    }
    let executable = code.map(|range| (range.start..range.end).contains(&page));
    match (backend, executable) {
        (BackendKind::IntelVmx, None) => EPT_LEAF_WRITE_BACK,
        (BackendKind::AmdSvm, None) => NPT_PRESENT_WRITE_USER,
        (BackendKind::IntelVmx, Some(true)) => EPT_LEAF_WRITE_BACK & !2,
        (BackendKind::AmdSvm, Some(true)) => NPT_PRESENT_WRITE_USER & !2,
        (BackendKind::IntelVmx, Some(false)) => EPT_LEAF_WRITE_BACK & !4,
        (BackendKind::AmdSvm, Some(false)) => NPT_PRESENT_WRITE_USER | (1 << 63),
    }
}

impl NestedPageTable {
    /// Builds a four-level translation for the contiguous RAM owned by a Domain.
    /// No guest physical address outside that RAM is mapped.
    ///
    /// # Safety
    /// Every address in `resources` must be identity-mapped, writable, and
    /// exclusively owned by mBoot for the lifetime of the returned table.
    pub unsafe fn initialize(
        backend: BackendKind,
        resources: NestedPageResources,
    ) -> Result<Self, Error> {
        unsafe { Self::initialize_with_code(backend, resources, None) }
    }

    /// # Safety
    /// initialize と同じ所有条件で、実行を許す私有ページをロード前に固定する。
    pub unsafe fn initialize_with_code(
        backend: BackendKind,
        resources: NestedPageResources,
        code: Option<EffectGuestRange>,
    ) -> Result<Self, Error> {
        unsafe { Self::initialize_protected(backend, resources, code, CodeRanges::default()) }
    }

    /// # Safety
    /// initialize と同じ所有条件で、署名した Linux の命令ページを実行不可で固定する。
    pub unsafe fn initialize_with_linux_code(
        backend: BackendKind,
        resources: NestedPageResources,
        code: CodeRanges,
    ) -> Result<Self, Error> {
        if code.is_empty() || !code.fits(resources.guest_pages as u64 * PAGE_SIZE)
            || resources.level1_pages == 0
        {
            return Err(Error::InvalidPage);
        }
        unsafe { Self::initialize_protected(backend, resources, None, code) }
    }

    unsafe fn initialize_protected(
        backend: BackendKind,
        resources: NestedPageResources,
        code: Option<EffectGuestRange>,
        linux_code: CodeRanges,
    ) -> Result<Self, Error> {
        if let Some(range) = code {
            if resources.level1_pages == 0 || range.end / PAGE_SIZE > resources.guest_pages as u64 {
                return Err(Error::InvalidPage);
            }
        }
        resources.validate()?;
        if resources.level1_pages == 0 && backend != BackendKind::AmdSvm {
            return Err(Error::InvalidPage);
        }

        // SAFETY: The function contract gives mBoot exclusive writable ownership.
        unsafe { write_bytes(resources.root as *mut u8, 0, PAGE_SIZE as usize) };
        unsafe {
            write_bytes(
                resources.level3 as *mut u8,
                0,
                resources.level3_pages * PAGE_SIZE as usize,
            );
            write_bytes(
                resources.level2 as *mut u8,
                0,
                resources.level2_pages * PAGE_SIZE as usize,
            );
            write_bytes(
                resources.device_level1 as *mut u8,
                0,
                resources.device_level1_pages * PAGE_SIZE as usize,
            );
            write_bytes(resources.device_state as *mut u8, 0, PAGE_SIZE as usize);
        }
        let link_flags = match backend {
            BackendKind::IntelVmx => EPT_READ_WRITE_EXECUTE,
            BackendKind::AmdSvm => NPT_PRESENT_WRITE_USER,
        };
        // SAFETY: All tables were validated, zeroed, and are exclusively owned.
        unsafe {
            for index in 0..resources.level3_pages {
                write_entry(
                    resources.root,
                    index,
                    (resources.level3 + index as u64 * PAGE_SIZE) | link_flags,
                );
            }
            write_entry(resources.level3, 0, resources.level2 | link_flags);
            if resources.level1_pages == 0 {
                for index in 0..resources.guest_pages / ENTRY_COUNT {
                    let host = resources.guest_base + index as u64 * LARGE_PAGE_SIZE;
                    write_entry(
                        resources.level2,
                        index,
                        host | link_flags | NESTED_LARGE_PAGE,
                    );
                }
            } else {
                // Only the unused tail needs clearing. Every live entry is overwritten.
                let unused = resources.level1_pages * ENTRY_COUNT - resources.guest_pages;
                if unused != 0 {
                    write_bytes(
                        (resources.level1 as *mut u64).add(resources.guest_pages),
                        0,
                        unused,
                    );
                }
                for index in 0..resources.level1_pages {
                    write_entry(
                        resources.level2,
                        index,
                        (resources.level1 + index as u64 * PAGE_SIZE) | link_flags,
                    );
                }

                for index in 0..resources.guest_pages {
                    let leaf_flags = private_flags(backend, code, &linux_code, index as u64 * PAGE_SIZE);
                    let table = resources.level1 + (index / ENTRY_COUNT) as u64 * PAGE_SIZE;
                    write_entry(
                        table,
                        index % ENTRY_COUNT,
                        (resources.guest_base + index as u64 * PAGE_SIZE) | leaf_flags,
                    );
                }
            }

            write_bytes(
                resources.guest_base as *mut u8,
                0,
                resources.guest_pages * PAGE_SIZE as usize,
            );
        }

        Ok(Self {
            staging: None,
            code,
            linux_code,
            backend,
            root: resources.root,
            level3: resources.level3,
            level3_pages: resources.level3_pages,
            level1: resources.level1,
            level1_pages: resources.level1_pages,
            level2: resources.level2,
            level2_pages: resources.level2_pages,
            device_level1: resources.device_level1,
            device_level1_pages: resources.device_level1_pages,
            device_state: resources.device_state,
            guest_base: resources.guest_base,
            guest_pages: resources.guest_pages,
        })
    }

    pub fn linux_code_ranges(&self) -> usize {
        self.linux_code.range_count()
    }

    pub fn linux_code_range(&self, index: usize) -> Option<EffectGuestRange> {
        self.linux_code.range_at(index)
    }

    pub fn linux_code_pages(&self) -> usize {
        self.linux_code.page_count()
    }

    pub fn linux_code_page(&self, index: usize) -> Option<u64> {
        self.linux_code.page_at(index)
    }

    /// # Safety
    /// 対象 VM と変換表の更新を停止したまま、全実行ページを確認すること。
    pub unsafe fn verify_published_linux_code(&self) -> Result<(), Error> {
        if self.linux_code.is_empty() {
            return Err(Error::InvalidState);
        }
        for index in 0..self.linux_code.page_count() {
            let page = self.linux_code.page_at(index).ok_or(Error::InvalidPage)?;
            let (table, slot) = self.page_entry(page)?;
            let current = unsafe { read_volatile((table as *const u64).add(slot)) };
            let expected = self.guest_base + page | self.exec_permissions().1;
            if current & !self.exec_permissions().3 != expected {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    pub fn contains_linux_code(&self, page: u64) -> bool {
        page.checked_add(PAGE_SIZE)
            .is_some_and(|end| self.linux_code.covers(page, end))
    }

    /// # Safety
    /// IPM が全ページを承認し、対象 VM と DMA を停止したまま呼ぶこと。
    pub unsafe fn publish_linux_code(&self) -> Result<(), Error> {
        if self.linux_code.is_empty() {
            return Err(Error::InvalidState);
        }
        for index in 0..self.linux_code.page_count() {
            let page = self.linux_code.page_at(index).ok_or(Error::InvalidPage)?;
            let (table, slot) = self.page_entry(page)?;
            let current = unsafe { read_volatile((table as *const u64).add(slot)) };
            let expected = self.guest_base + page | self.exec_permissions().0;
            if current & !self.exec_permissions().3 != expected {
                return Err(Error::InvalidState);
            }
        }
        for index in 0..self.linux_code.page_count() {
            let page = self.linux_code.page_at(index).ok_or(Error::InvalidPage)?;
            let (table, slot) = self.page_entry(page)?;
            let value = self.guest_base + page | self.exec_permissions().1;
            unsafe { write_volatile((table as *mut u64).add(slot), value) };
            if unsafe { read_volatile((table as *const u64).add(slot)) } != value {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    /// 署名済みのモジュール領域を通常の RAM から切り離す。
    ///
    /// # Safety
    /// 起動前の専有状態で呼ぶ。available は起動データ、共有領域、DMA の対象から
    /// 除いた未使用の区間に限る。Linux の通常メモリとしては通知しないこと。
    pub unsafe fn reserve_linux_modules<'a>(
        &self, catalog: &'a crate::effect::linux_module::Catalog<'a>, available: EffectGuestRange,
    ) -> Result<ModuleReservation<'a>, Error> {
        if catalog.region() != Some(available) || self.linux_code.is_empty() {
            return Err(Error::InvalidPage);
        }
        // 最後のページで競合しても、先頭の変換を変更しない。
        unsafe { self.verified_private_range(available)? };
        for page in (available.start..available.end).step_by(PAGE_SIZE as usize) {
            let (table, index) = self.page_entry(page)?;
            unsafe { write_volatile((table as *mut u64).add(index), 0) };
        }
        Ok(ModuleReservation::new(self, catalog))
    }

    /// Linux の実行候補を変更せずに検査する。
    ///
    /// # Safety
    /// 呼び出し側は対象 VM の全 vCPU とページテーブルへの変更を停止する。
    pub unsafe fn validate_linux_runtime_code(&self, pages: &[u64], limit: u64) -> Result<(), Error> {
        if self.linux_code.is_empty()
            || pages.is_empty() || limit > self.guest_memory_size()
            || pages.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::InvalidPage);
        }
        let writable = self.exec_permissions().2;
        for &page in pages {
            if page & (PAGE_SIZE - 1) != 0 || page >= limit
                || self.linux_code.overlaps(page, page + PAGE_SIZE)
            {
                return Err(Error::InvalidPage);
            }
            let range = EffectGuestRange::new(page, PAGE_SIZE)?;
            unsafe { self.verified_private_range(range)? };
            let (table, slot) = self.page_entry(page)?;
            let current = unsafe { read_volatile((table as *const u64).add(slot)) };
            if current & !self.translation_bits() != self.guest_base + page | writable {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    /// Linux の検査済み実行候補をまとめて読み取り専用・実行禁止にする。
    ///
    /// # Safety
    /// 呼び出し側は対象 VM の全 vCPU とページテーブルへの変更を停止する。
    /// 専用領域を使わない場合は DMA も停止する。専用領域は未使用のものに限る。
    /// 成功後はネストした変換を無効化してから IPM に内容を提示すること。
    pub unsafe fn freeze_linux_runtime_code(&self, pages: &[u64], limit: u64) -> Result<(), Error> {
        unsafe { self.freeze_linux_pages(pages, limit, None) }
    }

    /// # Safety
    /// freeze_linux_runtime_code と同じ排他条件を守り、専用領域は一度だけ使うこと。
    pub unsafe fn freeze_linux_pages(
        &self, pages: &[u64], limit: u64, private: Option<LinuxExecMemory>,
    ) -> Result<(), Error> {
        unsafe { self.validate_linux_runtime_code(pages, limit)? };
        if let Some(memory) = private {
            memory.check(self, pages.len())?;
        }
        for (index, &page) in pages.iter().enumerate() {
            let (table, slot) = self.page_entry(page)?;
            let source = self.guest_base + page;
            let target = match private {
                Some(memory) => {
                    let host = memory.address(index).ok_or(Error::InvalidPage)?;
                    // DMA と競合し得る元ページは信頼せず、コピー後の内容だけを検査する。
                    unsafe { copy_dma_page(source, host) };
                    host
                }
                None => source,
            };
            let value = target | self.exec_permissions().0;
            unsafe { write_volatile((table as *mut u64).add(slot), value) };
            if unsafe { read_volatile((table as *const u64).add(slot)) } != value {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    /// IPM に渡す Linux 実行候補が、凍結後も同じ私有ページであることを確認する。
    ///
    /// # Safety
    /// 対象 VM と DMA を停止し、ネストした変換を失効させた後に呼ぶこと。
    pub unsafe fn frozen_linux_runtime_page(&self, page: u64, limit: u64) -> Result<u64, Error> {
        unsafe { self.verify_linux_page(page, limit, None) }
    }

    /// # Safety
    /// 凍結時と同じ専用ページを指定し、検査中は割り当てと内容を変更しないこと。
    pub unsafe fn verify_linux_page(
        &self, page: u64, limit: u64, private: Option<u64>,
    ) -> Result<u64, Error> {
        if self.linux_code.is_empty()
            || page & (PAGE_SIZE - 1) != 0 || page >= limit || limit > self.guest_memory_size()
            || self.linux_code.overlaps(page, page + PAGE_SIZE)
        {
            return Err(Error::InvalidPage);
        }
        let range = EffectGuestRange::new(page, PAGE_SIZE)?;
        self.verify_ram_links(range)?;
        let host = private.unwrap_or(self.owned_page_host_address(page).ok_or(Error::InvalidPage)?);
        self.check_shared_range(page, host, PAGE_SIZE)?;
        let (table, slot) = self.page_entry(page)?;
        let current = unsafe { read_volatile((table as *const u64).add(slot)) };
        if current & !self.exec_permissions().3 != host | self.exec_permissions().0 {
            return Err(Error::InvalidState);
        }
        Ok(host)
    }

    /// IPM が承認した Linux ページ群を一括で実行専用にする。
    ///
    /// # Safety
    /// 呼び出し側は対象 VM の全 vCPU、機器の DMA、共有先の書き込みを停止し、
    /// 全ページの内容と署名済み権限を照合しておくこと。失敗時も停止を維持する。
    /// 成功後は再開前にネストした変換キャッシュを無効化すること。
    pub unsafe fn publish_linux_runtime_code(&self, pages: &[u64], limit: u64) -> Result<(), Error> {
        unsafe { self.publish_linux_pages(pages, limit, None) }
    }

    /// # Safety
    /// IPM が照合した順序と領域を維持し、公開後に変換キャッシュを失効させること。
    pub unsafe fn publish_linux_pages(
        &self, pages: &[u64], limit: u64, private: Option<LinuxExecMemory>,
    ) -> Result<(), Error> {
        if let Some(memory) = private {
            memory.check(self, pages.len())?;
        }
        if self.linux_code.is_empty()
            || pages.is_empty() || limit > self.guest_memory_size()
            || pages.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::InvalidPage);
        }
        let new_flags = self.exec_permissions().1;
        for (index, &page) in pages.iter().enumerate() {
            let host = private.and_then(|memory| memory.address(index));
            unsafe { self.verify_linux_page(page, limit, host)? };
        }
        for (index, &page) in pages.iter().enumerate() {
            let (table, slot) = self.page_entry(page)?;
            let host = private.and_then(|memory| memory.address(index)).unwrap_or(self.guest_base + page);
            let value = host | new_flags;
            unsafe { write_volatile((table as *mut u64).add(slot), value) };
            if unsafe { read_volatile((table as *const u64).add(slot)) } != value {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    pub const fn root(&self) -> u64 {
        self.root
    }

    pub const fn guest_base(&self) -> u64 {
        self.guest_base
    }

    pub const fn guest_memory_size(&self) -> u64 {
        self.guest_pages as u64 * PAGE_SIZE
    }

    pub fn guest_host_address(&self, guest_address: u64, len: u64) -> Option<u64> {
        let end = guest_address.checked_add(len)?;
        if end > self.guest_memory_size() {
            return None;
        }
        self.guest_base.checked_add(guest_address)
    }

    /// ゲストが指定する結果の書き戻し先。端の1バイトでも保護領域なら拒否する。
    ///
    /// # Safety
    /// 書き戻し完了までゲストを停止し、変換表と割り当てを維持すること。
    pub unsafe fn output_address(&self, start: u64, size: u64, excluded: &CodeRanges) -> Option<u64> {
        let host = self.guest_host_address(start, size)?;
        if size == 0 || excluded.overlaps(start, start + size) {
            return None;
        }

        if self.level1_pages == 0 {
            self.check_shared_range(start, host, size).ok()?;
            let first = start / LARGE_PAGE_SIZE;
            let last = (start + size - 1) / LARGE_PAGE_SIZE;
            for index in first..=last {
                let leaf = self.directory_entry(index * LARGE_PAGE_SIZE, false).ok()?;
                let frame = self.guest_base + index * LARGE_PAGE_SIZE;
                self.verify_leaf(leaf, frame, Some(NPT_PRESENT_WRITE_USER | NESTED_LARGE_PAGE)).ok()?;
            }
            return Some(host);
        }

        let first = start & !(PAGE_SIZE - 1);
        let last = (start + size - 1) & !(PAGE_SIZE - 1);
        let range = EffectGuestRange::new(first, last - first + PAGE_SIZE).ok()?;
        unsafe { self.verified_private_range(range) }.ok()?;
        Some(host)
    }

    pub fn owned_page_host_address(&self, guest_page: u64) -> Option<u64> {
        if guest_page & (PAGE_SIZE - 1) != 0
            || guest_page.checked_add(PAGE_SIZE)? > self.guest_memory_size()
        {
            return None;
        }
        self.guest_base.checked_add(guest_page)
    }

    /// 固定コードの別名を共有窓から書き換えられないようにする。
    fn check_shared_range(&self, guest: u64, host: u64, length: u64) -> Result<(), Error> {
        let end = guest.checked_add(length).ok_or(Error::InvalidPage)?;
        let host_end = host.checked_add(length).ok_or(Error::InvalidPage)?;
        for range in [self.code, self.staging].into_iter().flatten()
            .chain(self.linux_code.ranges[..self.linux_code.count].iter().flatten().copied())
        {
            let first = self.guest_base.checked_add(range.start).ok_or(Error::InvalidPage)?;
            let last = self.guest_base.checked_add(range.end).ok_or(Error::InvalidPage)?;
            if (guest < range.end && end > range.start) || (host < last && host_end > first) {
                return Err(Error::InvalidPage);
            }
        }
        Ok(())
    }

    /// Replaces one stopped Domain mapping with a page owned by another Domain.
    ///
    /// # Safety
    /// Both addresses must denote live aligned pages. No vCPU may use this nested
    /// page table until the backend translation cache has been invalidated.
    pub unsafe fn map_shared_page(
        &self,
        guest_page: u64,
        host_page: u64,
        writable: bool,
    ) -> Result<(), Error> {
        self.check_shared_range(guest_page, host_page, PAGE_SIZE)?;
        let (table, index) = self.page_entry(guest_page)?;
        if host_page == 0 || host_page & (PAGE_SIZE - 1) != 0 {
            return Err(Error::InvalidPage);
        }
        let flags = match self.backend {
            BackendKind::IntelVmx => (6 << 3) | 1 | if writable { 1 << 1 } else { 0 },
            BackendKind::AmdSvm => NPT_PRESENT_USER_NO_EXECUTE | if writable { 1 << 1 } else { 0 },
        };
        unsafe { write_entry(table, index, host_page | flags) };
        Ok(())
    }

    /// Replaces a contiguous stopped-Domain range with pages owned by another
    /// Domain. Both ranges must be page aligned and equally sized.
    ///
    /// # Safety
    /// No vCPU may use this nested page table until its translation cache has
    /// been invalidated.
    pub unsafe fn map_shared_range(
        &self,
        guest_page: u64,
        host_page: u64,
        page_count: u32,
        writable: bool,
    ) -> Result<(), Error> {
        let last = u64::from(page_count.checked_sub(1).ok_or(Error::InvalidPage)?) * PAGE_SIZE;
        // The leaf array and guest RAM are contiguous. Validate both ends
        // before changing any entry, including a range crossing a table.
        self.page_entry(guest_page)?;
        self.page_entry(guest_page.checked_add(last).ok_or(Error::InvalidPage)?)?;
        self.check_shared_range(guest_page, host_page, last + PAGE_SIZE)?;
        if host_page == 0 || host_page % PAGE_SIZE != 0 || host_page.checked_add(last).is_none() {
            return Err(Error::InvalidPage);
        }
        for index in 0..u64::from(page_count) {
            let offset = index.checked_mul(PAGE_SIZE).ok_or(Error::InvalidPage)?;
            unsafe {
                self.map_shared_page(
                    guest_page.checked_add(offset).ok_or(Error::InvalidPage)?,
                    host_page.checked_add(offset).ok_or(Error::InvalidPage)?,
                    writable,
                )?
            };
        }
        Ok(())
    }

    /// 固定領域を共有する前に、元の私有ページと権限を全ページで確認する。
    ///
    /// # Safety
    /// 呼出し元は確認から割当完了まで vCPU とページテーブルの変更を停止する。
    pub unsafe fn verified_private_range(&self, range: EffectGuestRange) -> Result<u64, Error> {
        self.verify_ram_links(range)?;
        unsafe { self.private_leaves(range) }
    }

    // 上位表を確認した区間に限り、同じ停止期間内に呼び出す。
    unsafe fn private_leaves(&self, range: EffectGuestRange) -> Result<u64, Error> {
        let host = self.guest_host_address(range.start, range.length()).ok_or(Error::InvalidPage)?;
        self.check_shared_range(range.start, host, range.length())?;
        unsafe { self.verify_owned_leaves(range, host)? };
        Ok(host)
    }

    unsafe fn verify_owned_leaves(&self, range: EffectGuestRange, host: u64) -> Result<(), Error> {
        // 私有期間の読み書きでハードウェアが設定する参照・更新ビットだけを除く。
        let history = match self.backend {
            BackendKind::IntelVmx => (1 << 8) | (1 << 9),
            BackendKind::AmdSvm => (1 << 5) | (1 << 6),
        };
        for page in (range.start..range.end).step_by(PAGE_SIZE as usize) {
            let (table, index) = self.page_entry(page)?;
            let actual = unsafe { read_volatile((table as *const u64).add(index)) };
            let expected = (host + (page - range.start)) | private_flags(self.backend, self.code, &self.linux_code, page);
            if actual & !history != expected {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    /// IPM の検査窓は、実行領域を分離した私有メモリに限る。
    ///
    /// # Safety
    /// 窓の検査と変更が終わるまで全 vCPU とページテーブルの更新を停止すること。
    pub unsafe fn verified_monitor_range(&self, range: EffectGuestRange) -> Result<u64, Error> {
        if self.code.is_none() {
            return Err(Error::InvalidPage);
        }
        unsafe { self.verified_private_range(range) }
    }

    /// Check the complete RAM aperture before admitting a private Application.
    /// Permission changes (e.g. the IPM clock) cannot introduce a foreign frame.
    ///
    /// # Safety
    /// All guests are stopped and the tables remain owned for the inspection.
    pub unsafe fn verify_ram_ownership(&self, ipm_clock: Option<u64>) -> Result<(), Error> {
        let range = EffectGuestRange::new(0, self.guest_memory_size())?;
        self.verify_ram_links(range)?;
        for page in (0..range.end).step_by(PAGE_SIZE as usize) {
            if page == crate::image::IPM_CLOCK_PAGE {
                if let Some(host) = ipm_clock {
                    let clock = EffectGuestRange::new(page, PAGE_SIZE)?;
                    unsafe { self.readonly_leaves(clock, host)? };
                    continue;
                }
            }
            let (table, index) = self.page_entry(page)?;
            let entry = unsafe { read_volatile((table as *const u64).add(index)) };
            if entry != 0 && entry & 0x000f_ffff_ffff_f000 != self.guest_base + page {
                return Err(Error::InvalidPage);
            }
        }
        Ok(())
    }

    // 初期化時に確保した表だけを読み、検査中のリンク先を直接参照しない。
    fn verify_ram_links(&self, range: EffectGuestRange) -> Result<(), Error> {
        if range.end > self.guest_memory_size() {
            return Err(Error::InvalidPage);
        }

        let first = range.start / LARGE_PAGE_SIZE;
        let last = (range.end - 1) / LARGE_PAGE_SIZE;
        for index in first..=last {
            let guest = index * LARGE_PAGE_SIZE;
            let (table, _) = self.page_entry(guest)?;
            let parent = self.directory_entry(guest, false)?;
            let link = unsafe { read_volatile(parent) };
            if link & !self.translation_bits() != self.table_link(table) {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    /// 指定した全ページが発行時と同一の読み取り専用・実行不可の割当か照合する。
    ///
    /// # Safety
    /// 呼出し元は全 vCPU とページテーブルへの変更を止めておく。
    pub unsafe fn verify_readonly_range(
        &self,
        range: EffectGuestRange,
        host: u64,
    ) -> Result<(), Error> {
        self.verify_ram_links(range)?;
        unsafe { self.readonly_leaves(range, host) }
    }

    // 上位表は呼出側で照合済み。共有中の書き込み履歴は許容しない。
    unsafe fn readonly_leaves(&self, range: EffectGuestRange, host: u64) -> Result<(), Error> {
        if host == 0 || host & (PAGE_SIZE - 1) != 0 || host.checked_add(range.length()).is_none() {
            return Err(Error::InvalidPage);
        }

        // ハードウェアによる参照ビットだけを許容する。書き込み履歴は無視しない。
        let (flags, accessed) = match self.backend {
            BackendKind::IntelVmx => ((6 << 3) | 1, 1 << 8),
            BackendKind::AmdSvm => (NPT_PRESENT_USER_NO_EXECUTE, 1 << 5),
        };
        for page in (range.start..range.end).step_by(PAGE_SIZE as usize) {
            let (table, index) = self.page_entry(page)?;
            let actual = unsafe { read_volatile((table as *const u64).add(index)) };
            let expected = (host + (page - range.start)) | flags;
            if actual & !accessed != expected {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    /// Restores a shared guest page to the Domain's own backing page.
    ///
    /// # Safety
    /// The vCPU must be stopped until the backend translation cache is invalidated.
    pub unsafe fn restore_owned_page(&self, guest_page: u64) -> Result<(), Error> {
        let (table, index) = self.page_entry(guest_page)?;
        let host_page = self
            .guest_base
            .checked_add(guest_page)
            .ok_or(Error::InvalidPage)?;
        if self.staging.is_some() {
            self.check_shared_range(guest_page, host_page, PAGE_SIZE)?;
        }
        let flags = private_flags(self.backend, self.code, &self.linux_code, guest_page);
        unsafe { write_entry(table, index, host_page | flags) };
        Ok(())
    }

    /// Restores a contiguous shared range to the Domain's original backing.
    ///
    /// # Safety
    /// No vCPU may use this nested page table until its translation cache has
    /// been invalidated.
    pub unsafe fn restore_owned_range(
        &self,
        guest_page: u64,
        page_count: u32,
    ) -> Result<(), Error> {
        let last = u64::from(page_count.checked_sub(1).ok_or(Error::InvalidPage)?) * PAGE_SIZE;
        // The leaf array and guest RAM are contiguous. Validate both ends
        // before changing any entry, including a range crossing a table.
        self.page_entry(guest_page)?;
        self.page_entry(guest_page.checked_add(last).ok_or(Error::InvalidPage)?)?;
        // 一部だけ復元してから凍結済みの候補に到達しないよう、先に全区間を確認する。
        if self.staging.is_some() {
            let host = self.owned_page_host_address(guest_page).ok_or(Error::InvalidPage)?;
            self.check_shared_range(guest_page, host, last + PAGE_SIZE)?;
        }
        for index in 0..u64::from(page_count) {
            let offset = index.checked_mul(PAGE_SIZE).ok_or(Error::InvalidPage)?;
            unsafe {
                self.restore_owned_page(
                    guest_page.checked_add(offset).ok_or(Error::InvalidPage)?,
                )?
            };
        }
        Ok(())
    }

    /// Makes a boot-reserved GPA aperture inaccessible before its first use.
    ///
    /// # Safety
    /// The Domain has never run with this EPT. The range contains no live guest
    /// state and must be excluded from its usual RAM and sharing contracts.
    pub unsafe fn reserve_effect_range(&self, range: EffectGuestRange) -> Result<(), Error> {
        let (entries, count) = self.effect_leaves(range)?;
        let backing = self
            .guest_base
            .checked_add(range.start)
            .ok_or(Error::InvalidPage)?;
        if backing.checked_add(range.length()).is_none() {
            return Err(Error::InvalidPage);
        }
        for index in 0..count {
            let expected = (backing + index as u64 * PAGE_SIZE) | EPT_LEAF_WRITE_BACK;
            // SAFETY: effect_leaves proves the range lies in allocated EPT
            // leaves. The caller excludes vCPU execution and other editors.
            if unsafe { read_volatile(entries.add(index)) } != expected {
                return Err(Error::InvalidState);
            }
        }
        for index in 0..count {
            // SAFETY: All leaves were checked before writing any.
            unsafe { write_volatile(entries.add(index), 0) };
        }
        Ok(())
    }

    /// Installs an authorized mapping into an empty EA aperture.
    ///
    /// # Safety
    /// All vCPUs sharing this EPT must be stopped and MBOOT must exclusively
    /// own its table. The host range must be initialized, allocated normal RAM
    /// covered by the current claim. The caller must finish invalidation on all
    /// relevant CPUs and recheck the issue gate before resuming any vCPU.
    pub unsafe fn install_effect_mapping(&self, mapping: EffectRamMapping) -> Result<(), Error> {
        self.check_shared_range(mapping.range.start, mapping.host, mapping.range.length())?;
        let (entries, count) = self.effect_leaves(mapping.range)?;
        for index in 0..count {
            // SAFETY: The caller owns this previously reserved inactive EPT.
            if unsafe { read_volatile(entries.add(index)) } != 0 {
                return Err(Error::InvalidState);
            }
        }
        for index in 0..count {
            let entry = (mapping.host + index as u64 * PAGE_SIZE) | mapping.flags;
            // SAFETY: The entire aperture was checked before writing any leaf.
            unsafe { write_volatile(entries.add(index), entry) };
        }
        Ok(())
    }

    /// Clears exactly this EA mapping, without restoring access to the old
    /// backing pages. An unrelated mapping leaves the whole range untouched.
    ///
    /// # Safety
    /// The issue gate must be closed and all vCPUs sharing this EPT stopped.
    /// Successful return does not prove cache invalidation or DMA revocation.
    pub unsafe fn remove_effect_mapping(&self, mapping: EffectRamMapping) -> Result<(), Error> {
        let (entries, count) = self.effect_leaves(mapping.range)?;
        for index in 0..count {
            let expected = (mapping.host + index as u64 * PAGE_SIZE) | mapping.flags;
            // SAFETY: The caller owns the stopped Domain's EPT.
            if unsafe { read_volatile(entries.add(index)) } != expected {
                return Err(Error::InvalidState);
            }
        }
        for index in 0..count {
            // SAFETY: All leaves were verified as part of this mapping.
            unsafe { write_volatile(entries.add(index), 0) };
        }
        Ok(())
    }

    fn effect_leaves(&self, range: EffectGuestRange) -> Result<(*mut u64, usize), Error> {
        if self.backend != BackendKind::IntelVmx {
            return Err(Error::UnsupportedCpu);
        }
        let start = usize::try_from(range.start / PAGE_SIZE).map_err(|_| Error::InvalidPage)?;
        let end = usize::try_from(range.end / PAGE_SIZE).map_err(|_| Error::InvalidPage)?;
        if end > self.guest_pages || end > self.level1_pages * ENTRY_COUNT {
            return Err(Error::InvalidPage);
        }
        let byte_offset = start
            .checked_mul(size_of::<u64>())
            .ok_or(Error::InvalidPage)?;
        let address = self
            .level1
            .checked_add(byte_offset as u64)
            .ok_or(Error::InvalidPage)?;
        Ok((address as *mut u64, end - start))
    }

    /// Maps one physical device page into a stopped Domain with non-executable,
    /// uncacheable semantics.
    ///
    /// # Safety
    /// `host_page` must be a validated device MMIO page. The vCPU must remain
    /// stopped until the nested translation cache has been invalidated.
    pub unsafe fn map_device_page(&self, guest_page: u64, host_page: u64) -> Result<(), Error> {
        self.check_shared_range(guest_page, host_page, PAGE_SIZE)?;
        let (table, index) = self.page_entry(guest_page)?;
        if host_page == 0 || host_page & (PAGE_SIZE - 1) != 0 || host_page >> 52 != 0 {
            return Err(Error::InvalidPage);
        }
        let flags = match self.backend {
            BackendKind::IntelVmx => EPT_DEVICE_READ_WRITE,
            BackendKind::AmdSvm => NPT_DEVICE_READ_WRITE,
        };
        unsafe { write_entry(table, index, host_page | flags) };
        Ok(())
    }

    /// Maps a PCI BAR into sparse guest-physical MMIO space. Aligned portions
    /// use 2 MiB nested leaves so a large GPU aperture does not consume one
    /// page-table entry per 4 KiB page.
    ///
    /// # Safety
    /// The complete host range must be validated device MMIO. The vCPU must be
    /// stopped until the nested translation cache has been invalidated.
    pub unsafe fn map_device_range(
        &self,
        guest_start: u64,
        host_start: u64,
        len: u64,
    ) -> Result<(), Error> {
        let flags = match self.backend {
            BackendKind::IntelVmx => EPT_DEVICE_READ_WRITE,
            BackendKind::AmdSvm => NPT_DEVICE_READ_WRITE,
        };
        unsafe { self.map_external(guest_start, host_start, len, Some(flags)) }
    }

    /// 通常 RAM の外側に実行不可の共有領域を公開する。
    ///
    /// # Safety
    /// ホスト側は専用に確保した RAM に限る。全 vCPU を止めて変換を無効化すること。
    pub unsafe fn map_external_shared(
        &self, guest: u64, host: u64, len: u64, writable: bool,
    ) -> Result<(), Error> {
        let flags = self.external_flags(writable);
        unsafe { self.map_external(guest, host, len, Some(flags)) }
    }

    /// 共有窓の変換表だけを用意し、Ready まで末端の全項目を空に保つ。
    ///
    /// # Safety
    /// 初回入場前に専用の RAM を指定する。準備に失敗した VM を開始しないこと。
    pub unsafe fn prepare_external_shared(&self, guest: u64, host: u64, len: u64) -> Result<(), Error> {
        unsafe { self.map_external(guest, host, len, None) }
    }

    /// # Safety
    /// 準備済みの共有窓を、全 vCPU の停止中に検査すること。
    pub unsafe fn check_external_pending(&self, guest: u64, host: u64, len: u64) -> Result<(), Error> {
        self.validate_external_range(guest, host, len)?;
        self.verify_external(guest, host, len, None)
    }

    fn external_flags(&self, writable: bool) -> u64 {
        let read = match self.backend {
            BackendKind::IntelVmx => (6 << 3) | 1,
            BackendKind::AmdSvm => NPT_PRESENT_USER_NO_EXECUTE,
        };
        read | (u64::from(writable) << 1)
    }

    /// 共有先の全ページについて物理アドレス、書込権限、実行禁止を照合する。
    ///
    /// # Safety
    /// 対象 VM の全 vCPU を停止し、検査中は変換表を変更しないこと。
    pub unsafe fn check_external_shared(
        &self, guest: u64, host: u64, len: u64, writable: bool,
    ) -> Result<(), Error> {
        self.check_shared_range(guest, host, len)?;
        if guest < self.guest_memory_size() || host == 0 || len == 0
            || (guest | host | len) & (PAGE_SIZE - 1) != 0
        {
            return Err(Error::InvalidPage);
        }

        let flags = self.external_flags(writable);
        self.verify_external(guest, host, len, Some(flags))
    }

    /// 公開時と同じ範囲・権限を確認してから解除する。別の領域は巻き込まない。
    ///
    /// # Safety
    /// 全 vCPU を停止し、解除後に所有 CPU の変換キャッシュを破棄すること。
    pub unsafe fn revoke_external_shared(
        &self, guest: u64, host: u64, len: u64, writable: bool,
    ) -> Result<(), Error> {
        unsafe { self.check_external_shared(guest, host, len, writable)? };
        unsafe { self.unmap_device_range(guest, len)? };
        self.verify_external(guest, host, len, None)
    }

    // CPU が更新する参照・変更ビットだけを比較から除く。
    fn translation_bits(&self) -> u64 {
        match self.backend {
            BackendKind::IntelVmx => 3 << 8,
            BackendKind::AmdSvm => 3 << 5,
        }
    }

    fn table_link(&self, address: u64) -> u64 {
        address | match self.backend {
            BackendKind::IntelVmx => EPT_READ_WRITE_EXECUTE,
            BackendKind::AmdSvm => NPT_PRESENT_WRITE_USER,
        }
    }

    fn verify_external(
        &self, guest: u64, host: u64, len: u64, flags: Option<u64>,
    ) -> Result<(), Error> {
        let mut offset = 0;
        while offset < len {
            let address = guest.checked_add(offset).ok_or(Error::InvalidPage)?;
            let frame = host.checked_add(offset).ok_or(Error::InvalidPage)?;
            let parent = self.directory_entry(address, false)?;
            let large = (address | frame) & (LARGE_PAGE_SIZE - 1) == 0 && len - offset >= LARGE_PAGE_SIZE;
            if large {
                self.verify_leaf(parent, frame | NESTED_LARGE_PAGE, flags)?;
                offset += LARGE_PAGE_SIZE;
                continue;
            }

            // 同じ表を使う範囲は上位の参照先と権限を一度だけ検査する。
            let span = (len - offset).min(LARGE_PAGE_SIZE - (address & (LARGE_PAGE_SIZE - 1)));
            self.verify_small_pages(parent, address, frame, span, flags)?;
            offset += span;
        }
        Ok(())
    }

    fn verify_leaf(&self, entry: *const u64, frame: u64, flags: Option<u64>) -> Result<(), Error> {
        let value = unsafe { read_volatile(entry) };
        let matches = match flags {
            Some(bits) => value & !self.translation_bits() == frame | bits,
            None => value == 0,
        };
        if matches { Ok(()) } else { Err(Error::InvalidPage) }
    }

    fn verify_small_pages(
        &self, parent: *const u64, guest: u64, host: u64, span: u64, flags: Option<u64>,
    ) -> Result<(), Error> {
        let table = self.allocated_device_table(unsafe { read_volatile(parent) })?;
        let first = ((guest >> 12) & 0x1ff) as usize;
        for index in 0..(span / PAGE_SIZE) as usize {
            let entry = unsafe { (table as *const u64).add(first + index) };
            self.verify_leaf(entry, host + index as u64 * PAGE_SIZE, flags)?;
        }
        Ok(())
    }

    fn device_table(&self, guest: u64, link: u64) -> Result<u64, Error> {
        // RAM の直後は最後の表の未使用部分を共有することがある。
        let index = (guest / LARGE_PAGE_SIZE) as usize;
        if index < self.level1_pages {
            let expected = self.level1 + index as u64 * PAGE_SIZE;
            return (link & !self.translation_bits() == self.table_link(expected))
                .then_some(expected).ok_or(Error::InvalidPage);
        }

        self.allocated_device_table(link)
    }

    fn allocated_device_table(&self, link: u64) -> Result<u64, Error> {
        let table = link & 0x000f_ffff_ffff_f000;
        if link & !self.translation_bits() != self.table_link(table) {
            return Err(Error::InvalidPage);
        }

        let offset = table.checked_sub(self.device_level1).ok_or(Error::InvalidPage)?;
        let used = unsafe { read_volatile(self.device_state as *const usize) };
        if used > self.device_level1_pages || offset / PAGE_SIZE >= used as u64 {
            return Err(Error::InvalidPage);
        }
        Ok(table)
    }

    fn validate_external_range(&self, guest_start: u64, host_start: u64, len: u64) -> Result<(), Error> {
        let end = guest_start.checked_add(len).ok_or(Error::InvalidPage)?;
        self.check_shared_range(guest_start, host_start, len)?;
        if guest_start < self.guest_memory_size()
            || guest_start & (PAGE_SIZE - 1) != 0
            || host_start == 0
            || host_start & (PAGE_SIZE - 1) != 0
            || len == 0
            || len & (PAGE_SIZE - 1) != 0
            || end > self.level2_pages as u64 * 1024 * 1024 * 1024
        {
            return Err(Error::InvalidPage);
        }
        Ok(())
    }

    unsafe fn map_external(
        &self, guest_start: u64, host_start: u64, len: u64, flags: Option<u64>,
    ) -> Result<(), Error> {
        self.validate_external_range(guest_start, host_start, len)?;
        let mut offset = 0;
        while offset < len {
            let guest = guest_start + offset;
            let host = host_start + offset;
            let large = (guest | host) & (LARGE_PAGE_SIZE - 1) == 0 && len - offset >= LARGE_PAGE_SIZE;
            let entry = if large {
                self.sparse_level2_entry(guest)
            } else {
                unsafe { self.sparse_device_entry(guest) }
            };
            let entry = entry.and_then(|entry| {
                if unsafe { read_volatile(entry) } != 0 {
                    return Err(Error::InvalidPage);
                }
                Ok(entry)
            });
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    // 予約時には末端を書かない。公開時だけ、途中まで作った対応を取り消す。
                    if flags.is_some() && offset != 0 {
                        unsafe { self.unmap_device_range(guest_start, offset)? };
                    }
                    return Err(error);
                }
            };
            if let Some(bits) = flags {
                let size = if large { NESTED_LARGE_PAGE } else { 0 };
                unsafe { write_volatile(entry, host | bits | size) };
            }
            offset += if large { LARGE_PAGE_SIZE } else { PAGE_SIZE };
        }
        Ok(())
    }

    /// Removes a sparse PCI BAR mapping. Page-table pages stay reserved for the
    /// Domain and may be reused only after a Domain restart.
    ///
    /// # Safety
    /// The vCPU must be stopped until the nested translation cache is flushed.
    pub unsafe fn unmap_device_range(&self, guest_start: u64, len: u64) -> Result<(), Error> {
        guest_start.checked_add(len).ok_or(Error::InvalidPage)?;
        if guest_start < self.guest_memory_size()
            || guest_start & (PAGE_SIZE - 1) != 0
            || len == 0
            || len & (PAGE_SIZE - 1) != 0
        {
            return Err(Error::InvalidPage);
        }
        let mut offset = 0;
        while offset < len {
            let guest = guest_start + offset;
            let level2_entry = self.directory_entry(guest, false)?;
            let value = unsafe { read_volatile(level2_entry) };
            if value & NESTED_LARGE_PAGE != 0 {
                if guest & (LARGE_PAGE_SIZE - 1) != 0 || len - offset < LARGE_PAGE_SIZE {
                    return Err(Error::InvalidPage);
                }
                unsafe { write_volatile(level2_entry, 0) };
                offset += LARGE_PAGE_SIZE;
                continue;
            }
            let level1 = self.device_table(guest, value)?;
            let entry = unsafe { (level1 as *mut u64).add(((guest >> 12) & 0x1ff) as usize) };
            if unsafe { read_volatile(entry) } == 0 {
                return Err(Error::InvalidPage);
            }
            unsafe { write_volatile(entry, 0) };
            offset += PAGE_SIZE;
        }
        Ok(())
    }

    unsafe fn sparse_device_entry(&self, guest: u64) -> Result<*mut u64, Error> {
        let level2_entry = self.sparse_level2_entry(guest)?;
        let link = unsafe { read_volatile(level2_entry) };
        let level1 = if link == 0 {
            let state = self.device_state as *mut usize;
            let index = unsafe { read_volatile(state) };
            if index >= self.device_level1_pages {
                return Err(Error::InvalidPage);
            }
            let level1 = self.device_level1 + index as u64 * PAGE_SIZE;
            unsafe { write_volatile(state, index + 1) };
            unsafe { write_volatile(level2_entry, self.table_link(level1)) };
            level1
        } else {
            self.device_table(guest, link)?
        };
        let entry = unsafe { (level1 as *mut u64).add(((guest >> 12) & 0x1ff) as usize) };
        Ok(entry)
    }

    fn sparse_level2_entry(&self, guest: u64) -> Result<*mut u64, Error> {
        self.directory_entry(guest, true)
    }

    fn directory_entry(&self, guest: u64, create: bool) -> Result<*mut u64, Error> {
        let level2_index = usize::try_from(guest >> 30).map_err(|_| Error::InvalidPage)?;
        if level2_index >= self.level2_pages {
            return Err(Error::InvalidPage);
        }
        let level3_page = level2_index / ENTRY_COUNT;
        if level3_page >= self.level3_pages {
            return Err(Error::InvalidPage);
        }
        let level3_table = self.level3 + level3_page as u64 * PAGE_SIZE;
        let level3_entry = unsafe { (level3_table as *mut u64).add(level2_index % ENTRY_COUNT) };
        let expected = self.level2 + level2_index as u64 * PAGE_SIZE;
        let root_entry = unsafe { (self.root as *const u64).add(level3_page) };
        let root = unsafe { read_volatile(root_entry) };
        if root & !self.translation_bits() != self.table_link(level3_table) {
            return Err(Error::InvalidPage);
        }

        let current = unsafe { read_volatile(level3_entry) };
        if current == 0 && create {
            unsafe { write_volatile(level3_entry, self.table_link(expected)) };
        } else if current & !self.translation_bits() != self.table_link(expected) {
            return Err(Error::InvalidPage);
        }
        Ok(unsafe { (expected as *mut u64).add(((guest >> 21) & 0x1ff) as usize) })
    }

    fn page_entry(&self, guest_page: u64) -> Result<(u64, usize), Error> {
        self.owned_page_host_address(guest_page)
            .ok_or(Error::InvalidPage)?;
        let page = usize::try_from(guest_page / PAGE_SIZE).map_err(|_| Error::InvalidPage)?;
        let table_index = page / ENTRY_COUNT;
        if table_index >= self.level1_pages {
            return Err(Error::InvalidPage);
        }
        Ok((
            self.level1 + table_index as u64 * PAGE_SIZE,
            page % ENTRY_COUNT,
        ))
    }

    /// Creates a guest-owned four-level table that identity maps all Domain RAM.
    /// The PML4 starts at GPA 0 and is suitable for CR3.
    ///
    /// # Safety
    /// No vCPU may be using the first three guest pages while this runs.
    pub unsafe fn initialize_guest_page_tables(&self) -> Result<u64, Error> {
        if self.guest_memory_size() < 3 * PAGE_SIZE {
            return Err(Error::InvalidPage);
        }
        let pml4 = self.guest_base;
        let pdpt = self.guest_base + PAGE_SIZE;
        let directory = self.guest_base + 2 * PAGE_SIZE;
        // SAFETY: These three pages belong exclusively to stopped guest RAM.
        unsafe {
            write_bytes(pml4 as *mut u8, 0, (3 * PAGE_SIZE) as usize);
            write_entry(pml4, 0, PAGE_SIZE | GUEST_PAGE_TABLE_FLAGS);
            write_entry(pdpt, 0, (2 * PAGE_SIZE) | GUEST_PAGE_TABLE_FLAGS);
            for index in 0..self.guest_pages.div_ceil(ENTRY_COUNT) {
                write_entry(
                    directory,
                    index,
                    index as u64 * 2 * 1024 * 1024 | GUEST_LARGE_PAGE_FLAGS,
                );
            }
        }
        Ok(0)
    }

    /// 固定イメージの初回起動時に、ゲストの恒等写像と全私有ページを照合する。
    ///
    /// # Safety
    /// ゲストの実行と表の更新を停止し、初期の物理領域を保持すること。
    pub unsafe fn verify_boot_identity(&self) -> Result<(), Error> {
        if self.guest_pages < 3 || self.code.is_none() || self.staging.is_some() {
            return Err(Error::InvalidPage);
        }
        let ram = EffectGuestRange::new(0, self.guest_memory_size())?;
        self.verify_ram_links(ram)?;
        unsafe { self.verify_owned_leaves(ram, self.guest_base)? };

        // 表内のアドレスを辿らず、初期化時に固定した先頭3ページだけを読み取る。
        let entries = self.guest_pages.div_ceil(ENTRY_COUNT);
        for index in 0..ENTRY_COUNT {
            let root = if index == 0 { PAGE_SIZE | GUEST_PAGE_TABLE_FLAGS } else { 0 };
            let next = if index == 0 { 2 * PAGE_SIZE | GUEST_PAGE_TABLE_FLAGS } else { 0 };
            let leaf = if index < entries {
                index as u64 * LARGE_PAGE_SIZE | GUEST_LARGE_PAGE_FLAGS
            } else {
                0
            };
            let base = self.guest_base as *const u64;
            let actual = unsafe {
                [
                    read_volatile(base.add(index)),
                    read_volatile(base.add(ENTRY_COUNT + index)),
                    read_volatile(base.add(2 * ENTRY_COUNT + index)),
                ]
            };
            if actual != [root, next, leaf] {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    /// Extends a Native Domain's initial identity map over a sparse device range.
    /// Nested translation must separately map every page in the range.
    ///
    /// # Safety
    /// `initialize_guest_page_tables` must have completed and the vCPU must be stopped.
    pub unsafe fn map_guest_identity_device_range(
        &self,
        guest_start: u64,
        len: u64,
    ) -> Result<(), Error> {
        let end = guest_start.checked_add(len).ok_or(Error::InvalidPage)?;
        if guest_start < self.guest_memory_size()
            || guest_start & (PAGE_SIZE - 1) != 0
            || len == 0
            || len & (PAGE_SIZE - 1) != 0
            || end > 1024 * 1024 * 1024
        {
            return Err(Error::InvalidPage);
        }
        let directory = self.guest_base + 2 * PAGE_SIZE;
        let first =
            usize::try_from(guest_start / LARGE_PAGE_SIZE).map_err(|_| Error::InvalidPage)?;
        let last = usize::try_from((end - 1) / LARGE_PAGE_SIZE).map_err(|_| Error::InvalidPage)?;
        if last >= ENTRY_COUNT {
            return Err(Error::InvalidPage);
        }
        for index in first..=last {
            unsafe {
                write_entry(
                    directory,
                    index,
                    index as u64 * LARGE_PAGE_SIZE | GUEST_LARGE_PAGE_FLAGS,
                )
            };
        }
        Ok(())
    }

    /// Clears all Domain RAM before a fresh image is loaded.
    ///
    /// # Safety
    /// The Domain vCPU must be stopped and no backend may access guest RAM.
    pub unsafe fn clear_guest_memory(&self) {
        unsafe {
            write_bytes(
                self.guest_base as *mut u8,
                0,
                self.guest_memory_size() as usize,
            )
        };
    }

    pub const fn hardware_root(&self) -> u64 {
        match self.backend {
            BackendKind::IntelVmx => self.root | EPT_WRITE_BACK | EPT_WALK_LENGTH_4,
            BackendKind::AmdSvm => self.root,
        }
    }

    #[cfg(test)]
    pub(crate) const fn test_new(
        backend: BackendKind,
        root: u64,
        guest_base: u64,
        guest_pages: usize,
    ) -> Self {
        Self {
            staging: None,
            code: None,
            linux_code: CodeRanges { ranges: [None; 8], count: 0 },
            backend,
            root,
            level3: root,
            level3_pages: 1,
            level1: root,
            level1_pages: guest_pages.div_ceil(ENTRY_COUNT),
            level2: root,
            level2_pages: 1,
            device_level1: root,
            device_level1_pages: 1,
            device_state: root,
            guest_base,
            guest_pages,
        }
    }
}

unsafe fn write_entry(table: u64, index: usize, value: u64) {
    debug_assert!(index < ENTRY_COUNT);
    // SAFETY: The caller supplies a mapped page and an in-bounds index.
    unsafe { (table as *mut u64).add(index).write_volatile(value) };
}

/* リーフだけを用意する試験でも、CPU が辿る上位三段を独立したページに置く。 */
#[cfg(test)]
#[repr(align(4096))]
struct TestDirectories([[u64; ENTRY_COUNT]; 3]);

#[cfg(test)]
impl TestDirectories {
    fn new() -> Self {
        Self([[0; ENTRY_COUNT]; 3])
    }

    fn link(&mut self, table: &mut NestedPageTable) {
        assert!(table.level1_pages > 0 && table.level1_pages <= ENTRY_COUNT);
        table.root = self.0[0].as_mut_ptr() as u64;
        table.level3 = self.0[1].as_mut_ptr() as u64;
        table.level2 = self.0[2].as_mut_ptr() as u64;
        self.0[0][0] = table.table_link(table.level3);
        self.0[1][0] = table.table_link(table.level2);
        for index in 0..table.level1_pages {
            self.0[2][index] = table.table_link(table.level1 + index as u64 * PAGE_SIZE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(4096))]
    struct Page([u64; ENTRY_COUNT]);

    #[repr(align(4096))]
    struct TwoPages([u64; ENTRY_COUNT * 2]);

    #[test]
    fn boot_allocations_allow_adjacent_pages_but_not_shared_ownership() {
        let page = PAGE_SIZE;
        let mut runs = [(6 * page, 1), (page, 3), (0, 0), (4 * page, 2)];
        assert_eq!(validate_page_allocations(&mut runs), Ok(()));

        for invalid in [
            (page, 1), (3 * page, 2), (0, 1), (page, 0), (7 * page + 1, 1),
            (u64::MAX - page + 1, 1), (7 * page, usize::MAX),
        ] {
            assert_eq!(
                validate_page_allocations(&mut [(page, 3), invalid]),
                Err(Error::InvalidPage)
            );
        }
    }

    #[test]
    fn linux_code_ranges_deduplicate_adjacent_sections() {
        let mut ranges = CodeRanges::default();
        ranges.insert(PAGE_SIZE, PAGE_SIZE).unwrap();
        ranges.insert(0, PAGE_SIZE).unwrap();
        ranges.insert(PAGE_SIZE, PAGE_SIZE).unwrap();
        ranges.coalesce().unwrap();
        assert_eq!(ranges.page_count(), 2);
        assert_eq!(ranges.page_at(0), Some(0));
        assert_eq!(ranges.page_at(1), Some(PAGE_SIZE));
        assert_eq!(ranges.page_at(2), None);
    }

    #[test]
    fn intel_linux_code_and_staging_enforce_ept_wx() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut leaves = Page([0; ENTRY_COUNT]);
        let mut devices = Page([0; ENTRY_COUNT]);
        let mut state = Page([0; ENTRY_COUNT]);
        let mut ram = [const { Page([0; ENTRY_COUNT]) }; 36];
        let mut guest = Page([0; ENTRY_COUNT]);
        let layout = NestedPageResources {
            guest_pages: ram.len(),
            guest_base: ram.as_mut_ptr() as u64,
            ..resources(&mut root, &mut level3, &mut level2, &mut leaves,
                        &mut devices, &mut state, &mut guest)
        };
        let mut code = CodeRanges::default();
        code.insert(PAGE_SIZE, PAGE_SIZE).unwrap();
        code.coalesce().unwrap();
        let host = layout.guest_base;
        // The test exclusively owns all pages, without running vCPUs or DMA.
        unsafe {
            let mut memory = NestedPageTable::initialize_with_linux_code(BackendKind::IntelVmx, layout, code).unwrap();
            assert_eq!(leaves.0[1], host + PAGE_SIZE | 0x31);
            assert_eq!(leaves.0[2], host + 2 * PAGE_SIZE | 0x33);
            let mut stage = CodeStaging::install(&mut memory, 4 * PAGE_SIZE, 0).unwrap();
            let targets = [CodeTarget::install(&memory, PAGE_SIZE, 0).unwrap()];
            leaves.0[1] ^= 1 << 5;
            assert_eq!(memory.publish_linux_code(), Err(Error::InvalidState));
            leaves.0[1] ^= 1 << 5;
            memory.publish_linux_code().unwrap();
            memory.verify_published_linux_code().unwrap();
            assert_eq!(leaves.0[1], host + PAGE_SIZE | 0x35);
            let pages = [2 * PAGE_SIZE];
            memory.freeze_linux_runtime_code(&pages, 4 * PAGE_SIZE).unwrap();
            assert_eq!(leaves.0[2], host + 2 * PAGE_SIZE | 0x31);
            memory.publish_linux_runtime_code(&pages, 4 * PAGE_SIZE).unwrap();
            assert_eq!(leaves.0[2], host + 2 * PAGE_SIZE | 0x35);
            stage.freeze().unwrap();
            stage.reopen().unwrap();
            stage.freeze().unwrap();
            let published = CodeTarget::publish_batch(&targets, stage).unwrap();
            assert_eq!(leaves.0[1], host + 4 * PAGE_SIZE | 0x35);
            assert_eq!(leaves.0[4], host + 4 * PAGE_SIZE | 0x31);
            write_volatile(&raw mut leaves.0[4], host + 4 * PAGE_SIZE | 0x33);
            assert_eq!(published.verify(&targets), Err(Error::InvalidState));
        }
    }

    #[test]
    fn linux_module_reservation_checks_the_complete_signed_range() {
        use crate::effect::linux_module::Catalog;
        use ed25519_dalek::{Signer, SigningKey};

        let signer = SigningKey::from_bytes(&[3; 32]);
        let mut file = [0u8; 64 + 72 + 64];
        file[..16].copy_from_slice(b"mBoot-LinuxMod-2");
        file[16] = 5;
        file[20] = 1;
        file[56..64].copy_from_slice(&(4 * PAGE_SIZE).to_le_bytes());
        let digest = crate::effect::linux_module::measure([
            (4 * PAGE_SIZE, &[7; 4096]), (5 * PAGE_SIZE, &[8; 4096]),
        ]).unwrap().0;
        file[96..128].copy_from_slice(&digest);
        file[128] = 2;
        let signature = signer.sign(&file[..136]);
        file[136..].copy_from_slice(&signature.to_bytes());
        let catalog = Catalog::verify(&file, signer.verifying_key().to_bytes(), 5, [0; 32], false).unwrap();
        let region = catalog.region().unwrap();

        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut leaves = Page([0; ENTRY_COUNT]);
        let mut devices = Page([0; ENTRY_COUNT]);
        let mut state = Page([0; ENTRY_COUNT]);
        let mut ram = [const { Page([0; ENTRY_COUNT]) }; 7];
        let mut guest = Page([0; ENTRY_COUNT]);
        let layout = NestedPageResources {
            guest_pages: ram.len(),
            guest_base: ram.as_mut_ptr() as u64,
            ..resources(&mut root, &mut level3, &mut level2, &mut leaves,
                        &mut devices, &mut state, &mut guest)
        };
        let mut code = CodeRanges::default();
        code.insert(PAGE_SIZE, PAGE_SIZE).unwrap();
        code.coalesce().unwrap();

        // 試験が全表と RAM を占有し、vCPU と DMA は存在しない。
        for backend in [BackendKind::AmdSvm, BackendKind::IntelVmx] {
            let table = unsafe { NestedPageTable::initialize_with_linux_code(backend, layout, code) }.unwrap();
            let original = leaves.0;
            let other = EffectGuestRange::new(3 * PAGE_SIZE, region.length()).unwrap();
            assert!(unsafe { table.reserve_linux_modules(&catalog, other) }.is_err());
            leaves.0[5] = 0;
            assert!(unsafe { table.reserve_linux_modules(&catalog, region) }.is_err());
            assert_eq!(leaves.0[4], original[4]);
            leaves.0[5] = original[5];
            let mut reservation = unsafe { table.reserve_linux_modules(&catalog, region) }.unwrap();
            assert_eq!(&leaves.0[4..6], &[0, 0]);
            assert_eq!(leaves.0[3], original[3]);
            assert_eq!(leaves.0[6], original[6]);
            assert!(unsafe { table.reserve_linux_modules(&catalog, region) }.is_err());

            assert!(unsafe { reservation.begin(&table, 1) }.is_err());
            let mut pages = unsafe { reservation.begin(&table, 0) }.unwrap();
            assert_eq!(pages.range(), region);
            assert!(unsafe { pages.measure(&table) }.is_err());
            assert!(unsafe { pages.publish(&table, 0, 1) }.is_err());
            let first = leaves.0[4];
            leaves.0[5] ^= 2;
            assert!(unsafe { pages.freeze(&table) }.is_err());
            assert_eq!(leaves.0[4], first);
            leaves.0[5] ^= 2;
            ram[4].0.fill(u64::from_ne_bytes([7; 8]));
            ram[5].0.fill(u64::from_ne_bytes([8; 8]));
            unsafe { pages.freeze(&table) }.unwrap();
            assert!(unsafe { pages.publish(&table, 0, 1) }.is_err());
            assert_eq!(unsafe { pages.measure(&table) }.unwrap(), digest);
            assert!(unsafe { pages.publish(&table, 1, 1) }.is_err());
            assert!(unsafe { pages.publish(&table, 0, 2) }.is_err());
            unsafe { pages.publish(&table, 0, 1) }.unwrap();
            assert_eq!(leaves.0[4], layout.guest_base + 4 * PAGE_SIZE | table.exec_permissions().1);
            unsafe { pages.detach(&table) }.unwrap();
            assert!(unsafe { reservation.begin(&table, 0) }.is_err());
            unsafe { pages.retire(&table, &mut reservation) }.unwrap();
            assert!(ram[4..6].iter().all(|page| page.0.iter().all(|&word| word == 0)));

            // 再配置後の内容が異なる場合、前回の測定を使って公開できない。
            let mut next = unsafe { reservation.begin(&table, 0) }.unwrap();
            assert_eq!(next.generation(), 2);
            unsafe { next.freeze(&table) }.unwrap();
            assert!(unsafe { next.measure(&table) }.is_err());
            assert!(unsafe { next.publish(&table, 0, 2) }.is_err());
            unsafe { next.detach(&table) }.unwrap();
            unsafe { next.retire(&table, &mut reservation) }.unwrap();
            assert_eq!(&leaves.0[4..6], &[0, 0]);

            let mut reload = unsafe { reservation.begin(&table, 0) }.unwrap();
            ram[4].0.fill(u64::from_ne_bytes([7; 8]));
            ram[5].0.fill(u64::from_ne_bytes([8; 8]));
            unsafe { reload.freeze(&table) }.unwrap();
            assert_eq!(unsafe { reload.measure(&table) }.unwrap(), digest);
            assert!(unsafe { reload.publish(&table, 0, 1) }.is_err());
            unsafe { reload.publish(&table, 0, 3) }.unwrap();
            unsafe { reload.detach(&table) }.unwrap();
            unsafe { reload.retire(&table, &mut reservation) }.unwrap();
        }
    }

    #[test]
    fn linux_pages_stay_non_writable_and_non_executable_until_approval() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut leaves = Page([0; ENTRY_COUNT]);
        let mut devices = Page([0; ENTRY_COUNT]);
        let mut state = Page([0; ENTRY_COUNT]);
        let mut ram = [const { Page([0; ENTRY_COUNT]) }; 4];
        let mut guest = Page([0; ENTRY_COUNT]);
        let layout = NestedPageResources {
            guest_pages: ram.len(),
            guest_base: ram.as_mut_ptr() as u64,
            ..resources(&mut root, &mut level3, &mut level2, &mut leaves,
                        &mut devices, &mut state, &mut guest)
        };
        let mut code = CodeRanges::default();
        code.insert(3 * PAGE_SIZE, PAGE_SIZE).unwrap();
        code.insert(PAGE_SIZE, PAGE_SIZE).unwrap();
        code.coalesce().unwrap();
        assert_eq!(code.page_count(), 2);
        assert_eq!(code.page_at(0), Some(PAGE_SIZE));
        assert_eq!(code.page_at(1), Some(3 * PAGE_SIZE));
        assert_eq!(code.page_at(2), None);

        // 試験が全表と RAM を占有し、vCPU と DMA は存在しない。
        let table = unsafe { NestedPageTable::initialize_with_linux_code(BackendKind::AmdSvm, layout, code) }.unwrap();
        assert_eq!(table.linux_code_pages(), 2);
        assert_eq!(leaves.0[0], layout.guest_base | NPT_PRESENT_WRITE_USER | (1 << 63));
        assert_eq!(leaves.0[1], layout.guest_base + PAGE_SIZE | NPT_PRESENT_USER_NO_EXECUTE);
        assert_eq!(leaves.0[2], layout.guest_base + 2 * PAGE_SIZE | NPT_PRESENT_WRITE_USER | (1 << 63));
        assert_eq!(leaves.0[3], layout.guest_base + 3 * PAGE_SIZE | NPT_PRESENT_USER_NO_EXECUTE);

        leaves.0[3] |= 2;
        assert_eq!(unsafe { table.publish_linux_code() }, Err(Error::InvalidState));
        assert_eq!(leaves.0[1], layout.guest_base + PAGE_SIZE | NPT_PRESENT_USER_NO_EXECUTE);
        leaves.0[3] &= !2;

        assert_eq!(unsafe { table.publish_linux_code() }, Ok(()));
        assert_eq!(leaves.0[1], layout.guest_base + PAGE_SIZE | (NPT_PRESENT_WRITE_USER & !2));
        assert_eq!(leaves.0[3], layout.guest_base + 3 * PAGE_SIZE | (NPT_PRESENT_WRITE_USER & !2));
        assert_eq!(unsafe { table.publish_linux_code() }, Err(Error::InvalidState));
    }

    #[test]
    #[ignore = "ホストで常駐する 4 KiB のコピー時間だけを測定する"]
    fn linux_exec_copy_cost() {
        extern crate std;
        use core::hint::black_box;
        use std::time::Instant;

        const COPIES: u32 = 100_000;
        let source = Page([0x1234; ENTRY_COUNT]);
        let mut target = Page([0; ENTRY_COUNT]);
        let src = source.0.as_ptr() as u64;
        let dst = target.0.as_mut_ptr() as u64;
        let mut samples = [0.0; 11];

        for sample in &mut samples {
            let start = Instant::now();
            for _ in 0..COPIES {
                unsafe { copy_dma_page(black_box(src), black_box(dst)) };
                black_box(&target);
            }
            *sample = start.elapsed().as_nanos() as f64 / f64::from(COPIES);
        }
        assert_eq!(source.0, target.0);
        samples.sort_unstable_by(f64::total_cmp);
        std::println!("4 KiB, {COPIES} copies/sample, ns/copy: {samples:?}");
    }

    #[test]
    fn linux_programs_use_disjoint_private_pages() {
        let memory = unsafe { LinuxExecMemory::new(0x800000, 5).unwrap() };
        assert!(memory.split_at(0).is_err());
        assert!(memory.split_at(5).is_err());
        let (init, logger) = memory.split_at(2).unwrap();
        assert_eq!(init.allocation(), (0x800000, 2));
        assert_eq!(logger.allocation(), (0x802000, 3));
        assert_eq!(init.address(2), None);
        assert_eq!(logger.address(3), None);
    }

    #[test]
    fn linux_exec_uses_only_the_snapshot_after_dma_changes_the_source() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut leaves = Page([0; ENTRY_COUNT]);
        let mut devices = Page([0; ENTRY_COUNT]);
        let mut state = Page([0; ENTRY_COUNT]);
        let mut ram = [const { Page([0; ENTRY_COUNT]) }; 4];
        let mut guest = Page([0; ENTRY_COUNT]);
        let layout = NestedPageResources {
            guest_pages: ram.len(),
            guest_base: ram.as_mut_ptr() as u64,
            ..resources(&mut root, &mut level3, &mut level2, &mut leaves,
                        &mut devices, &mut state, &mut guest)
        };
        let mut code = CodeRanges::default();
        code.insert(PAGE_SIZE, PAGE_SIZE).unwrap();
        let table = unsafe {
            NestedPageTable::initialize_with_linux_code(BackendKind::AmdSvm, layout, code).unwrap()
        };
        let mut copies = [const { Page([0; ENTRY_COUNT]) }; 2];
        let base = copies.as_mut_ptr() as u64;
        let private = unsafe { LinuxExecMemory::new(base, 2).unwrap() };
        let pages = [2 * PAGE_SIZE, 3 * PAGE_SIZE];
        let limit = 4 * PAGE_SIZE;
        let original = leaves.0[2];

        assert_eq!(private.address(2), None);
        assert_eq!(
            unsafe { table.freeze_linux_pages(&pages[..1], limit, Some(private)) },
            Err(Error::InvalidPage)
        );
        assert!(private.check(&table, 2).is_ok());
        assert!(LinuxExecMemory { base: layout.guest_base, pages: 2 }.check(&table, 2).is_err());
        assert_eq!(leaves.0[2], original);

        ram[2].0[0] = 11;
        ram[3].0[ENTRY_COUNT - 1] = 22;
        unsafe { table.freeze_linux_pages(&pages, limit, Some(private)).unwrap() };
        ram[2].0[0] = 33;
        ram[3].0[ENTRY_COUNT - 1] = 44;
        assert_eq!(copies[0].0[0], 11);
        assert_eq!(copies[1].0[ENTRY_COUNT - 1], 22);
        assert_eq!(leaves.0[2], base | NPT_PRESENT_USER_NO_EXECUTE);
        assert_eq!(
            unsafe { table.verify_linux_page(pages[0], limit, private.address(1)) },
            Err(Error::InvalidState)
        );

        // 末尾の参照を元ページに戻した場合も、先頭ページを公開しない。
        let frozen = leaves.0[3];
        leaves.0[3] = layout.guest_base + pages[1] | NPT_PRESENT_USER_NO_EXECUTE;
        assert_eq!(
            unsafe { table.publish_linux_pages(&pages, limit, Some(private)) },
            Err(Error::InvalidState)
        );
        assert_eq!(leaves.0[2], base | NPT_PRESENT_USER_NO_EXECUTE);
        leaves.0[3] = frozen;
        unsafe { table.publish_linux_pages(&pages, limit, Some(private)).unwrap() };
        assert_eq!(leaves.0[2], base | (NPT_PRESENT_WRITE_USER & !2));
        assert_eq!(leaves.0[3], base + PAGE_SIZE | (NPT_PRESENT_WRITE_USER & !2));
        assert_eq!(ram[2].0[0], 33);
        assert_eq!(ram[3].0[ENTRY_COUNT - 1], 44);
    }

    #[test]
    fn linux_runtime_pages_publish_only_after_the_whole_batch_is_private() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut leaves = Page([0; ENTRY_COUNT]);
        let mut devices = Page([0; ENTRY_COUNT]);
        let mut state = Page([0; ENTRY_COUNT]);
        let mut ram = [const { Page([0; ENTRY_COUNT]) }; 4];
        let mut guest = Page([0; ENTRY_COUNT]);
        let layout = NestedPageResources {
            guest_pages: ram.len(),
            guest_base: ram.as_mut_ptr() as u64,
            ..resources(&mut root, &mut level3, &mut level2, &mut leaves,
                        &mut devices, &mut state, &mut guest)
        };
        let mut code = CodeRanges::default();
        code.insert(PAGE_SIZE, PAGE_SIZE).unwrap();
        let table = unsafe {
            NestedPageTable::initialize_with_linux_code(BackendKind::AmdSvm, layout, code).unwrap()
        };
        let original = layout.guest_base + 2 * PAGE_SIZE | NPT_PRESENT_WRITE_USER | (1 << 63);
        leaves.0[3] &= !2;
        assert_eq!(
            unsafe { table.validate_linux_runtime_code(&[2 * PAGE_SIZE, 3 * PAGE_SIZE], 4 * PAGE_SIZE) },
            Err(Error::InvalidState)
        );
        assert_eq!(leaves.0[2], original);
        assert_eq!(
            unsafe { table.freeze_linux_runtime_code(&[2 * PAGE_SIZE, 3 * PAGE_SIZE], 4 * PAGE_SIZE) },
            Err(Error::InvalidState)
        );
        assert_eq!(leaves.0[2], original);
        assert_eq!(
            unsafe { table.publish_linux_runtime_code(&[2 * PAGE_SIZE, 3 * PAGE_SIZE], 4 * PAGE_SIZE) },
            Err(Error::InvalidState)
        );
        assert_eq!(leaves.0[2], original);
        leaves.0[3] |= 2;

        assert_eq!(
            unsafe { table.validate_linux_runtime_code(&[2 * PAGE_SIZE, 3 * PAGE_SIZE], 4 * PAGE_SIZE) },
            Ok(())
        );
        assert_eq!(leaves.0[2], original);
        assert_eq!(
            unsafe { table.freeze_linux_runtime_code(&[3 * PAGE_SIZE, 2 * PAGE_SIZE], 4 * PAGE_SIZE) },
            Err(Error::InvalidPage)
        );
        assert_eq!(
            unsafe { table.freeze_linux_runtime_code(&[2 * PAGE_SIZE, 3 * PAGE_SIZE], 4 * PAGE_SIZE) },
            Ok(())
        );
        assert_eq!(leaves.0[2], layout.guest_base + 2 * PAGE_SIZE | NPT_PRESENT_USER_NO_EXECUTE);
        assert_eq!(leaves.0[3], layout.guest_base + 3 * PAGE_SIZE | NPT_PRESENT_USER_NO_EXECUTE);
        assert_eq!(
            unsafe { table.frozen_linux_runtime_page(2 * PAGE_SIZE, 4 * PAGE_SIZE) },
            Ok(layout.guest_base + 2 * PAGE_SIZE)
        );

        leaves.0[3] |= 1 << 6;
        assert_eq!(
            unsafe { table.publish_linux_runtime_code(&[2 * PAGE_SIZE, 3 * PAGE_SIZE], 4 * PAGE_SIZE) },
            Err(Error::InvalidState)
        );
        leaves.0[3] &= !(1 << 6);

        assert_eq!(
            unsafe { table.publish_linux_runtime_code(&[3 * PAGE_SIZE, 2 * PAGE_SIZE], 4 * PAGE_SIZE) },
            Err(Error::InvalidPage)
        );
        assert_eq!(
            unsafe { table.publish_linux_runtime_code(&[2 * PAGE_SIZE, 3 * PAGE_SIZE], 3 * PAGE_SIZE) },
            Err(Error::InvalidPage)
        );
        assert_eq!(
            unsafe { table.publish_linux_runtime_code(&[2 * PAGE_SIZE, 3 * PAGE_SIZE], 4 * PAGE_SIZE) },
            Ok(())
        );
        assert_eq!(leaves.0[2], layout.guest_base + 2 * PAGE_SIZE | (NPT_PRESENT_WRITE_USER & !2));
        assert_eq!(leaves.0[3], layout.guest_base + 3 * PAGE_SIZE | (NPT_PRESENT_WRITE_USER & !2));
        assert_eq!(leaves.0[1], layout.guest_base + PAGE_SIZE | NPT_PRESENT_USER_NO_EXECUTE);
        assert_eq!(
            unsafe { table.publish_linux_runtime_code(&[2 * PAGE_SIZE], 4 * PAGE_SIZE) },
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn boot_identity_checks_guest_and_nested_tables_before_sharing() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut leaves = Page([0; ENTRY_COUNT]);
        let mut devices = Page([0; ENTRY_COUNT]);
        let mut state = Page([0; ENTRY_COUNT]);
        let mut ram = [Page([0; ENTRY_COUNT]), Page([0; ENTRY_COUNT]),
                       Page([0; ENTRY_COUNT]), Page([0; ENTRY_COUNT])];
        let layout = NestedPageResources {
            guest_pages: ram.len(),
            guest_base: ram.as_mut_ptr() as u64,
            ..resources(&mut root, &mut level3, &mut level2, &mut leaves,
                        &mut devices, &mut state, &mut Page([0; ENTRY_COUNT]))
        };
        let overlap = NestedPageResources { device_state: layout.guest_base + 3 * PAGE_SIZE, ..layout };
        assert_eq!(overlap.validate(), Err(Error::InvalidPage));

        let code = EffectGuestRange::new(3 * PAGE_SIZE, PAGE_SIZE).unwrap();
        for backend in [BackendKind::IntelVmx, BackendKind::AmdSvm] {
            // 全ページは試験中有効で、照合時に別の実行主体は触れない。
            let table = unsafe { NestedPageTable::initialize_with_code(backend, layout, Some(code)) }.unwrap();
            assert_eq!(unsafe { table.initialize_guest_page_tables() }, Ok(0));
            let check = || unsafe { table.verify_boot_identity() };
            assert_eq!(check(), Ok(()));

            for entry in [
                &raw mut ram[0].0[0], &raw mut ram[1].0[0], &raw mut ram[2].0[0],
                &raw mut ram[2].0[ENTRY_COUNT - 1], &raw mut leaves.0[3],
            ] {
                let original = unsafe { read_volatile(entry) };
                unsafe { write_volatile(entry, original ^ PAGE_SIZE) };
                assert_eq!(check(), Err(Error::InvalidState));
                unsafe { write_volatile(entry, original) };
            }
            assert_eq!(check(), Ok(()));
        }
    }

    #[test]
    fn mediated_output_rejects_code_staging_and_straddling_writes() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let mut table = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, 0x20_0000, 64,
        );
        let mut table_dirs = TestDirectories::new();
        table_dirs.link(&mut table);
        table.code = Some(EffectGuestRange::new(PAGE_SIZE, PAGE_SIZE).unwrap());
        let mut exclusions = CodeRanges::default();
        exclusions.insert(8 * PAGE_SIZE, CodeStaging::SIZE).unwrap();

        unsafe {
            table.restore_owned_range(0, 64).unwrap();
            for first in [PAGE_SIZE, 8 * PAGE_SIZE] {
                assert!(table.output_address(first - 16, 16, &exclusions).is_some());
                assert!(table.output_address(first - 16, 17, &exclusions).is_none());
                assert!(table.output_address(first, 1, &exclusions).is_none());
            }
            assert!(table.output_address(40 * PAGE_SIZE - 1, 2, &exclusions).is_none());
            assert!(table.output_address(u64::MAX, 2, &exclusions).is_none());
        }
    }

    #[test]
    fn owned_pages_keep_code_and_data_separate_after_restoration() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let base = 0x20_0000;
        for backend in [BackendKind::IntelVmx, BackendKind::AmdSvm] {
            let mut table = NestedPageTable::test_new(backend, leaves.0.as_mut_ptr() as u64, base, 3);
            table.code = Some(EffectGuestRange::new(PAGE_SIZE, PAGE_SIZE).unwrap());
            // 専有するテスト用のリーフだけを書き換える。
            unsafe { table.restore_owned_range(0, 3).unwrap() };
            let (data, code) = match backend {
                BackendKind::IntelVmx => ((6 << 3) | 3, (6 << 3) | 5),
                BackendKind::AmdSvm => (7 | (1 << 63), 5),
            };
            assert_eq!(leaves.0[0], base | data);
            assert_eq!(leaves.0[1], (base + PAGE_SIZE) | code);
            assert_eq!(leaves.0[2], (base + PAGE_SIZE * 2) | data);
        }
    }

    #[test]
    fn shared_alias_cannot_replace_or_expose_fixed_code() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let base = 0x20_0000;
        let mut table = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, base, 4,
        );
        table.code = Some(EffectGuestRange::new(PAGE_SIZE, PAGE_SIZE).unwrap());
        // 途中のページがコードと重なる場合も、先頭を変更する前に拒否する。
        unsafe {
            assert_eq!(table.map_shared_page(0, base + PAGE_SIZE, true), Err(Error::InvalidPage));
            assert_eq!(table.map_shared_range(0, base + 4 * PAGE_SIZE, 3, true), Err(Error::InvalidPage));
            assert_eq!(table.map_shared_range(2 * PAGE_SIZE, base, 2, true), Err(Error::InvalidPage));
        }
        assert_eq!(leaves.0[..4], [0; 4]);
    }

    #[test]
    fn live_window_follows_issued_ranges_and_private_gaps() {
        let mut left = Page([0; ENTRY_COUNT]);
        let mut right = Page([0; ENTRY_COUNT]);
        let full = EffectGuestRange::new(0, 3 * PAGE_SIZE).unwrap();
        let first = EffectGuestRange::new(0, PAGE_SIZE).unwrap();
        let last = EffectGuestRange::new(2 * PAGE_SIZE, PAGE_SIZE).unwrap();
        let outside = EffectGuestRange::new(3 * PAGE_SIZE, PAGE_SIZE).unwrap();

        for backend in [BackendKind::AmdSvm, BackendKind::IntelVmx] {
            let mut source = NestedPageTable::test_new(backend, left.0.as_mut_ptr() as u64, 0x20_0000, 3);
            let mut source_dirs = TestDirectories::new();
            source_dirs.link(&mut source);
            let mut target = NestedPageTable::test_new(backend, right.0.as_mut_ptr() as u64, 0x40_0000, 3);
            let mut target_dirs = TestDirectories::new();
            target_dirs.link(&mut target);
            // 試験用の両テーブルをこのスレッドだけが操作する。
            unsafe {
                source.restore_owned_range(0, 3).unwrap();
                target.restore_owned_range(0, 3).unwrap();
                let pin = MappingBacking::inspect(&source, &target, full).unwrap();
                let valid = |parts: &[EffectGuestRange]| pin.verify_live(&source, &target, parts.iter().copied()).is_ok();
                assert!(!valid(&[first]));
                target.map_shared_range(0, pin.source, 1, false).unwrap();
                assert!(valid(&[first]));
                assert!(!valid(&[first, first]));
                assert!(!valid(&[first, outside]));
                target.map_shared_range(last.start, pin.source + last.start, 1, false).unwrap();
                assert!(!valid(&[first]));
                assert!(valid(&[last, first]));

                // リーフが正しくても、片側の上位表が変われば公開中の範囲を認めない。
                for link in [&raw mut source_dirs.0[0][0], &raw mut target_dirs.0[2][0]] {
                    let original = read_volatile(link);
                    write_volatile(link, original ^ PAGE_SIZE);
                    assert!(!valid(&[first, last]));
                    write_volatile(link, original);
                    assert!(valid(&[first, last]));
                }

                left.0[0] ^= PAGE_SIZE;
                assert!(!valid(&[first, last]));
                left.0[0] ^= PAGE_SIZE;
                right.0[1] ^= PAGE_SIZE;
                assert!(!valid(&[first, last]));
                right.0[1] ^= PAGE_SIZE;
                assert!(valid(&[first, last]));
                target.map_shared_range(0, pin.source, 1, true).unwrap();
                assert!(!valid(&[first, last]));
            }
        }
    }

    #[test]
    fn shared_source_requires_each_original_destination_on_revocation() {
        for backend in [BackendKind::AmdSvm, BackendKind::IntelVmx] {
            check_shared_source(backend);
        }
    }

    fn check_shared_source(backend: BackendKind) {
        let mut pages = [Page([0; ENTRY_COUNT]), Page([0; ENTRY_COUNT]), Page([0; ENTRY_COUNT])];
        let mut dirs = [TestDirectories::new(), TestDirectories::new(), TestDirectories::new()];
        let [source, left, right] = core::array::from_fn(|index| {
            let base = (index as u64 + 1) * 0x20_0000;
            let mut table = NestedPageTable::test_new(backend, pages[index].0.as_mut_ptr() as u64, base, 4);
            dirs[index].link(&mut table);
            table
        });
        let window = EffectGuestRange::new(PAGE_SIZE, 2 * PAGE_SIZE).unwrap();
        let part = EffectGuestRange::new(2 * PAGE_SIZE, PAGE_SIZE).unwrap();
        let outside = EffectGuestRange::new(3 * PAGE_SIZE, PAGE_SIZE).unwrap();
        let host = source.guest_host_address(part.start, PAGE_SIZE).unwrap();

        // 試験が全テーブルを所有し、ゲストは実行しない。
        unsafe {
            for table in [&source, &left, &right] {
                table.restore_owned_range(0, 4).unwrap();
            }
            let a = MappingBacking::inspect(&source, &left, window).unwrap();
            let b = MappingBacking::inspect(&source, &right, window).unwrap();
            assert!(!a.install_readonly(&source, &right, part).unwrap());
            assert!(!a.install_readonly(&source, &left, outside).unwrap());
            assert!(a.install_readonly(&source, &left, part).unwrap());
            assert!(!a.install_readonly(&source, &left, part).unwrap());
            assert!(b.install_readonly(&source, &right, part).unwrap());
            assert!(a.remove_readonly(&right, part, host).is_err());
            assert!(a.remove_readonly(&left, part, host - PAGE_SIZE).is_err());
            assert!(a.verify_revocation(&right, part, host).is_err());
            assert!(a.verify_revocation(&left, part, host - PAGE_SIZE).is_err());
            a.verify_revocation(&left, part, host).unwrap();
            a.remove_readonly(&left, part, host).unwrap();
            a.verify_restored(&left, part).unwrap();
            assert!(a.verify_restored(&left, outside).is_err());
            assert!(b.verify_restored(&left, part).is_err());
            assert!(b.verify_restored(&right, part).is_err());
            b.verify_revocation(&right, part, host).unwrap();
            b.remove_readonly(&right, part, host).unwrap();
            b.verify_restored(&right, part).unwrap();
            assert!(a.verify_restored(&right, part).is_err());
        }
    }

    #[test]
    fn share_source_must_be_empty_through_the_last_byte() {
        let mut pages = [0u64; 3 * ENTRY_COUNT];
        let backing = MappingBacking {
            range: EffectGuestRange::new(0, 3 * PAGE_SIZE).unwrap(),
            source: pages.as_mut_ptr() as u64,
            target: 0,
        };

        // この試験が専有する配列だけを読み書きする。
        unsafe {
            assert!(backing.source_zeroed());
            for index in [0, ENTRY_COUNT, pages.len() - 1] {
                pages[index] = 1 << 63;
                assert!(!backing.source_zeroed());
                pages[index] = 0;
            }
            assert!(backing.source_zeroed());
        }
    }

    #[test]
    fn mapping_registration_covers_both_private_windows() {
        let mut left = Page([0; ENTRY_COUNT]);
        let mut right = Page([0; ENTRY_COUNT]);
        let full = EffectGuestRange::new(0, 3 * PAGE_SIZE).unwrap();
        let first = EffectGuestRange::new(0, PAGE_SIZE).unwrap();
        let last = EffectGuestRange::new(2 * PAGE_SIZE, PAGE_SIZE).unwrap();

        for backend in [BackendKind::AmdSvm, BackendKind::IntelVmx] {
            let mut source = NestedPageTable::test_new(backend, left.0.as_mut_ptr() as u64, 0x20_0000, 3);
            let mut source_dirs = TestDirectories::new();
            source_dirs.link(&mut source);
            let mut target = NestedPageTable::test_new(backend, right.0.as_mut_ptr() as u64, 0x40_0000, 3);
            let mut target_dirs = TestDirectories::new();
            target_dirs.link(&mut target);
            // 両方とも試験中だけ有効な専有テーブル。
            unsafe {
                source.restore_owned_range(0, 3).unwrap();
                target.restore_owned_range(0, 3).unwrap();
                let pinned = MappingBacking::inspect(&source, &target, full).unwrap();
                let original = right.0;
                assert!(MappingBacking::inspect_moved_tail(&source, &target, full).unwrap().is_none());
                assert_eq!(right.0, original);
                assert!(pinned.contains(MappingBacking::inspect(&source, &target, last).unwrap()));
                assert!(MappingBacking::inspect(&source, &source, full).is_err());
                assert!(!pinned.contains(MappingBacking::inspect(&target, &source, first).unwrap()));

                // NPT と EPT の書き込み許可はどちらもビット1。
                left.0[1] ^= 1 << 1;
                assert!(MappingBacking::inspect(&source, &target, full).is_err());
                left.0[1] ^= 1 << 1;
                assert!(MappingBacking::inspect(&source, &target, full).unwrap() == pinned);

                // 先頭ページの検査だけでは、末尾の変更を検出できない。
                right.0[2] ^= PAGE_SIZE;
                assert!(MappingBacking::inspect(&source, &target, first).is_ok());
                assert!(MappingBacking::inspect(&source, &target, full).is_err());
                target.guest_base += PAGE_SIZE;
                target.restore_owned_range(0, 3).unwrap();
                assert!(!pinned.contains(MappingBacking::inspect(&source, &target, full).unwrap()));
                target.guest_base = source.guest_base + 2 * PAGE_SIZE;
                target.restore_owned_range(0, 3).unwrap();
                assert!(MappingBacking::inspect(&source, &target, full).is_err());
            }
        }
    }

    #[test]
    fn private_admission_rejects_a_foreign_frame_in_either_backend() {
        for backend in [BackendKind::AmdSvm, BackendKind::IntelVmx] {
            let mut leaves = Page([0; ENTRY_COUNT]);
            let mut table = NestedPageTable::test_new(backend, leaves.0.as_mut_ptr() as u64, 0x20_0000, 3);
            let mut directories = TestDirectories::new();
            directories.link(&mut table);
            unsafe { table.restore_owned_range(0, 3).unwrap() };
            assert_eq!(unsafe { table.verify_ram_ownership(None) }, Ok(()));
            unsafe { core::ptr::write_volatile(&raw mut leaves.0[2], 0x60_2007) };
            assert_eq!(unsafe { table.verify_ram_ownership(None) }, Err(Error::InvalidPage));
        }
    }

    #[test]
    fn sharing_requires_the_original_private_pages() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let base = 0x20_0000;
        let range = EffectGuestRange::new(PAGE_SIZE, 2 * PAGE_SIZE).unwrap();
        for backend in [BackendKind::AmdSvm, BackendKind::IntelVmx] {
            let mut table = NestedPageTable::test_new(backend, leaves.0.as_mut_ptr() as u64, base, 3);
            let mut table_dirs = TestDirectories::new();
            table_dirs.link(&mut table);
            let code = EffectGuestRange::new(0, PAGE_SIZE).unwrap();
            table.code = Some(code);
            // テスト用の専有ページテーブル。2枚目だけの差異も見逃さない。
            unsafe { table.restore_owned_range(0, 3).unwrap() };
            let (history, execute) = match backend {
                BackendKind::IntelVmx => (3 << 8, 4),
                BackendKind::AmdSvm => (3 << 5, 1 << 63),
            };
            leaves.0[2] |= history;
            assert_eq!(unsafe { table.verified_private_range(range) }, Ok(base + PAGE_SIZE));
            assert_eq!(unsafe { table.verified_private_range(code) }, Err(Error::InvalidPage));

            let expected = leaves.0[2];
            for change in [PAGE_SIZE, execute, 2, 1] {
                leaves.0[2] = expected ^ change;
                let before = leaves.0;
                assert_eq!(unsafe { table.verified_private_range(range) }, Err(Error::InvalidState));
                assert_eq!(leaves.0, before);
            }
        }
    }

    #[test]
    fn revocation_checks_every_backing_and_permission_before_restoring() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let range = EffectGuestRange::new(0, 2 * PAGE_SIZE).unwrap();
        for backend in [BackendKind::AmdSvm, BackendKind::IntelVmx] {
            let mut table = NestedPageTable::test_new(backend, leaves.0.as_mut_ptr() as u64, 0x20_0000, 2);
            let mut table_dirs = TestDirectories::new();
            table_dirs.link(&mut table);
            let (accessed, dirty, execute) = match backend {
                BackendKind::IntelVmx => (1 << 8, 1 << 9, 4),
                BackendKind::AmdSvm => (1 << 5, 1 << 6, 1 << 63),
            };
            // テスト専用のリーフ。2ページ目だけが異なっても拒否する。
            unsafe { table.map_shared_range(0, 0x40_0000, 2, false).unwrap() };
            leaves.0[1] |= accessed;
            unsafe { table.verify_readonly_range(range, 0x40_0000).unwrap() };
            let expected = leaves.0[1];
            for mismatch in [dirty, execute, 2, PAGE_SIZE] {
                leaves.0[1] = expected ^ mismatch;
                let result = unsafe { table.verify_readonly_range(range, 0x40_0000) };
                assert_eq!(result, Err(Error::InvalidState));
            }
        }
    }

    #[test]
    fn invalid_shared_range_leaves_the_first_page_untouched() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let table = NestedPageTable::test_new(
            BackendKind::IntelVmx,
            leaves.0.as_mut_ptr() as u64,
            0x20_0000,
            2,
        );
        let mut backing = TwoPages([0; ENTRY_COUNT * 2]);
        let host = backing.0.as_mut_ptr() as u64;
        // SAFETY: Only the test owns these aligned pages and simulated leaves.
        unsafe {
            assert_eq!(
                table.map_shared_range(PAGE_SIZE, host, 2, false),
                Err(Error::InvalidPage)
            );
            assert_eq!(leaves.0[1], 0);
            table.map_shared_range(0, host, 2, false).unwrap();
            let shared = leaves.0[1];
            assert_eq!(
                table.restore_owned_range(PAGE_SIZE, 2),
                Err(Error::InvalidPage)
            );
            assert_eq!(leaves.0[1], shared);
            table.restore_owned_range(0, 2).unwrap();
            assert_eq!(leaves.0[1], (0x20_0000 + PAGE_SIZE) | EPT_LEAF_WRITE_BACK);
        }
    }

    #[test]
    fn effect_mapping_checks_rights_and_address_bounds() {
        let range = EffectGuestRange::new(0, PAGE_SIZE * 2).unwrap();
        assert_eq!(EffectGuestRange::new(1, PAGE_SIZE), Err(Error::InvalidPage));
        assert_eq!(
            EffectGuestRange::new(u64::MAX & !(PAGE_SIZE - 1), PAGE_SIZE),
            Err(Error::InvalidPage)
        );
        assert_eq!(
            EffectRamMapping::new(range, 1, 0b001, 48),
            Err(Error::InvalidPage)
        );
        assert_eq!(
            EffectRamMapping::new(range, (1 << 48) - PAGE_SIZE, 0b001, 48),
            Err(Error::InvalidPage)
        );
        for rejected in [0, 0b010, 0b100, 0b110, 0b111, 0b1000] {
            assert_eq!(
                EffectRamMapping::new(range, 0x8000, rejected, 48),
                Err(Error::InvalidPage)
            );
        }
        for allowed in [0b001, 0b011, 0b101] {
            assert!(EffectRamMapping::new(range, 0x8000, allowed, 48).is_ok());
        }
    }

    #[test]
    fn effect_mapping_has_an_empty_aperture_and_exact_atomic_leaf_checks() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let base = 0x20_0000;
        let table =
            NestedPageTable::test_new(BackendKind::IntelVmx, leaves.0.as_mut_ptr() as u64, base, 4);
        let range = EffectGuestRange::new(PAGE_SIZE, PAGE_SIZE * 2).unwrap();
        let mapping = EffectRamMapping::new(range, 0x40_0000, 0b101, 48).unwrap();
        for index in 0..4 {
            leaves.0[index] = (base + index as u64 * PAGE_SIZE) | EPT_LEAF_WRITE_BACK;
        }
        // SAFETY: The test owns simulated EPT leaves with no running vCPU.
        unsafe {
            assert_eq!(
                table.install_effect_mapping(mapping),
                Err(Error::InvalidState)
            );
            assert_eq!(leaves.0[1], (base + PAGE_SIZE) | EPT_LEAF_WRITE_BACK);
            table.reserve_effect_range(range).unwrap();
            assert_eq!(
                leaves.0[..4],
                [
                    base | EPT_LEAF_WRITE_BACK,
                    0,
                    0,
                    (base + PAGE_SIZE * 3) | EPT_LEAF_WRITE_BACK
                ]
            );
            // Leave a conflict only in the second page. The first must stay empty.
            leaves.0[2] = (base + PAGE_SIZE * 2) | EPT_LEAF_WRITE_BACK;
            assert_eq!(
                table.install_effect_mapping(mapping),
                Err(Error::InvalidState)
            );
            assert_eq!(leaves.0[1], 0);
            leaves.0[2] = 0;
            table.install_effect_mapping(mapping).unwrap();
            assert_eq!(leaves.0[1], 0x40_0000 | (6 << 3) | 0b101);
            assert_eq!(leaves.0[2], (0x40_0000 + PAGE_SIZE) | (6 << 3) | 0b101);
            let second = leaves.0[2];
            leaves.0[2] ^= 1 << 2;
            assert_eq!(
                table.remove_effect_mapping(mapping),
                Err(Error::InvalidState)
            );
            assert_eq!(leaves.0[1], 0x40_0000 | (6 << 3) | 0b101);
            leaves.0[2] = second;
            table.remove_effect_mapping(mapping).unwrap();
            assert_eq!(leaves.0[1..3], [0, 0]);
        }
    }

    #[test]
    fn ept_maps_only_configured_guest_pages() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut level1 = Page([0; ENTRY_COUNT]);
        let mut device_level1 = Page([0; ENTRY_COUNT]);
        let mut device_state = Page([0; ENTRY_COUNT]);
        let mut guest = Page([u64::MAX; ENTRY_COUNT]);
        let resources = resources(
            &mut root,
            &mut level3,
            &mut level2,
            &mut level1,
            &mut device_level1,
            &mut device_state,
            &mut guest,
        );

        // SAFETY: Test pages are aligned, live, writable, and uniquely borrowed.
        let table =
            unsafe { NestedPageTable::initialize(BackendKind::IntelVmx, resources) }.unwrap();
        assert_eq!(root.0[0], resources.level3 | EPT_READ_WRITE_EXECUTE);
        assert_eq!(level1.0[0], resources.guest_base | EPT_LEAF_WRITE_BACK);
        assert_eq!(level1.0[1], 0);
        assert_eq!(guest.0[0], 0);
        let mut shared = Page([0; ENTRY_COUNT]);
        unsafe {
            table
                .map_shared_page(0, shared.0.as_mut_ptr() as u64, false)
                .unwrap()
        };
        assert_eq!(level1.0[0], shared.0.as_mut_ptr() as u64 | (6 << 3) | 1);
        unsafe { table.restore_owned_page(0).unwrap() };
        assert_eq!(level1.0[0], resources.guest_base | EPT_LEAF_WRITE_BACK);
        unsafe {
            table
                .map_device_page(0, shared.0.as_mut_ptr() as u64)
                .unwrap()
        };
        assert_eq!(
            level1.0[0],
            shared.0.as_mut_ptr() as u64 | EPT_DEVICE_READ_WRITE
        );
        assert_eq!(
            table.hardware_root() & 0xfff,
            EPT_WRITE_BACK | EPT_WALK_LENGTH_4
        );
    }

    #[test]
    fn compact_window_counts_only_intersecting_device_tables() {
        let count = NestedPageResources::compact_device_tables;
        assert_eq!(count(512 << 20, 64 * PAGE_SIZE), Some((1, 1, 1)));
        assert_eq!(count((1 << 30) - PAGE_SIZE, PAGE_SIZE), Some((1, 1, 1)));
        assert_eq!(count((1 << 30) - PAGE_SIZE, 2 * PAGE_SIZE), Some((1, 2, 2)));
        assert_eq!(count(1 << 39, PAGE_SIZE), Some((2, 513, 1)));
        assert_eq!(count(1 << 48, PAGE_SIZE), None);
        assert_eq!(count(u64::MAX, PAGE_SIZE), None);
        assert_eq!(count(0, 0), None);
    }

    #[test]
    fn private_npt_large_leaves_keep_ram_separate_from_device_mappings() {
        extern crate std;

        #[repr(align(2097152))]
        struct Ram([u8; LARGE_PAGE_SIZE as usize]);

        let mut ram = std::boxed::Box::<Ram>::new_uninit();
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([u64::MAX; ENTRY_COUNT]);
        let mut device = Page([0; ENTRY_COUNT]);
        let mut state = Page([0; ENTRY_COUNT]);
        let mut page = Page([0; ENTRY_COUNT]);
        let mut spare = Page([0; ENTRY_COUNT]);
        let resources = NestedPageResources {
            level1: 0,
            level1_pages: 0,
            guest_base: ram.as_mut_ptr() as u64,
            guest_pages: ENTRY_COUNT,
            ..resources(
                &mut root,
                &mut level3,
                &mut level2,
                &mut spare,
                &mut device,
                &mut state,
                &mut page,
            )
        };

        for invalid in [
            NestedPageResources {
                guest_base: resources.guest_base + PAGE_SIZE,
                ..resources
            },
            NestedPageResources {
                guest_pages: ENTRY_COUNT - 1,
                ..resources
            },
            NestedPageResources {
                level1: resources.root,
                ..resources
            },
            NestedPageResources {
                level1_pages: 1,
                ..resources
            },
        ] {
            assert_eq!(invalid.validate(), Err(Error::InvalidPage));
        }

        // SAFETY: All backing allocations remain private and live throughout the test.
        unsafe {
            assert_eq!(
                NestedPageTable::initialize(BackendKind::IntelVmx, resources),
                Err(Error::InvalidPage)
            );
            write_bytes(ram.as_mut_ptr(), 0xff, 1);
            let table = NestedPageTable::initialize(BackendKind::AmdSvm, resources).unwrap();
            assert!(ram.assume_init_ref().0.iter().all(|byte| *byte == 0));
            let leaf = resources.guest_base | NPT_PRESENT_WRITE_USER | NESTED_LARGE_PAGE;
            assert_eq!(level2.0[0], leaf);
            assert_eq!(level2.0[1], 0);

            let excluded = CodeRanges::default();
            level2.0[0] = leaf | table.translation_bits();
            assert_eq!(table.output_address(1, 8, &excluded), Some(resources.guest_base + 1));
            level3.0[0] ^= PAGE_SIZE;
            assert_eq!(table.output_address(1, 8, &excluded), None);
            level3.0[0] ^= PAGE_SIZE;
            assert_eq!(level3.0[0], table.table_link(table.level2));
            level2.0[0] = leaf & !2;
            assert_eq!(table.output_address(1, 8, &excluded), None);
            level2.0[0] = leaf ^ LARGE_PAGE_SIZE;
            assert_eq!(table.output_address(1, 8, &excluded), None);
            level2.0[0] = leaf;

            let host = page.0.as_mut_ptr() as u64;
            assert_eq!(
                table.map_shared_page(0, host, true),
                Err(Error::InvalidPage)
            );
            assert_eq!(table.map_device_page(0, host), Err(Error::InvalidPage));
            assert_eq!(
                table.map_device_range(0, host, PAGE_SIZE),
                Err(Error::InvalidPage)
            );
            assert_eq!(
                table.unmap_device_range(0, PAGE_SIZE),
                Err(Error::InvalidPage)
            );
            table
                .map_device_range(LARGE_PAGE_SIZE, host, PAGE_SIZE)
                .unwrap();
            table
                .unmap_device_range(LARGE_PAGE_SIZE, PAGE_SIZE)
                .unwrap();
            assert_eq!(level2.0[0], leaf);
        }
    }

    #[test]
    fn npt_uses_normal_page_table_permissions() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut level1 = Page([0; ENTRY_COUNT]);
        let mut device_level1 = Page([0; ENTRY_COUNT]);
        let mut device_state = Page([0; ENTRY_COUNT]);
        let mut guest = Page([0; ENTRY_COUNT]);
        let resources = resources(
            &mut root,
            &mut level3,
            &mut level2,
            &mut level1,
            &mut device_level1,
            &mut device_state,
            &mut guest,
        );

        // SAFETY: Test pages are aligned, live, writable, and uniquely borrowed.
        let table = unsafe { NestedPageTable::initialize(BackendKind::AmdSvm, resources) }.unwrap();
        assert_eq!(root.0[0], resources.level3 | NPT_PRESENT_WRITE_USER);
        assert_eq!(table.hardware_root(), resources.root);
        let mut shared = Page([0; ENTRY_COUNT]);
        unsafe {
            table
                .map_shared_page(0, shared.0.as_mut_ptr() as u64, true)
                .unwrap()
        };
        assert_eq!(
            level1.0[0],
            shared.0.as_mut_ptr() as u64 | NPT_PRESENT_USER_NO_EXECUTE | (1 << 1)
        );
        unsafe {
            table
                .map_device_page(0, shared.0.as_mut_ptr() as u64)
                .unwrap()
        };
        assert_eq!(
            level1.0[0],
            shared.0.as_mut_ptr() as u64 | NPT_DEVICE_READ_WRITE
        );
    }

    #[test]
    fn mappings_cross_a_two_megabyte_leaf_table_boundary() {
        let mut leaves = TwoPages([0; ENTRY_COUNT * 2]);
        let table = NestedPageTable::test_new(
            BackendKind::IntelVmx,
            leaves.0.as_mut_ptr() as u64,
            0x20_0000,
            ENTRY_COUNT + 1,
        );
        unsafe { table.map_device_page(2 * 1024 * 1024, 0x40_0000).unwrap() };
        assert_eq!(leaves.0[ENTRY_COUNT], 0x40_0000 | EPT_DEVICE_READ_WRITE);
    }

    #[test]
    fn shared_and_private_checks_follow_the_active_directories() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let mut directories = TestDirectories::new();
        let range = EffectGuestRange::new(0, 2 * PAGE_SIZE).unwrap();
        let host = 0x40_0000;
        let excluded = CodeRanges::default();

        for backend in [BackendKind::AmdSvm, BackendKind::IntelVmx] {
            let mut table = NestedPageTable::test_new(backend, leaves.0.as_mut_ptr() as u64, host, 2);
            directories.link(&mut table);
            unsafe { table.restore_owned_range(0, 2).unwrap() };
            for level in 0..3 {
                directories.0[level][0] ^= PAGE_SIZE;
                assert!(unsafe { table.verified_private_range(range) }.is_err());
                assert_eq!(unsafe { table.output_address(32, 8, &excluded) }, None);
                directories.0[level][0] ^= PAGE_SIZE;
                assert_eq!(unsafe { table.verified_private_range(range) }, Ok(host));
            }

            unsafe { table.map_shared_range(0, 0x60_0000, 2, false).unwrap() };
            directories.0[2][0] ^= 2;
            assert!(unsafe { table.verify_readonly_range(range, 0x60_0000) }.is_err());
            directories.0[2][0] ^= 2;
            assert!(unsafe { table.verify_readonly_range(range, 0x60_0000) }.is_ok());
        }
    }

    #[test]
    fn inspection_window_requires_both_leaf_tables_and_private_restoration() {
        extern crate std;

        let mut ram = std::boxed::Box::<[Page; ENTRY_COUNT + 1]>::new_uninit();
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut leaves = TwoPages([0; ENTRY_COUNT * 2]);
        let mut spare = Page([0; ENTRY_COUNT]);
        let mut devices = Page([0; ENTRY_COUNT]);
        let mut state = Page([0; ENTRY_COUNT]);
        let mut guest = Page([0; ENTRY_COUNT]);
        let layout = NestedPageResources {
            level1: leaves.0.as_mut_ptr() as u64,
            level1_pages: 2,
            guest_base: ram.as_mut_ptr() as u64,
            guest_pages: ENTRY_COUNT + 1,
            ..resources(&mut root, &mut level3, &mut level2, &mut spare, &mut devices, &mut state, &mut guest)
        };
        let code = EffectGuestRange::new(0, PAGE_SIZE).unwrap();
        let range = EffectGuestRange::new(LARGE_PAGE_SIZE - PAGE_SIZE, 2 * PAGE_SIZE).unwrap();
        let mut shared = TwoPages([0; ENTRY_COUNT * 2]);
        let host = shared.0.as_mut_ptr() as u64;

        for backend in [BackendKind::AmdSvm, BackendKind::IntelVmx] {
            let table = unsafe { NestedPageTable::initialize_with_code(backend, layout, Some(code)) }.unwrap();
            let check = || unsafe { table.verified_monitor_range(range).map(|_| ()) };
            assert_eq!(check(), Ok(()));
            let accessed = if backend == BackendKind::IntelVmx { 1 << 8 } else { 1 << 5 };
            for link in [&raw mut root.0[0], &raw mut level3.0[0], &raw mut level2.0[0], &raw mut level2.0[1]] {
                let original = unsafe { read_volatile(link) } | accessed;
                for mask in [PAGE_SIZE, 2, NESTED_LARGE_PAGE] {
                    unsafe { write_volatile(link, original ^ mask) };
                    assert!(check().is_err());
                }
                unsafe { write_volatile(link, original) };
                assert_eq!(check(), Ok(()));
            }

            unsafe {
                table.map_shared_range(range.start, host, 2, false).unwrap();
                table.verify_readonly_range(range, host).unwrap();
                assert!(table.verified_private_range(range).is_err());
                table.restore_owned_range(range.start, 2).unwrap();
                assert_eq!(table.verified_private_range(range), Ok(layout.guest_base + range.start));
                table.map_shared_page(LARGE_PAGE_SIZE, host + PAGE_SIZE, false).unwrap();
                assert!(table.verified_private_range(range).is_err());
            }
        }
    }

    #[test]
    fn shared_review_requires_the_original_table_links() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut level1 = Page([0; ENTRY_COUNT]);
        let mut devices = Page([0; ENTRY_COUNT]);
        let mut state = Page([0; ENTRY_COUNT]);
        let mut guest = Page([0; ENTRY_COUNT]);
        let layout = resources(&mut root, &mut level3, &mut level2, &mut level1,
                               &mut devices, &mut state, &mut guest);

        for backend in [BackendKind::IntelVmx, BackendKind::AmdSvm] {
            let table = unsafe { NestedPageTable::initialize(backend, layout) }.unwrap();
            let check = || unsafe { table.check_external_shared(0x20_1000, 0x40_1000, 8192, true) };
            unsafe { table.map_external_shared(0x20_1000, 0x40_1000, 8192, true) }.unwrap();
            let accessed = if backend == BackendKind::IntelVmx { 1 << 8 } else { 1 << 5 };
            for link in [&raw mut root.0[0], &raw mut level3.0[0], &raw mut level2.0[1]] {
                let original = unsafe { read_volatile(link) } | accessed;
                unsafe { write_volatile(link, original ^ 2) };
                assert_eq!(check(), Err(Error::InvalidPage));
                unsafe { write_volatile(link, original | NESTED_LARGE_PAGE) };
                assert_eq!(check(), Err(Error::InvalidPage));
                unsafe { write_volatile(link, original) };
                assert!(check().is_ok());
            }
            state.0[0] = 0;
            assert!(check().is_err());
            state.0[0] = 1;
            assert!(check().is_ok());

            let first = devices.0[1];
            devices.0[2] ^= PAGE_SIZE;
            assert!(check().is_err());
            assert!(unsafe { table.revoke_external_shared(0x20_1000, 0x40_1000, 8192, true) }.is_err());
            assert_eq!(devices.0[1], first);
            devices.0[2] ^= PAGE_SIZE;

            root.0[0] ^= PAGE_SIZE;
            assert!(check().is_err());
            root.0[0] ^= PAGE_SIZE;
            assert!(check().is_ok());
        }
    }

    #[test]
    fn external_shared_pages_keep_permissions_across_leaf_sizes() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut level1 = Page([0; ENTRY_COUNT]);
        let mut device_level1 = Page([0; ENTRY_COUNT]);
        let mut device_state = Page([0; ENTRY_COUNT]);
        let mut guest = Page([0; ENTRY_COUNT]);
        let resources = resources(
            &mut root,
            &mut level3,
            &mut level2,
            &mut level1,
            &mut device_level1,
            &mut device_state,
            &mut guest,
        );
        for backend in [BackendKind::IntelVmx, BackendKind::AmdSvm] {
            let table = unsafe { NestedPageTable::initialize(backend, resources) }.unwrap();
            for writable in [false, true] {
                let flags = match backend {
                    BackendKind::IntelVmx => 0x31,
                    BackendKind::AmdSvm => NPT_PRESENT_USER_NO_EXECUTE,
                } | (u64::from(writable) << 1);
                let prepare = || unsafe { table.prepare_external_shared(0x20_0000, 0x40_0000, 0x20_1000) };
                let pending = || unsafe { table.check_external_pending(0x20_0000, 0x40_0000, 0x20_1000) };
                prepare().unwrap();
                pending().unwrap();
                assert_eq!((level2.0[1], device_level1.0[0]), (0, 0));
                device_level1.0[0] = 0x60_0000 | flags;
                assert!(pending().is_err());
                assert!(prepare().is_err());
                assert_eq!(device_level1.0[0], 0x60_0000 | flags);
                device_level1.0[0] = 0;

                unsafe { table.map_external_shared(0x20_0000, 0x40_0000, 0x20_1000, writable) }.unwrap();
                assert!(pending().is_err());
                assert!(prepare().is_err());
                assert_eq!(level2.0[1], 0x40_0000 | flags | NESTED_LARGE_PAGE);
                assert_eq!(device_level1.0[0], 0x60_0000 | flags);
                assert!(unsafe { table.map_device_range(0x20_0000, 0x80_0000, 4096) }.is_err());
                let check = |write| unsafe {
                    table.check_external_shared(0x20_0000, 0x40_0000, 0x20_1000, write)
                };
                let revoke = |host, len, write| unsafe {
                    table.revoke_external_shared(0x20_0000, host, len, write)
                };
                assert!(check(writable).is_ok());
                assert!(check(!writable).is_err());
                let execute = if backend == BackendKind::IntelVmx { 4 } else { 1 << 63 };
                level2.0[1] ^= execute;
                assert!(check(writable).is_err());
                level2.0[1] ^= execute;
                device_level1.0[0] ^= 2;
                assert!(check(writable).is_err());
                device_level1.0[0] ^= 2;
                assert!(revoke(0x40_0000, 4096, writable).is_err());
                assert!(revoke(0x40_0000, 0x20_1000, !writable).is_err());
                assert!(revoke(0x80_0000, 0x20_1000, writable).is_err());

                device_level1.0[0] ^= 4096;
                assert!(check(writable).is_err());
                assert!(revoke(0x40_0000, 0x20_1000, writable).is_err());
                assert_eq!(level2.0[1], 0x40_0000 | flags | NESTED_LARGE_PAGE);
                device_level1.0[0] ^= 4096;
                level2.0[1] |= if backend == BackendKind::IntelVmx { 0x300 } else { 0x60 };
                assert!(check(writable).is_ok());
                revoke(0x40_0000, 0x20_1000, writable).unwrap();
                assert!(check(writable).is_err());
                assert_eq!((level2.0[1], device_level1.0[0]), (0, 0));
                assert!(revoke(0x40_0000, 0x20_1000, writable).is_err());
            }
        }
    }

    #[test]
    fn sparse_gpu_ranges_use_large_and_small_device_leaves() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut level3 = Page([0; ENTRY_COUNT]);
        let mut level2 = Page([0; ENTRY_COUNT]);
        let mut level1 = Page([0; ENTRY_COUNT]);
        let mut device_level1 = Page([0; ENTRY_COUNT]);
        let mut device_state = Page([0; ENTRY_COUNT]);
        let mut guest = Page([0; ENTRY_COUNT]);
        let resources = resources(
            &mut root,
            &mut level3,
            &mut level2,
            &mut level1,
            &mut device_level1,
            &mut device_state,
            &mut guest,
        );
        let table =
            unsafe { NestedPageTable::initialize(BackendKind::IntelVmx, resources) }.unwrap();

        unsafe { table.map_device_range(0x20_0000, 0x40_0000, 0x20_1000) }.unwrap();
        assert_eq!(
            level2.0[1],
            0x40_0000 | EPT_DEVICE_READ_WRITE | NESTED_LARGE_PAGE
        );
        assert_ne!(level2.0[2] & 0x000f_ffff_ffff_f000, 0);
        assert_eq!(device_level1.0[0], 0x60_0000 | EPT_DEVICE_READ_WRITE);

        let large = level2.0[1];
        for start in [0x20_0000, 0x20_1000] {
            assert_eq!(unsafe { table.unmap_device_range(start, PAGE_SIZE) }, Err(Error::InvalidPage));
            assert_eq!(level2.0[1], large);
        }

        level2.0[2] ^= 2;
        assert!(unsafe { table.unmap_device_range(0x40_0000, PAGE_SIZE) }.is_err());
        assert!(unsafe { table.map_device_range(0x40_1000, 0x60_1000, PAGE_SIZE) }.is_err());
        assert_eq!(device_level1.0[0], 0x60_0000 | EPT_DEVICE_READ_WRITE);
        assert_eq!(device_level1.0[1], 0);
        level2.0[2] ^= 2;

        unsafe { table.unmap_device_range(0x20_0000, 0x20_1000) }.unwrap();
        assert_eq!(level2.0[1], 0);
        assert_eq!(device_level1.0[0], 0);
    }

    fn resources(
        root: &mut Page,
        level3: &mut Page,
        level2: &mut Page,
        level1: &mut Page,
        device_level1: &mut Page,
        device_state: &mut Page,
        guest: &mut Page,
    ) -> NestedPageResources {
        NestedPageResources {
            root: root.0.as_mut_ptr() as u64,
            level3: level3.0.as_mut_ptr() as u64,
            level3_pages: 1,
            level2: level2.0.as_mut_ptr() as u64,
            level2_pages: 1,
            level1: level1.0.as_mut_ptr() as u64,
            level1_pages: 1,
            device_level1: device_level1.0.as_mut_ptr() as u64,
            device_level1_pages: 1,
            device_state: device_state.0.as_mut_ptr() as u64,
            guest_base: guest.0.as_mut_ptr() as u64,
            guest_pages: 1,
        }
    }
}
