//! 書き換え候補専用の領域。実行中の元ページとは別に保持し、実行権限は付けない。

use super::{
    BackendKind, ENTRY_COUNT, EffectGuestRange, Error, LARGE_PAGE_SIZE, NESTED_LARGE_PAGE,
    NPT_PRESENT_USER_NO_EXECUTE, NPT_PRESENT_WRITE_USER, NestedPageTable, PAGE_SIZE,
};
use core::ptr::{read_volatile, write_volatile};

const EXECUTABLE: u64 = NPT_PRESENT_WRITE_USER & !2;
const WRITABLE: u64 = NPT_PRESENT_USER_NO_EXECUTE | 2;
const ACCESSED: u64 = 1 << 5;
#[cfg(test)]
const DIRTY: u64 = 1 << 6;

// 起動前に決めた参照元を保存する。再確認時には変更されたリンク先を辿らない。
#[derive(Clone, Copy, PartialEq, Eq)]
struct CodePath {
    backend: BackendKind,
    root_entry: u64,
    level3_entry: u64,
    parent: u64,
    table: u64,
}

impl CodePath {
    unsafe fn install(memory: &NestedPageTable, page: u64, spare: u64) -> Result<Self, Error> {
        let parent = memory.directory_entry(page, false)? as u64;
        let slot = page / LARGE_PAGE_SIZE;
        let table = if memory.level1_pages == 0 {
            unsafe { split_large(memory, slot, parent, spare)? }
        } else {
            memory.level1 + slot * PAGE_SIZE
        };
        let path = Self {
            backend: memory.backend,
            root_entry: memory.root + (page >> 39) * 8,
            level3_entry: memory.level3 + (page >> 30) * 8,
            parent,
            table,
        };
        unsafe { path.check()? };
        Ok(path)
    }

    fn root(self) -> u64 {
        self.root_entry & !(PAGE_SIZE - 1)
    }

    unsafe fn check(self) -> Result<(), Error> {
        let links = [
            (self.root_entry, self.level3_entry),
            (self.level3_entry, self.parent),
            (self.parent, self.table),
        ];
        for (entry, child) in links {
            let actual = unsafe { read_volatile(entry as *const u64) };
            let expected = (child & !(PAGE_SIZE - 1)) | NPT_PRESENT_WRITE_USER;
            if actual & !code_permissions(self.backend).3 != expected {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }
}

pub struct CodeStaging {
    path: CodePath,
    first: usize,
    pages: usize,
    rule_pages: usize,
    host: u64,
    frozen: bool,
}

// Frozen, published, writable and accessed. EPT bit 5 is a memory type bit, not NPT access history.
pub(super) fn code_permissions(backend: BackendKind) -> (u64, u64, u64, u64) {
    match backend {
        BackendKind::AmdSvm => (NPT_PRESENT_USER_NO_EXECUTE, EXECUTABLE, WRITABLE, ACCESSED),
        BackendKind::IntelVmx => {
            let wb = super::EPT_LEAF_WRITE_BACK;
            (wb & !6, wb & !2, wb & !4, 1 << 8)
        }
    }
}

impl NestedPageTable {
    pub(super) fn exec_permissions(&self) -> (u64, u64, u64, u64) {
        code_permissions(self.backend)
    }

    /// # Safety
    /// 対象は起動主体が占有する通常 RAM に限る。全 vCPU と DMA を停止して呼ぶ。
    /// 凍結後は変換を失効させ、再開前に全ページを再確認する。
    /// 不適切な申請は変更前に拒否し、書換え中の異常とは区別する。
    pub unsafe fn freeze_exec_pages(&self, pages: &[u64]) -> Result<bool, Error> {
        if unsafe { self.check_exec_pages(pages) }.is_err() {
            return Ok(false);
        }
        unsafe { self.set_exec_leaves(pages, self.exec_permissions().0)? };
        Ok(true)
    }

    unsafe fn check_exec_pages(&self, pages: &[u64]) -> Result<(), Error> {
        if !self.linux_code.is_empty() || self.code.is_none() || pages.is_empty() || pages.len() > crate::effect::MAX_EXEC_PAGES {
            return Err(Error::InvalidState);
        }
        for (index, &page) in pages.iter().enumerate() {
            if pages[..index].contains(&page) || self.code.is_some_and(|code| (code.start..code.end).contains(&page)) {
                return Err(Error::InvalidPage);
            }
            let range = EffectGuestRange::new(page, PAGE_SIZE)?;
            unsafe { self.verified_private_range(range)? };
        }
        Ok(())
    }

    /// # Safety
    /// 書込み停止と変換失効を確認し、同じ一覧を IPM が許可した直後にだけ呼ぶ。
    pub unsafe fn publish_exec_pages(&self, pages: &[u64]) -> Result<(), Error> {
        for &page in pages {
            unsafe { self.frozen_exec_page(page)? };
        }
        unsafe { self.set_exec_leaves(pages, self.exec_permissions().1) }
    }

    /// # Safety
    /// 未公開の申請を拒否した場合に、停止中の私有ページだけを書込み可能・実行不可へ戻す。
    /// 再開前に変換を失効させる。
    pub unsafe fn cancel_exec_pages(&self, pages: &[u64]) -> Result<(), Error> {
        for &page in pages {
            unsafe { self.frozen_exec_page(page)? };
        }
        unsafe { self.set_exec_leaves(pages, self.exec_permissions().2) }
    }

    /// # Safety
    /// 凍結から検査終了まで専有を維持し、ほかの書込み経路を与えないこと。
    pub unsafe fn frozen_exec_page(&self, page: u64) -> Result<u64, Error> {
        let host = self.owned_page_host_address(page).ok_or(Error::InvalidPage)?;
        self.check_shared_range(page, host, PAGE_SIZE)?;
        self.verify_ram_links(EffectGuestRange::new(page, PAGE_SIZE)?)?;
        let (table, index) = self.page_entry(page)?;
        let value = unsafe { read_volatile((table as *const u64).add(index)) };
        let (frozen, _, _, accessed) = self.exec_permissions();
        if !self.linux_code.is_empty() || self.code.is_none()
            || value & !accessed != host | frozen
        {
            return Err(Error::InvalidState);
        }
        Ok(host)
    }

    unsafe fn set_exec_leaves(&self, pages: &[u64], flags: u64) -> Result<(), Error> {
        for &page in pages {
            let (table, index) = self.page_entry(page)?;
            let entry = unsafe { (table as *mut u64).add(index) };
            let value = (self.guest_base + page) | flags;
            unsafe { write_volatile(entry, value) };
            if unsafe { read_volatile(entry) } != value {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }
}

impl CodeStaging {
    pub const SIZE: u64 = 32 * PAGE_SIZE;
    pub const CAPACITY: usize = 31;

    // 2 MiB の変換表の末尾 256 KiB は機器窓の先頭に重なる。
    pub const LIST_SIZE: u64 = LARGE_PAGE_SIZE - crate::manifest::DEVICE_WINDOW_BYTES;
    pub const LIST_PAGES: usize = (Self::LIST_SIZE / PAGE_SIZE) as usize;

    // 規則は先頭の候補の直後に連続して置く。長さの 8 バイトも含める。
    pub fn list_capacity(body_size: usize, saved: bool) -> Result<usize, Error> {
        let bytes = body_size.checked_add(8).ok_or(Error::InvalidPage)?;
        let rules = bytes.div_ceil(PAGE_SIZE as usize);
        if body_size < 20 || rules >= Self::LIST_PAGES {
            return Err(Error::InvalidPage);
        }
        // 第3版も最初は全文を転送する。退避後は2枚目だけを候補から外す。
        Ok(Self::LIST_PAGES - if saved { 1 } else { rules })
    }

    // 第1版の利用者には、規則が1ページの配置を維持する。
    pub fn offset(index: usize) -> u64 {
        (index + usize::from(index != 0)) as u64 * PAGE_SIZE
    }

    fn candidate_offset(&self, index: usize) -> u64 {
        if self.rule_pages == 1 {
            return Self::offset(index);
        }
        if index == 0 { 0 } else { (index + self.rule_pages) as u64 * PAGE_SIZE }
    }

    /// # Safety
    /// 申請元の停止と DMA 除外を全文の取得まで維持する。
    pub unsafe fn candidate(&self, index: usize) -> Result<u64, Error> {
        if !self.frozen || index >= self.pages - self.rule_pages {
            return Err(Error::InvalidState);
        }
        unsafe { self.path.check()? };
        let offset = self.candidate_offset(index);
        let entry = self.path.table + (self.first as u64 + offset / PAGE_SIZE) * 8;
        let value = unsafe { read_volatile(entry as *const u64) };
        let host = self.host + offset;
        let (frozen, _, _, accessed) = code_permissions(self.path.backend);
        if value & !accessed != host | frozen {
            return Err(Error::InvalidState);
        }
        Ok(host)
    }

    /// # Safety
    /// 初回起動前の専用 NPT に限る。大ページを使う場合は未使用の表を1枚渡す。
    /// 対象は通常 RAM・共有窓・DMA から除外し、ほかの経路で再割り当てしない。
    pub unsafe fn install(
        memory: &mut NestedPageTable,
        start: u64,
        spare: u64,
    ) -> Result<Self, Error> {
        unsafe { Self::install_window(memory, start, spare, Self::SIZE, 1) }
    }

    /// # Safety
    /// install と同じ排他条件で、署名済み一覧用に予約した領域だけを渡す。
    pub unsafe fn install_list(
        memory: &mut NestedPageTable, start: u64, spare: u64, body_size: usize, saved: bool,
    ) -> Result<Self, Error> {
        let rules = Self::LIST_PAGES - Self::list_capacity(body_size, saved)?;
        unsafe { Self::install_window(memory, start, spare, Self::LIST_SIZE, rules) }
    }

    unsafe fn install_window(
        memory: &mut NestedPageTable, start: u64, spare: u64, size: u64, rule_pages: usize,
    ) -> Result<Self, Error> {
        let range = EffectGuestRange::new(start, size)?;
        let slot = start / LARGE_PAGE_SIZE;
        if memory.staging.is_some() || range.end > memory.guest_memory_size()
            || (memory.backend == BackendKind::IntelVmx && memory.linux_code.is_empty())
            || slot != (range.end - 1) / LARGE_PAGE_SIZE
        {
            return Err(Error::InvalidPage);
        }

        let host = memory.guest_base.checked_add(start).ok_or(Error::InvalidPage)?;
        memory.check_shared_range(start, host, size)?;
        let path = unsafe { CodePath::install(memory, start, spare)? };
        let first = ((start % LARGE_PAGE_SIZE) / PAGE_SIZE) as usize;
        let pages = (size / PAGE_SIZE) as usize;
        let mut window = Self { path, first, pages, rule_pages, host, frozen: false };
        // 固定コードを持つ VM では候補の全ページが既に書込み可・実行不可であること。
        let expected = if memory.code.is_some() || !memory.linux_code.is_empty() {
            memory.exec_permissions().2
        } else {
            NPT_PRESENT_WRITE_USER
        };
        unsafe { window.replace(expected, memory.exec_permissions().2, 0)? };
        memory.staging = Some(range);
        Ok(window)
    }

    /// # Safety
    /// 全 vCPU を停止して呼ぶ。復帰時の変換キャッシュ無効化が必要。
    /// この操作単独では DMA の停止や変換キャッシュの破棄を証明しない。
    pub unsafe fn freeze(&mut self) -> Result<(), Error> {
        if self.frozen {
            return Err(Error::InvalidState);
        }
        let (frozen, _, writable, accessed) = code_permissions(self.path.backend);
        unsafe { self.replace(writable, frozen, accessed | (accessed << 1))? };
        self.frozen = true;
        Ok(())
    }

    /// # Safety
    /// 候補を参照する全操作の終了後に限る。復帰前に変換キャッシュを無効化する。
    pub unsafe fn reopen(&mut self) -> Result<(), Error> {
        if !self.frozen {
            return Err(Error::InvalidState);
        }
        let (frozen, _, writable, accessed) = code_permissions(self.path.backend);
        unsafe { self.replace(frozen, writable, accessed)? };
        self.frozen = false;
        Ok(())
    }

    unsafe fn replace(&mut self, old: u64, new: u64, allowed: u64) -> Result<(), Error> {
        // 後半の不一致で前半だけが切り替わるのを防ぐ。
        unsafe { self.check(old, allowed)? };
        for i in 0..self.pages as u64 {
            let entry = self.path.table + (self.first as u64 + i) * 8;
            unsafe { write_volatile(entry as *mut u64, (self.host + i * PAGE_SIZE) | new) };
        }
        unsafe { self.check(new, 0) }
    }

    unsafe fn check(&self, flags: u64, allowed: u64) -> Result<(), Error> {
        unsafe { self.path.check()? };
        for i in 0..self.pages as u64 {
            let entry = self.path.table + (self.first as u64 + i) * 8;
            let value = unsafe { read_volatile(entry as *const u64) };
            if value & !allowed != (self.host + i * PAGE_SIZE) | flags {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }
}

/// 一度だけ差し替えられる実行ページ。旧フレームは VM の終了まで返却しない。
pub struct CodeTarget {
    path: CodePath,
    entry: u64,
    original: u64,
}

/// 公開済みの候補には書き込みを再開する操作を提供しない。
pub struct PublishedCode(CodeStaging, usize);

impl PublishedCode {
    /// # Safety
    /// 公開時と同じ NPT と対象一覧を保持し、全 vCPU の停止中に呼ぶ。
    pub unsafe fn verify(&self, targets: &[CodeTarget]) -> Result<(), Error> {
        if targets.len() != self.1 || !self.0.owns(targets) {
            return Err(Error::InvalidState);
        }
        unsafe { self.0.verify_frozen()? };
        unsafe { CodeTarget::verify_batch(targets, Some(&self.0)) }
    }
}

impl CodeTarget {
    /// # Safety
    /// 初回実行前の専用 NPT に限る。対象は通常の割り当てと DMA の双方から除外する。
    pub unsafe fn install(memory: &NestedPageTable, page: u64, spare: u64) -> Result<Self, Error> {
        let original = memory.owned_page_host_address(page).ok_or(Error::InvalidPage)?;
        if memory.backend == BackendKind::IntelVmx && memory.linux_code.is_empty() {
            return Err(Error::InvalidState);
        }

        let path = unsafe { CodePath::install(memory, page, spare)? };
        let entry = path.table + (page % LARGE_PAGE_SIZE) / PAGE_SIZE * 8;
        let target = Self { path, entry, original };
        unsafe { target.prepare(memory, page) }
    }

    /// # Safety
    /// 同じ大ページ内の後続リーフだけを、初回起動前に分割済みの表から取得する。
    pub unsafe fn next_in_table(&self, memory: &NestedPageTable, page: u64) -> Result<Self, Error> {
        let original = memory.owned_page_host_address(page).ok_or(Error::InvalidPage)?;
        let parent = memory.directory_entry(page, false)? as u64;
        if self.path.backend != memory.backend || self.path.root() != memory.root || self.path.parent != parent || original <= self.original {
            return Err(Error::InvalidPage);
        }
        let entry = self.path.table + (page % LARGE_PAGE_SIZE) / PAGE_SIZE * 8;
        let target = Self { path: self.path, entry, original };
        unsafe { target.prepare(memory, page) }
    }

    unsafe fn prepare(self, memory: &NestedPageTable, page: u64) -> Result<Self, Error> {
        // 固定コードの VM では、既存の実行ページだけを対象にする。
        if !memory.linux_code.is_empty() {
            if !memory.linux_code.covers(page, page + PAGE_SIZE) {
                return Err(Error::InvalidPage);
            }
            unsafe { self.check(self.original | memory.exec_permissions().0)? };
        } else {
            match memory.code {
                Some(code) if !(code.start..code.end).contains(&page) => return Err(Error::InvalidPage),
                Some(_) => {}
                None => unsafe {
                    self.check(self.original | NPT_PRESENT_WRITE_USER)?;
                    write_volatile(self.entry as *mut u64, self.original | EXECUTABLE);
                },
            }
            unsafe { self.check(self.original | EXECUTABLE)? };
        }
        Ok(self)
    }

    pub fn guest_page(&self, memory: &NestedPageTable) -> u64 {
        self.original - memory.guest_base
    }

    unsafe fn check(&self, expected: u64) -> Result<(), Error> {
        unsafe { self.path.check()? };
        unsafe { self.check_leaf(expected) }
    }

    unsafe fn check_leaf(&self, expected: u64) -> Result<(), Error> {
        let value = unsafe { read_volatile(self.entry as *const u64) };
        if value & !code_permissions(self.path.backend).3 != expected {
            return Err(Error::InvalidState);
        }
        Ok(())
    }

    /// # Safety
    /// mBoot が同一 VM の全書き手停止と変換失効を確認し、IPM がこの候補を許可済み。
    /// 失敗時を含めて復帰前には再度変換を失効させる。候補を再利用してはならない。
    pub unsafe fn publish_batch(targets: &[Self], stage: CodeStaging) -> Result<PublishedCode, Error> {
        unsafe { stage.verify_frozen()? };
        if !stage.owns(targets) {
            return Err(Error::InvalidState);
        }
        unsafe { Self::verify_originals(targets)? };

        // 全 vCPU を止めたまま、全件照合後に一括で更新する。読戻し失敗時は再開しない。
        for (index, target) in targets.iter().enumerate() {
            let replacement = stage.host + stage.candidate_offset(index);
            unsafe { write_volatile(target.entry as *mut u64, replacement | code_permissions(target.path.backend).1) };
        }
        let published = PublishedCode(stage, targets.len());
        unsafe { published.verify(targets)? };
        Ok(published)
    }

    /// # Safety
    /// 対象 VM の NPT を保持し、全 vCPU を停止していること。
    pub unsafe fn verify_originals(targets: &[Self]) -> Result<(), Error> {
        unsafe { Self::verify_batch(targets, None) }
    }

    // 全 vCPU の停止中に限り、同じ表を使う連続した対象の上位三段を一度だけ照合する。
    unsafe fn verify_batch(targets: &[Self], replacement: Option<&CodeStaging>) -> Result<(), Error> {
        let mut previous = 0;
        let mut checked = None;
        for (index, target) in targets.iter().enumerate() {
            if previous >= target.original {
                return Err(Error::InvalidPage);
            }
            if checked != Some(target.path) {
                unsafe { target.path.check()? };
                checked = Some(target.path);
            }

            let host = replacement.map_or(target.original, |stage| stage.host + stage.candidate_offset(index));
            unsafe { target.check_leaf(host | code_permissions(target.path.backend).1)? };
            previous = target.original;
        }
        Ok(())
    }
}

impl CodeStaging {
    fn owns(&self, targets: &[CodeTarget]) -> bool {
        !targets.is_empty() && targets.len() <= self.pages - self.rule_pages &&
            targets.iter().all(|target| target.path.backend == self.path.backend && target.path.root() == self.path.root())
    }

    /// 申請元の NPT と照合してから、候補と元ページを同じ停止期間内に検査する。
    ///
    /// # Safety
    /// 申請元の全 vCPU と DMA を停止し、検査終了まで変換表を保持すること。
    pub unsafe fn verify_pending(&self, memory: &NestedPageTable, targets: &[CodeTarget]) -> Result<(), Error> {
        if self.path.root() != memory.root() || !self.owns(targets) {
            return Err(Error::InvalidState);
        }
        unsafe { self.verify_frozen()? };
        unsafe { CodeTarget::verify_originals(targets) }
    }

    /// # Safety
    /// 候補領域の表を保持したまま、全 vCPU の停止中に呼ぶ。
    pub unsafe fn verify_frozen(&self) -> Result<u64, Error> {
        if !self.frozen {
            return Err(Error::InvalidState);
        }
        let (frozen, _, _, accessed) = code_permissions(self.path.backend);
        unsafe { self.check(frozen, accessed)? };
        Ok(self.host)
    }
}

unsafe fn split_large(
    memory: &NestedPageTable,
    slot: u64,
    parent: u64,
    spare: u64,
) -> Result<u64, Error> {
    if spare == 0 || !spare.is_multiple_of(PAGE_SIZE) {
        return Err(Error::InvalidPage);
    }
    let base = memory.guest_base + slot * LARGE_PAGE_SIZE;
    let expected = base | NPT_PRESENT_WRITE_USER | NESTED_LARGE_PAGE;
    if unsafe { read_volatile(parent as *const u64) } != expected {
        return Err(Error::InvalidState);
    }

    for i in 0..ENTRY_COUNT as u64 {
        let value = (base + i * PAGE_SIZE) | NPT_PRESENT_WRITE_USER;
        unsafe { write_volatile((spare + i * 8) as *mut u64, value) };
    }
    unsafe { write_volatile(parent as *mut u64, spare | NPT_PRESENT_WRITE_USER) };
    Ok(spare)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[repr(align(4096))]
    struct Page([u64; ENTRY_COUNT]);

    #[test]
    fn intel_exec_freeze_preserves_write_back_and_rejects_dirty_pages() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let mut memory = NestedPageTable::test_new(
            BackendKind::IntelVmx, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        let mut memory_dirs = super::super::TestDirectories::new();
        memory_dirs.link(&mut memory);
        memory.code = Some(EffectGuestRange::new(0, PAGE_SIZE).unwrap());
        let range = EffectGuestRange::new(PAGE_SIZE, PAGE_SIZE).unwrap();
        let pages = [PAGE_SIZE];
        unsafe {
            memory.restore_owned_range(0, 2).unwrap();
            assert_eq!(memory.verified_private_range(range), Ok(host + PAGE_SIZE));
            assert!(memory.freeze_exec_pages(&pages).unwrap());
            assert!(memory.verified_private_range(range).is_err());
            assert_eq!(leaves.0[1], (host + PAGE_SIZE) | 0x31);
            leaves.0[1] |= 1 << 9;
            assert!(memory.publish_exec_pages(&pages).is_err());
            leaves.0[1] ^= 1 << 9;
            leaves.0[1] |= 1 << 8;
            memory.cancel_exec_pages(&pages).unwrap();
            assert_eq!(memory.verified_private_range(range), Ok(host + PAGE_SIZE));
            assert!(memory.freeze_exec_pages(&pages).unwrap());
            memory.publish_exec_pages(&pages).unwrap();
            assert_eq!(leaves.0[1], (host + PAGE_SIZE) | 0x35);
            assert!(memory.verified_private_range(range).is_err());
        }
    }

    #[test]
    fn transfer_page_must_remain_private_and_writable() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        let mut memory_dirs = super::super::TestDirectories::new();
        memory_dirs.link(&mut memory);
        memory.code = Some(EffectGuestRange::new(0, PAGE_SIZE).unwrap());
        let range = EffectGuestRange::new(PAGE_SIZE, PAGE_SIZE).unwrap();
        let pages = [PAGE_SIZE];
        unsafe {
            memory.restore_owned_range(0, 2).unwrap();
            assert_eq!(memory.verified_private_range(range), Ok(host + PAGE_SIZE));
            assert!(memory.freeze_exec_pages(&pages).unwrap());
            assert!(memory.verified_private_range(range).is_err());
            memory.cancel_exec_pages(&pages).unwrap();
            assert_eq!(memory.verified_private_range(range), Ok(host + PAGE_SIZE));
            assert!(memory.freeze_exec_pages(&pages).unwrap());
            memory.publish_exec_pages(&pages).unwrap();
            assert!(memory.verified_private_range(range).is_err());
        }
    }

    #[test]
    fn mediated_output_requires_private_writable_pages_until_the_last_byte() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        let mut memory_dirs = super::super::TestDirectories::new();
        memory_dirs.link(&mut memory);
        memory.code = Some(EffectGuestRange::new(0, PAGE_SIZE).unwrap());
        let page = 2 * PAGE_SIZE;
        let excluded = crate::memory::CodeRanges::default();

        unsafe {
            memory.restore_owned_range(0, 4).unwrap();
            assert_eq!(memory.output_address(page - 16, 17, &excluded), Some(host + page - 16));
            assert!(memory.freeze_exec_pages(&[page]).unwrap());
            assert_eq!(memory.output_address(page - 16, 16, &excluded), Some(host + page - 16));
            assert_eq!(memory.output_address(page - 16, 17, &excluded), None);
            assert_eq!(memory.output_address(page, 1, &excluded), None);

            memory.cancel_exec_pages(&[page]).unwrap();
            assert_eq!(memory.output_address(page, 1, &excluded), Some(host + page));
            assert!(memory.freeze_exec_pages(&[page]).unwrap());
            memory.publish_exec_pages(&[page]).unwrap();
            assert_eq!(memory.output_address(page, 1, &excluded), None);

            memory.map_shared_page(PAGE_SIZE, 0x8000_0000, true).unwrap();
            assert_eq!(memory.output_address(PAGE_SIZE, 1, &excluded), None);
        }
    }

    #[test]
    fn boot_pages_require_a_clean_frozen_batch() {
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        memory.code = Some(EffectGuestRange::new(0, PAGE_SIZE).unwrap());
        let pages = [PAGE_SIZE, PAGE_SIZE * 2];
        let mut directories = super::super::TestDirectories::new();
        directories.link(&mut memory);

        // 末尾が別名・重複・固定コードの場合、先頭の権限も変更しない。
        unsafe {
            memory.restore_owned_range(0, 3).unwrap();
            leaves.0[2] ^= PAGE_SIZE;
            assert_eq!(memory.freeze_exec_pages(&pages), Ok(false));
            leaves.0[2] ^= PAGE_SIZE;
            assert_eq!(memory.freeze_exec_pages(&[PAGE_SIZE, PAGE_SIZE]), Ok(false));
            assert_eq!(memory.freeze_exec_pages(&[PAGE_SIZE, 0]), Ok(false));
            assert_eq!(leaves.0[1], (host + PAGE_SIZE) | WRITABLE);

            assert!(memory.freeze_exec_pages(&pages).unwrap());
            directories.0[1][0] ^= PAGE_SIZE;
            assert!(memory.publish_exec_pages(&pages).is_err());
            assert!(memory.cancel_exec_pages(&pages).is_err());
            assert_eq!(leaves.0[1], (host + PAGE_SIZE) | NPT_PRESENT_USER_NO_EXECUTE);
            directories.0[1][0] ^= PAGE_SIZE;
            assert_eq!(directories.0[1][0], memory.level2 | NPT_PRESENT_WRITE_USER);
            leaves.0[2] |= DIRTY;
            assert!(memory.publish_exec_pages(&pages).is_err());
            assert_eq!(leaves.0[1], (host + PAGE_SIZE) | NPT_PRESENT_USER_NO_EXECUTE);
            assert!(memory.cancel_exec_pages(&pages).is_err());
            leaves.0[2] &= !DIRTY;
            memory.cancel_exec_pages(&pages).unwrap();
            assert_eq!(leaves.0[1], (host + PAGE_SIZE) | WRITABLE);
            assert_eq!(leaves.0[2], (host + 2 * PAGE_SIZE) | WRITABLE);
            assert!(memory.freeze_exec_pages(&pages).unwrap());
            memory.publish_exec_pages(&pages).unwrap();
            assert!(memory.cancel_exec_pages(&pages).is_err());
            assert_eq!(leaves.0[2], (host + PAGE_SIZE * 2) | EXECUTABLE);
            assert_eq!(memory.freeze_exec_pages(&pages), Ok(false));
        }
    }

    #[test]
    fn linux_targets_remain_frozen_until_boot_review() {
        let mut directories = super::super::TestDirectories::new();
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        memory.linux_code.insert(0, 2 * PAGE_SIZE).unwrap();
        directories.link(&mut memory);

        // 起動前の VM と表を試験が占有する。候補の予約でも元ページは実行できない。
        unsafe {
            memory.restore_owned_range(0, ENTRY_COUNT as u32).unwrap();
            let _stage = CodeStaging::install(&mut memory, 16 * PAGE_SIZE, 0).unwrap();
            let first = CodeTarget::install(&memory, 0, 0).unwrap();
            let _second = first.next_in_table(&memory, PAGE_SIZE).unwrap();
            assert_eq!(leaves.0[0], host | NPT_PRESENT_USER_NO_EXECUTE);
            assert_eq!(leaves.0[1], host + PAGE_SIZE | NPT_PRESENT_USER_NO_EXECUTE);
            memory.publish_linux_code().unwrap();
            assert_eq!(leaves.0[0], host | EXECUTABLE);
            assert_eq!(leaves.0[1], host + PAGE_SIZE | EXECUTABLE);
        }
    }

    #[test]
    fn fixed_code_keeps_candidates_private_after_publication() {
        let mut directories = super::super::TestDirectories::new();
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let start = 16 * PAGE_SIZE;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        memory.code = Some(EffectGuestRange::new(0, 2 * PAGE_SIZE).unwrap());
        directories.link(&mut memory);

        // 先頭2ページは読取り・実行専用、残りは書込み可・実行不可。
        unsafe {
            memory.restore_owned_range(0, ENTRY_COUNT as u32).unwrap();
            assert!(CodeStaging::install(&mut memory, 0, 0).is_err());
            assert!(memory.staging.is_none());
            let mut stage = CodeStaging::install(&mut memory, start, 0).unwrap();
            assert!(CodeStaging::install(&mut memory, 64 * PAGE_SIZE, 0).is_err());
            assert!(CodeTarget::install(&memory, start, 0).is_err());
            let first = CodeTarget::install(&memory, 0, 0).unwrap();
            assert!(first.next_in_table(&memory, 2 * PAGE_SIZE).is_err());
            let second = first.next_in_table(&memory, PAGE_SIZE).unwrap();

            stage.freeze().unwrap();
            let targets = [first, second];
            let published = CodeTarget::publish_batch(&targets, stage).unwrap();
            let other = start - PAGE_SIZE;
            memory.map_shared_page(other, 0x8000_0000, true).unwrap();
            let before = leaves.0;

            assert!(memory.restore_owned_page(0).is_err());
            assert!(memory.restore_owned_range(other, 2).is_err());
            assert!(memory.map_shared_page(other, host + start, true).is_err());
            assert!(memory.map_shared_page(start, 0x8000_0000, false).is_err());
            assert!(memory.map_device_page(other, host + start).is_err());
            assert!(memory.map_device_page(start, 0x8000_0000).is_err());
            assert!(memory.output_address(other, PAGE_SIZE + 1, &Default::default()).is_none());
            assert_eq!(leaves.0, before);
            memory.restore_owned_page(other).unwrap();
            assert_eq!(directories.0[2][0], memory.level1 | NPT_PRESENT_WRITE_USER);
            published.verify(&targets).unwrap();
        }
    }

    #[test]
    fn code_changes_require_the_original_upper_tables() {
        let mut directories = super::super::TestDirectories::new();
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        directories.link(&mut memory);

        // 表の上位だけを変更する。元ページと全候補のリーフはそのままにする。
        unsafe {
            memory.restore_owned_range(0, ENTRY_COUNT as u32).unwrap();
            let targets = [CodeTarget::install(&memory, 0, 0).unwrap()];
            let mut stage = CodeStaging::install(&mut memory, PAGE_SIZE, 0).unwrap();
            let root = &raw mut directories.0[0][0];
            let link = read_volatile(root);
            write_volatile(root, link ^ PAGE_SIZE);
            assert!(stage.freeze().is_err());
            assert_eq!(leaves.0[1], (host + PAGE_SIZE) | WRITABLE);
            write_volatile(root, link | ACCESSED);
            stage.freeze().unwrap();

            let next = &raw mut directories.0[1][0];
            let parent = read_volatile(next);
            write_volatile(next, parent ^ 2);
            assert!(stage.verify_frozen().is_err());
            assert!(stage.reopen().is_err());
            assert!(CodeTarget::verify_originals(&targets).is_err());
            assert_eq!(leaves.0[1], (host + PAGE_SIZE) | NPT_PRESENT_USER_NO_EXECUTE);
            write_volatile(next, parent | ACCESSED);

            let published = CodeTarget::publish_batch(&targets, stage).unwrap();
            write_volatile(root, link ^ 2);
            assert!(published.verify(&targets).is_err());
            write_volatile(root, link);
            published.verify(&targets).unwrap();
        }
    }

    #[test]
    fn code_targets_cannot_cross_address_spaces() {
        let mut first = super::super::TestDirectories::new();
        let mut second = super::super::TestDirectories::new();
        let mut left = Page([0; ENTRY_COUNT]);
        let mut right = Page([0; ENTRY_COUNT]);
        let mut source = NestedPageTable::test_new(
            BackendKind::AmdSvm, left.0.as_mut_ptr() as u64, 0x2000_0000, ENTRY_COUNT,
        );
        let mut target = NestedPageTable::test_new(
            BackendKind::AmdSvm, right.0.as_mut_ptr() as u64, 0x4000_0000, ENTRY_COUNT,
        );
        first.link(&mut source);
        second.link(&mut target);

        // 各 VM の検査は単独では成立するが、一括公開は許可しない。
        unsafe {
            source.restore_owned_range(0, ENTRY_COUNT as u32).unwrap();
            target.restore_owned_range(0, ENTRY_COUNT as u32).unwrap();
            let mut stage = CodeStaging::install(&mut source, PAGE_SIZE, 0).unwrap();
            stage.freeze().unwrap();
            let targets = [CodeTarget::install(&target, 0, 0).unwrap()];
            let local = [CodeTarget::install(&source, 0, 0).unwrap()];
            assert!(stage.verify_pending(&source, &local).is_ok());
            assert!(stage.verify_pending(&target, &local).is_err());
            assert!(stage.verify_pending(&source, &targets).is_err());
            assert!(stage.verify_pending(&source, &[]).is_err());
            assert!(CodeTarget::publish_batch(&targets, stage).is_err());
            assert_eq!(right.0[0], target.guest_base | EXECUTABLE);
        }
    }

    #[test]
    fn final_target_failure_preserves_the_entire_batch() {
        extern crate std;
        let mut directories = super::super::TestDirectories::new();
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        directories.link(&mut memory);
        for (index, leaf) in leaves.0.iter_mut().enumerate() {
            *leaf = (host + index as u64 * PAGE_SIZE) | NPT_PRESENT_WRITE_USER;
        }

        // 最大件数の末尾だけを変更する。先頭から順に確定するとここで検出される。
        let mut targets = std::vec::Vec::new();
        unsafe {
            targets.push(CodeTarget::install(&memory, 0, 0).unwrap());
            for i in 1..CodeStaging::CAPACITY {
                targets.push(targets[i - 1].next_in_table(&memory, i as u64 * PAGE_SIZE).unwrap());
            }
            let mut stage = CodeStaging::install(&mut memory, 64 * PAGE_SIZE, 0).unwrap();
            stage.freeze().unwrap();
            leaves.0[CodeStaging::CAPACITY - 1] |= DIRTY;
            let before = leaves.0;
            assert!(CodeTarget::publish_batch(&targets, stage).is_err());
            assert_eq!(leaves.0, before);
            assert_eq!(directories.0[2][0], memory.level1 | NPT_PRESENT_WRITE_USER);
        }
    }

    #[test]
    fn extended_list_counts_the_length_word_and_all_rule_pages() {
        let capacity = |size| CodeStaging::list_capacity(size, false);
        let max = (CodeStaging::LIST_PAGES - 1) * 4096 - 8;
        assert_eq!(CodeStaging::list_capacity(max, true).unwrap(), 447);
        assert!(CodeStaging::list_capacity(max + 1, true).is_err());
        assert!(capacity(usize::MAX).is_err());
        assert!(capacity(19).is_err());
        assert_eq!(capacity(4096 - 8).unwrap(), 447);
        assert_eq!(capacity(4096 - 7).unwrap(), 446);
        assert_eq!(capacity(31 * 4096 - 8).unwrap(), 417);
        assert_eq!(capacity(31 * 4096 - 7).unwrap(), 416);
        assert!(capacity(CodeStaging::LIST_SIZE as usize).is_err());
    }

    #[test]
    fn extended_publication_checks_each_mapping_before_first_write() {
        check_extended_publication::<417>(false);
        check_extended_publication::<447>(true);
    }

    fn check_extended_publication<const COUNT: usize>(saved: bool) {
        // 元ページと凍結した転送領域のどこに書き込みの痕跡があっても公開しない。
        for index in 0..COUNT {
            check_publication::<COUNT>(saved, Some((0, index)));
        }
        for index in 0..448 {
            check_publication::<COUNT>(saved, Some((1, index)));
        }
        check_publication::<COUNT>(saved, None);
    }

    fn check_publication<const COUNT: usize>(saved: bool, dirty: Option<(usize, usize)>) {
        extern crate std;
        let mut links = super::super::TestDirectories::new();
        let mut leaves = [Page([0; ENTRY_COUNT]), Page([0; ENTRY_COUNT])];
        let host = 0x4000_0000;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves[0].0.as_mut_ptr() as u64, host, ENTRY_COUNT * 2,
        );
        links.link(&mut memory);
        for (i, leaf) in leaves.iter_mut().flat_map(|p| p.0.iter_mut()).enumerate() {
            *leaf = (host + i as u64 * PAGE_SIZE) | NPT_PRESENT_WRITE_USER;
        }

        // 境界まで規則を詰め、最後の候補が機器窓に入らないことも調べる。
        let mut targets = std::vec::Vec::new();
        unsafe {
            targets.push(CodeTarget::install(&memory, 0, 0).unwrap());
            for i in 1..COUNT {
                targets.push(targets[i - 1].next_in_table(&memory, i as u64 * PAGE_SIZE).unwrap());
            }
            let mut stage = CodeStaging::install_list(
                &mut memory, LARGE_PAGE_SIZE, 0, 31 * 4096 - 8, saved,
            ).unwrap();
            assert!(stage.candidate(0).is_err());
            stage.freeze().unwrap();
            assert_eq!(stage.candidate(1).unwrap(), host + LARGE_PAGE_SIZE + (if saved { 2 } else { 32 }) * PAGE_SIZE);
            assert!(stage.candidate(COUNT).is_err());

            let last = stage.candidate(COUNT - 1).unwrap();
            assert_eq!(last + PAGE_SIZE, host + LARGE_PAGE_SIZE + CodeStaging::LIST_SIZE);
            if let Some((table, index)) = dirty {
                leaves[table].0[index] |= DIRTY;
                let before = [leaves[0].0, leaves[1].0];
                assert!(stage.verify_pending(&memory, &targets).is_err());
                assert!(CodeTarget::publish_batch(&targets, stage).is_err());
                assert_eq!(leaves[0].0, before[0]);
                assert_eq!(leaves[1].0, before[1]);
                return;
            }

            stage.verify_pending(&memory, &targets).unwrap();
            CodeTarget::publish_batch(&targets, stage).unwrap().verify(&targets).unwrap();
            assert_eq!(leaves[0].0[COUNT - 1], last | EXECUTABLE);
            assert_eq!(leaves[1].0[447], last | NPT_PRESENT_USER_NO_EXECUTE);
        }
    }

    #[test]
    fn publication_requires_a_frozen_candidate_and_preserves_nx_alias() {
        let host = 0x4000_0000;
        for invalid in [false, true] {
            let mut directories = super::super::TestDirectories::new();
            let mut leaves = Page([0; ENTRY_COUNT]);
            let mut memory = NestedPageTable::test_new(
                BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
            );
            directories.link(&mut memory);
            for (index, leaf) in leaves.0.iter_mut().enumerate() {
                *leaf = (host + index as u64 * PAGE_SIZE) | NPT_PRESENT_WRITE_USER;
            }

            // 模擬表の先頭が元ページ、後続32ページが Linux の候補領域。
            unsafe {
                let target = CodeTarget::install(&memory, 0, 0).unwrap();
                let mut stage = CodeStaging::install(&mut memory, PAGE_SIZE, 0).unwrap();
                assert!(stage.verify_frozen().is_err());
                stage.freeze().unwrap();
                if invalid {
                    leaves.0[1] |= DIRTY;
                }
                let targets = [target];
                let result = CodeTarget::publish_batch(&targets, stage);
                assert_eq!(result.is_err(), invalid);
                let expected = if invalid { host } else { host + PAGE_SIZE };
                assert_eq!(leaves.0[0], expected | EXECUTABLE);
                assert_eq!(leaves.0[1] & !DIRTY, (host + PAGE_SIZE) | NPT_PRESENT_USER_NO_EXECUTE);
                assert_eq!(directories.0[2][0], memory.level1 | NPT_PRESENT_WRITE_USER);
                if let Ok(published) = result {
                    leaves.0[0] |= ACCESSED;
                    published.verify(&targets).unwrap();
                    leaves.0[1] |= 2;
                    assert!(published.verify(&targets).is_err());
                    leaves.0[1] &= !2;
                    write_volatile(leaves.0.as_mut_ptr(), leaves.0[0] | 2);
                    assert!(published.verify(&targets).is_err());
                }
            }
        }
    }

    #[test]
    fn staging_freezes_only_owned_pages_and_refuses_dirty_reopen() {
        let mut root = Page([0; ENTRY_COUNT]);
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, root.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        let mut directories = super::super::TestDirectories::new();
        directories.link(&mut memory);
        memory.level1_pages = 0;
        memory.level1 = 0;
        directories.0[2][0] = host | NPT_PRESENT_WRITE_USER | NESTED_LARGE_PAGE;
        let spare = leaves.0.as_mut_ptr() as u64;
        let start = 16 * PAGE_SIZE;

        // ローカルの模擬 NPT だけを操作する。
        unsafe {
            assert!(CodeStaging::install(&mut memory, start, 0).is_err());
            let mut stage = CodeStaging::install(&mut memory, start, spare).unwrap();
            assert_eq!(directories.0[2][0], spare | NPT_PRESENT_WRITE_USER);
            assert_eq!(leaves.0[15], (host + start - PAGE_SIZE) | NPT_PRESENT_WRITE_USER);
            assert_eq!(leaves.0[48], (host + start + CodeStaging::SIZE) | NPT_PRESENT_WRITE_USER);
            leaves.0[47] ^= PAGE_SIZE;
            assert!(stage.freeze().is_err());
            assert_eq!(leaves.0[16], (host + start) | WRITABLE);
            leaves.0[47] ^= PAGE_SIZE;
            leaves.0[16] |= ACCESSED | DIRTY;
            stage.freeze().unwrap();
            assert_eq!(leaves.0[16], (host + start) | NPT_PRESENT_USER_NO_EXECUTE);
            assert!(stage.freeze().is_err());
            leaves.0[47] |= DIRTY;
            assert!(stage.reopen().is_err());
            assert_eq!(leaves.0[16], (host + start) | NPT_PRESENT_USER_NO_EXECUTE);
            leaves.0[47] &= !DIRTY;
            stage.reopen().unwrap();
            assert_eq!(leaves.0[16], (host + start) | WRITABLE);
        }
    }
}
