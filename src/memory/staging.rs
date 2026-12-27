//! 書き換え候補専用の領域。実行中の元ページとは別に保持し、実行権限は付けない。

use super::{
    BackendKind, ENTRY_COUNT, EffectGuestRange, Error, LARGE_PAGE_SIZE, NESTED_LARGE_PAGE,
    NPT_PRESENT_USER_NO_EXECUTE, NPT_PRESENT_WRITE_USER, NestedPageTable, PAGE_SIZE,
};
use core::ptr::{read_volatile, write_volatile};

const EXECUTABLE: u64 = NPT_PRESENT_WRITE_USER & !2;
const WRITABLE: u64 = NPT_PRESENT_USER_NO_EXECUTE | 2;
const ACCESSED: u64 = 1 << 5;
const DIRTY: u64 = 1 << 6;

pub struct CodeStaging {
    parent: u64,
    table: u64,
    first: usize,
    host: u64,
    frozen: bool,
}

impl NestedPageTable {
    /// # Safety
    /// 対象は起動主体が占有する通常 RAM に限る。全 vCPU と DMA を停止して呼ぶ。
    /// 凍結後は変換を失効させ、再開前に全ページを再確認する。
    /// 不適切な申請は変更前に拒否し、書換え中の異常とは区別する。
    pub unsafe fn freeze_exec_pages(&self, pages: &[u64]) -> Result<bool, Error> {
        if unsafe { self.check_exec_pages(pages) }.is_err() {
            return Ok(false);
        }
        unsafe { self.set_exec_leaves(pages, NPT_PRESENT_USER_NO_EXECUTE)? };
        Ok(true)
    }

    unsafe fn check_exec_pages(&self, pages: &[u64]) -> Result<(), Error> {
        if self.backend != BackendKind::AmdSvm || self.code.is_none() || pages.is_empty() || pages.len() > crate::effect::MAX_EXEC_PAGES {
            return Err(Error::InvalidState);
        }
        for (index, &page) in pages.iter().enumerate() {
            if pages[..index].contains(&page) {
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
        unsafe { self.set_exec_leaves(pages, EXECUTABLE) }
    }

    /// # Safety
    /// 未公開の申請を拒否した場合に、停止中の私有ページだけを書込み可能・実行不可へ戻す。
    /// 再開前に変換を失効させる。
    pub unsafe fn cancel_exec_pages(&self, pages: &[u64]) -> Result<(), Error> {
        for &page in pages {
            unsafe { self.frozen_exec_page(page)? };
        }
        unsafe { self.set_exec_leaves(pages, WRITABLE) }
    }

    /// # Safety
    /// 凍結から検査終了まで専有を維持し、ほかの書込み経路を与えないこと。
    pub unsafe fn frozen_exec_page(&self, page: u64) -> Result<u64, Error> {
        let host = self.owned_page_host_address(page).ok_or(Error::InvalidPage)?;
        self.check_shared_range(page, host, PAGE_SIZE)?;
        self.verify_ram_links(EffectGuestRange::new(page, PAGE_SIZE)?)?;
        let (table, index) = self.page_entry(page)?;
        let value = unsafe { read_volatile((table as *const u64).add(index)) };
        if self.backend != BackendKind::AmdSvm || self.code.is_none()
            || value & !ACCESSED != host | NPT_PRESENT_USER_NO_EXECUTE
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

    // 2枚目は Linux に渡す変更規則のために空ける。
    pub fn offset(index: usize) -> u64 {
        (index + usize::from(index != 0)) as u64 * PAGE_SIZE
    }

    /// # Safety
    /// 初回起動前の専用 NPT に限る。大ページを使う場合は未使用の表を1枚渡す。
    /// 対象は通常 RAM・共有窓・DMA から除外し、ほかの経路で再割り当てしない。
    pub unsafe fn install(
        memory: &mut NestedPageTable,
        start: u64,
        spare: u64,
    ) -> Result<Self, Error> {
        let range = EffectGuestRange::new(start, Self::SIZE)?;
        let slot = start / LARGE_PAGE_SIZE;
        if memory.staging.is_some() || memory.backend != BackendKind::AmdSvm || range.end > memory.guest_memory_size()
            || slot != (range.end - 1) / LARGE_PAGE_SIZE
        {
            return Err(Error::InvalidPage);
        }

        let host = memory.guest_base.checked_add(start).ok_or(Error::InvalidPage)?;
        memory.check_shared_range(start, host, Self::SIZE)?;
        let parent = memory.level2 + slot * 8;
        let first = ((start % LARGE_PAGE_SIZE) / PAGE_SIZE) as usize;
        let table = if memory.level1_pages == 0 {
            unsafe { split_large(memory, slot, parent, spare)? }
        } else {
            memory.level1 + slot * PAGE_SIZE
        };

        let mut window = Self { parent, table, first, host, frozen: false };
        // 固定コードを持つ VM では候補の全ページが既に書込み可・実行不可であること。
        let expected = if memory.code.is_some() { WRITABLE } else { NPT_PRESENT_WRITE_USER };
        unsafe { window.replace(expected, WRITABLE, 0)? };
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
        unsafe { self.replace(WRITABLE, NPT_PRESENT_USER_NO_EXECUTE, ACCESSED | DIRTY)? };
        self.frozen = true;
        Ok(())
    }

    /// # Safety
    /// 候補を参照する全操作の終了後に限る。復帰前に変換キャッシュを無効化する。
    pub unsafe fn reopen(&mut self) -> Result<(), Error> {
        if !self.frozen {
            return Err(Error::InvalidState);
        }
        unsafe { self.replace(NPT_PRESENT_USER_NO_EXECUTE, WRITABLE, ACCESSED)? };
        self.frozen = false;
        Ok(())
    }

    unsafe fn replace(&mut self, old: u64, new: u64, allowed: u64) -> Result<(), Error> {
        let link = unsafe { read_volatile(self.parent as *const u64) };
        if link & !ACCESSED != self.table | NPT_PRESENT_WRITE_USER {
            return Err(Error::InvalidState);
        }

        // 後半の不一致で前半だけが切り替わるのを防ぐ。
        unsafe { self.check(old, allowed)? };
        for i in 0..Self::SIZE / PAGE_SIZE {
            let entry = self.table + (self.first as u64 + i) * 8;
            unsafe { write_volatile(entry as *mut u64, (self.host + i * PAGE_SIZE) | new) };
        }
        unsafe { self.check(new, 0) }
    }

    unsafe fn check(&self, flags: u64, allowed: u64) -> Result<(), Error> {
        for i in 0..Self::SIZE / PAGE_SIZE {
            let entry = self.table + (self.first as u64 + i) * 8;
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
    parent: u64,
    table: u64,
    entry: u64,
    original: u64,
}

/// 公開済みの候補には書き込みを再開する操作を提供しない。
pub struct PublishedCode(CodeStaging, usize);

impl PublishedCode {
    /// # Safety
    /// 公開時と同じ NPT と対象一覧を保持し、全 vCPU の停止中に呼ぶ。
    pub unsafe fn verify(&self, targets: &[CodeTarget]) -> Result<(), Error> {
        if targets.len() != self.1 {
            return Err(Error::InvalidState);
        }
        let host = unsafe { self.0.verify_frozen()? };
        for (index, target) in targets.iter().enumerate() {
            let replacement = host + CodeStaging::offset(index);
            unsafe { target.check(replacement | EXECUTABLE)? };
        }
        Ok(())
    }
}

impl CodeTarget {
    /// # Safety
    /// 初回実行前の専用 NPT に限る。対象は通常の割り当てと DMA の双方から除外する。
    pub unsafe fn install(memory: &NestedPageTable, page: u64, spare: u64) -> Result<Self, Error> {
        let original = memory.owned_page_host_address(page).ok_or(Error::InvalidPage)?;
        if memory.backend != BackendKind::AmdSvm {
            return Err(Error::InvalidState);
        }

        let slot = page / LARGE_PAGE_SIZE;
        let parent = memory.level2 + slot * 8;
        let table = if memory.level1_pages == 0 {
            unsafe { split_large(memory, slot, parent, spare)? }
        } else {
            memory.level1 + slot * PAGE_SIZE
        };
        let entry = table + (page % LARGE_PAGE_SIZE) / PAGE_SIZE * 8;
        let target = Self { parent, table, entry, original };
        unsafe { target.prepare(memory, page) }
    }

    /// # Safety
    /// 同じ大ページ内の後続リーフだけを、初回起動前に分割済みの表から取得する。
    pub unsafe fn next_in_table(&self, memory: &NestedPageTable, page: u64) -> Result<Self, Error> {
        let original = memory.owned_page_host_address(page).ok_or(Error::InvalidPage)?;
        let parent = memory.level2 + page / LARGE_PAGE_SIZE * 8;
        if self.parent != parent || original <= self.original {
            return Err(Error::InvalidPage);
        }
        let entry = self.table + (page % LARGE_PAGE_SIZE) / PAGE_SIZE * 8;
        let target = Self { parent, table: self.table, entry, original };
        unsafe { target.prepare(memory, page) }
    }

    unsafe fn prepare(self, memory: &NestedPageTable, page: u64) -> Result<Self, Error> {
        // 固定コードの VM では、既存の実行ページだけを対象にする。
        match memory.code {
            Some(code) if !(code.start..code.end).contains(&page) => return Err(Error::InvalidPage),
            Some(_) => {}
            None => unsafe {
                self.check(self.original | NPT_PRESENT_WRITE_USER)?;
                write_volatile(self.entry as *mut u64, self.original | EXECUTABLE);
            },
        }
        unsafe { self.check(self.original | EXECUTABLE)? };
        Ok(self)
    }

    pub fn guest_page(&self, memory: &NestedPageTable) -> u64 {
        self.original - memory.guest_base
    }

    unsafe fn check(&self, expected: u64) -> Result<(), Error> {
        let parent = unsafe { read_volatile(self.parent as *const u64) };
        let value = unsafe { read_volatile(self.entry as *const u64) };
        if parent & !ACCESSED != self.table | NPT_PRESENT_WRITE_USER || value & !ACCESSED != expected {
            return Err(Error::InvalidState);
        }
        Ok(())
    }

    /// # Safety
    /// mBoot が同一 VM の全書き手停止と変換失効を確認し、IPM がこの候補を許可済み。
    /// 失敗時を含めて復帰前には再度変換を失効させる。候補を再利用してはならない。
    pub unsafe fn publish_batch(targets: &[Self], stage: CodeStaging) -> Result<PublishedCode, Error> {
        unsafe { stage.verify_frozen()? };
        if targets.is_empty() || targets.len() > CodeStaging::CAPACITY {
            return Err(Error::InvalidState);
        }
        unsafe { Self::verify_originals(targets)? };

        // 全 vCPU を止めたまま、全件照合後に一括で更新する。読戻し失敗時は再開しない。
        for (index, target) in targets.iter().enumerate() {
            let replacement = stage.host + CodeStaging::offset(index);
            unsafe { write_volatile(target.entry as *mut u64, replacement | EXECUTABLE) };
        }
        let published = PublishedCode(stage, targets.len());
        unsafe { published.verify(targets)? };
        Ok(published)
    }

    /// # Safety
    /// 対象 VM の NPT を保持し、全 vCPU を停止していること。
    pub unsafe fn verify_originals(targets: &[Self]) -> Result<(), Error> {
        let mut previous = 0;
        for target in targets {
            if previous >= target.original {
                return Err(Error::InvalidPage);
            }
            unsafe { target.check(target.original | EXECUTABLE)? };
            previous = target.original;
        }
        Ok(())
    }

}

impl CodeStaging {
    /// # Safety
    /// 候補領域の表を保持したまま、全 vCPU の停止中に呼ぶ。
    pub unsafe fn verify_frozen(&self) -> Result<u64, Error> {
        let link = unsafe { read_volatile(self.parent as *const u64) };
        if !self.frozen || link & !ACCESSED != self.table | NPT_PRESENT_WRITE_USER {
            return Err(Error::InvalidState);
        }
        unsafe { self.check(NPT_PRESENT_USER_NO_EXECUTE, ACCESSED)? };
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
    fn fixed_code_keeps_candidates_private_after_publication() {
        let mut directory = Page([0; ENTRY_COUNT]);
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let start = 16 * PAGE_SIZE;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        memory.code = Some(EffectGuestRange::new(0, 2 * PAGE_SIZE).unwrap());
        memory.level2 = directory.0.as_mut_ptr() as u64;
        directory.0[0] = memory.level1 | NPT_PRESENT_WRITE_USER;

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
            assert_eq!(directory.0[0], memory.level1 | NPT_PRESENT_WRITE_USER);
            published.verify(&targets).unwrap();
        }
    }

    #[test]
    fn final_target_failure_preserves_the_entire_batch() {
        extern crate std;
        let mut directory = Page([0; ENTRY_COUNT]);
        let mut leaves = Page([0; ENTRY_COUNT]);
        let host = 0x4000_0000;
        let mut memory = NestedPageTable::test_new(
            BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
        );
        memory.level2 = directory.0.as_mut_ptr() as u64;
        directory.0[0] = memory.level1 | NPT_PRESENT_WRITE_USER;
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
            assert_eq!(directory.0[0], memory.level1 | NPT_PRESENT_WRITE_USER);
        }
    }

    #[test]
    fn publication_requires_a_frozen_candidate_and_preserves_nx_alias() {
        let host = 0x4000_0000;
        for invalid in [false, true] {
            let mut directory = Page([0; ENTRY_COUNT]);
            let mut leaves = Page([0; ENTRY_COUNT]);
            let mut memory = NestedPageTable::test_new(
                BackendKind::AmdSvm, leaves.0.as_mut_ptr() as u64, host, ENTRY_COUNT,
            );
            memory.level2 = directory.0.as_mut_ptr() as u64;
            directory.0[0] = memory.level1 | NPT_PRESENT_WRITE_USER;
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
                assert_eq!(directory.0[0], memory.level1 | NPT_PRESENT_WRITE_USER);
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
        memory.level1_pages = 0;
        memory.level1 = 0;
        root.0[0] = host | NPT_PRESENT_WRITE_USER | NESTED_LARGE_PAGE;
        let spare = leaves.0.as_mut_ptr() as u64;
        let start = 16 * PAGE_SIZE;

        // ローカルの模擬 NPT だけを操作する。
        unsafe {
            assert!(CodeStaging::install(&mut memory, start, 0).is_err());
            let mut stage = CodeStaging::install(&mut memory, start, spare).unwrap();
            assert_eq!(root.0[0], spare | NPT_PRESENT_WRITE_USER);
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
