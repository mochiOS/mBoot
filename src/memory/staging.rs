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
        memory: &NestedPageTable,
        start: u64,
        spare: u64,
    ) -> Result<Self, Error> {
        let range = EffectGuestRange::new(start, Self::SIZE)?;
        let slot = start / LARGE_PAGE_SIZE;
        if memory.backend != BackendKind::AmdSvm || range.end > memory.guest_memory_size()
            || slot != (range.end - 1) / LARGE_PAGE_SIZE
        {
            return Err(Error::InvalidPage);
        }

        let parent = memory.level2 + slot * 8;
        let host = memory.guest_base + start;
        let first = ((start % LARGE_PAGE_SIZE) / PAGE_SIZE) as usize;
        let table = if memory.level1_pages == 0 {
            unsafe { split_large(memory, slot, parent, spare)? }
        } else {
            memory.level1 + slot * PAGE_SIZE
        };

        let mut window = Self { parent, table, first, host, frozen: false };
        unsafe { window.replace(NPT_PRESENT_WRITE_USER, WRITABLE, 0)? };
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
        unsafe {
            target.check(original | NPT_PRESENT_WRITE_USER)?;
            write_volatile(entry as *mut u64, original | EXECUTABLE);
            target.check(original | EXECUTABLE)?;
        }
        Ok(target)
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
        unsafe {
            target.check(original | NPT_PRESENT_WRITE_USER)?;
            write_volatile(entry as *mut u64, original | EXECUTABLE);
            target.check(original | EXECUTABLE)?;
        }
        Ok(target)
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
            let mut stage = CodeStaging::install(&memory, 64 * PAGE_SIZE, 0).unwrap();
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
                let mut stage = CodeStaging::install(&memory, PAGE_SIZE, 0).unwrap();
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
            assert!(CodeStaging::install(&memory, start, 0).is_err());
            let mut stage = CodeStaging::install(&memory, start, spare).unwrap();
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
