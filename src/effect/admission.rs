//! 初期プロセスの実行照合。失効後は応答だけを完了し、実行許可は発行しない。

pub const MAX_EXEC_PAGES: usize = 2048;
const PER_LIST: usize = 4096 / size_of::<u64>();

/// 凍結した一覧ごとの照合番号。拒否後に同じスロットを再申請しても番号を再利用しない。
#[derive(Clone, Copy)]
pub struct ExecReview {
    epoch: core::num::NonZeroU64,
    serial: u64,
}

impl ExecReview {
    pub const HEADER: usize = 32;

    pub fn new(epoch: core::num::NonZeroU64) -> Self {
        Self { epoch, serial: 0 }
    }

    pub fn next_request(self) -> Option<Self> {
        Some(Self { serial: self.serial.checked_add(1)?, ..self })
    }

    pub fn matches(self, epoch: u64, serial: u64) -> bool {
        self.serial != 0 && self.epoch.get() == epoch && self.serial == serial
    }

    pub fn header(self, total: usize, cursor: usize) -> [u8; Self::HEADER] {
        let mut header = [0; Self::HEADER];
        header[..8].copy_from_slice(&(total as u64).to_le_bytes());
        header[8..16].copy_from_slice(&(cursor as u64).to_le_bytes());
        header[16..24].copy_from_slice(&self.epoch.get().to_le_bytes());
        header[24..].copy_from_slice(&self.serial.to_le_bytes());
        header
    }
}

/// 小さい実行ファイルは従来どおり 1 枚で渡す。大きい場合は親に一覧ページの GPA を置く。
/// 呼び出し元は全ページの所有者を検査し、申請 VM を停止した状態で読み取る。
pub fn read_exec_list(
    root: u64,
    pages: &mut [u64],
    mut read: impl FnMut(u64, &mut [u64]) -> Option<()>,
) -> Option<()> {
    if pages.is_empty() || pages.len() > MAX_EXEC_PAGES || root & 4095 != 0 {
        return None;
    }

    let mut lists = [0; MAX_EXEC_PAGES / PER_LIST];
    let lists = &mut lists[..pages.len().div_ceil(PER_LIST)];
    if lists.len() == 1 {
        lists[0] = root;
    } else {
        read(root, lists)?;
        for (index, &address) in lists.iter().enumerate() {
            if address & 4095 != 0 || address == root || lists[..index].contains(&address) {
                return None;
            }
        }
    }

    for (&address, chunk) in lists.iter().zip(pages.chunks_mut(PER_LIST)) {
        read(address, chunk)?;
    }
    if pages.iter().any(|page| page & 4095 != 0 || *page == root || lists.contains(page)) {
        return None;
    }
    Some(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecState {
    Idle,
    Checking(usize),
    Revoked(usize),
    Published,
    Cancelled,
}

impl ExecState {
    pub fn revoke(&mut self) -> bool {
        if let Self::Checking(cursor) = *self {
            *self = Self::Revoked(cursor);
        }
        matches!(self, Self::Revoked(_))
    }

    pub fn cursor(self) -> Option<usize> {
        match self {
            Self::Checking(next) | Self::Revoked(next) => Some(next),
            _ => None,
        }
    }

    pub fn advance(&mut self, start: usize, end: usize) -> Option<()> {
        if self.cursor()? != start || end <= start {
            return None;
        }
        *self = match self {
            Self::Checking(_) => Self::Checking(end),
            Self::Revoked(_) => Self::Revoked(end),
            _ => return None,
        };
        Some(())
    }

    pub fn approved(self, count: usize, decision: u64) -> bool {
        count != 0 && decision == 1 && self == Self::Checking(count)
    }
}

#[cfg(test)]
mod tests {
    use super::{read_exec_list, ExecReview, ExecState, MAX_EXEC_PAGES};

    #[test]
    fn executable_reviews_do_not_reuse_a_boot_or_request() {
        let epoch = core::num::NonZeroU64::new(43).unwrap();
        let channel = ExecReview::new(epoch);
        assert!(!channel.matches(43, 0));
        let first = channel.next_request().unwrap();
        let retry = first.next_request().unwrap();
        assert!(first.matches(43, 1));
        assert!(!retry.matches(43, 1));
        assert!(!retry.matches(42, 2));
        assert!(!retry.matches(43 + (1 << 32), 2));
        assert!(retry.matches(43, 2));

        let header = retry.header(51, 50);
        assert_eq!(header[..8], 51u64.to_le_bytes());
        assert_eq!(header[8..16], 50u64.to_le_bytes());
        assert_eq!(header[16..24], 43u64.to_le_bytes());
        assert_eq!(header[24..], 2u64.to_le_bytes());
        let exhausted = ExecReview { epoch, serial: u64::MAX };
        assert!(exhausted.next_request().is_none());
    }

    #[test]
    fn preserves_page_order_at_list_boundaries() {
        let mut pages = [0; MAX_EXEC_PAGES + 1];
        for count in [1, 512, 513, 1024, 1319, MAX_EXEC_PAGES] {
            let mut next = 0x400000;
            read_exec_list(0x1000, &mut pages[..count], |address, chunk| {
                if address == 0x1000 && count > 512 {
                    for (index, item) in chunk.iter_mut().enumerate() {
                        *item = (index as u64 + 2) * 4096;
                    }
                    return Some(());
                }
                for item in chunk {
                    *item = next;
                    next += 4096;
                }
                Some(())
            }).unwrap();
            assert_eq!(pages[count - 1], 0x400000 + (count as u64 - 1) * 4096);
        }
        assert!(read_exec_list(0x1000, &mut pages, |_, _| panic!()).is_none());
    }

    #[test]
    fn rejects_list_aliases_and_unreadable_tail_before_freezing() {
        for tail in [0x1000, 0x2000, 0x3001, 0x4000, 0x5000] {
            let mut pages = [0; 513];
            let result = read_exec_list(0x1000, &mut pages, |address, chunk| {
                match address {
                    0x1000 => chunk.copy_from_slice(&[0x2000, tail]),
                    0x2000 => chunk.fill(0x9000),
                    0x4000 => return None,
                    0x5000 => chunk[0] = 0x2000,
                    _ => panic!(),
                }
                Some(())
            });
            assert_eq!(result, None);
        }
    }

    #[test]
    fn revocation_survives_all_remaining_reads() {
        for cutoff in [0, 50, 100, 150, 200, 228] {
            let mut state = ExecState::Checking(0);
            for cursor in [0, 50, 100, 150, 200, 228] {
                if cursor == cutoff {
                    assert!(state.revoke());
                }
                if cursor < 228 {
                    state.advance(cursor, (cursor + 50).min(228)).unwrap();
                }
            }
            assert_eq!(state, ExecState::Revoked(228));
            assert!(!state.approved(228, 1));
        }
    }

    #[test]
    fn only_a_complete_uninterrupted_review_can_publish() {
        let mut state = ExecState::Checking(0);
        assert!(!state.approved(0, 1));
        assert!(state.advance(1, 50).is_none());
        state.advance(0, 50).unwrap();
        assert!(state.advance(0, 50).is_none());
        assert!(!state.approved(51, 1));
        assert!(!state.approved(50, 0));
        assert!(!state.approved(50, 2));
        assert!(state.approved(50, 1));
    }
}
