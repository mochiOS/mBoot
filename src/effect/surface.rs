//! 起動画面の転送範囲。表示中に到着した更新は次回分として保持する。

pub const WIDTH: u32 = 1024;
pub const HEIGHT: u32 = 768;
pub const BYTES: u64 = WIDTH as u64 * HEIGHT as u64 * 4;

pub struct Patch {
    pub offset: usize,
    pub row_bytes: usize,
    pub bytes: usize,
    first: u32,
    end: u32,
}

impl Patch {
    pub fn new(position: u64, size: u64) -> Option<Self> {
        let (x, y) = (position as u32, (position >> 32) as u32);
        let (width, height) = (size as u32, (size >> 32) as u32);
        let end = y.checked_add(height)?;
        if width == 0 || height == 0 || x.checked_add(width)? > WIDTH || end > HEIGHT {
            return None;
        }
        let bytes = width as usize * height as usize * 4;
        if bytes > mnu_abi::hypervisor::FIRMWARE_FRAMEBUFFER_MAX_TRANSFER {
            return None;
        }
        Some(Self {
            offset: (y * WIDTH + x) as usize * 4,
            row_bytes: width as usize * 4,
            bytes,
            first: y,
            end,
        })
    }
}

#[derive(Default)]
pub struct Damage {
    pending: Option<(u32, u32)>,
    sending: Option<u64>,
}

impl Damage {
    pub fn record(&mut self, patch: Patch) {
        let (first, end) = self.pending.unwrap_or((patch.first, patch.end));
        self.pending = Some((first.min(patch.first), end.max(patch.end)));
    }

    pub fn begin(&mut self) -> Option<u64> {
        if self.sending.is_some() {
            return None;
        }
        let Some((first, end)) = self.pending.take() else {
            return Some(0);
        };
        self.sending = Some((u64::from(first) << 32) | u64::from(end));
        self.sending
    }

    pub fn finish(&mut self, rows: u64) -> Option<u64> {
        if self.sending != Some(rows) {
            return None;
        }
        self.sending = None;
        Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(low: u32, high: u32) -> u64 {
        u64::from(low) | (u64::from(high) << 32)
    }

    #[test]
    fn rejects_empty_overflow_and_oversized_writes() {
        for (position, size) in [
            (0, pair(1, 0)), (0, pair(0, 1)), (u64::MAX, pair(2, 2)),
            (pair(WIDTH, 0), pair(1, 1)), (pair(0, HEIGHT), pair(1, 1)),
            (0, pair(WIDTH, HEIGHT)),
        ] {
            assert!(Patch::new(position, size).is_none());
        }
        let last = Patch::new(pair(WIDTH - 1, HEIGHT - 1), pair(1, 1)).unwrap();
        assert_eq!(last.offset + last.bytes, BYTES as usize);
    }

    #[test]
    fn in_flight_updates_survive_acknowledgement() {
        let mut damage = Damage::default();
        assert_eq!(damage.begin(), Some(0));
        damage.record(Patch::new(pair(3, 7), pair(5, 4)).unwrap());
        damage.record(Patch::new(pair(0, 5), pair(1, 1)).unwrap());
        assert_eq!(damage.begin(), Some(pair(11, 5)));
        damage.record(Patch::new(0, pair(1, 1)).unwrap());
        assert_eq!(damage.finish(1), None);
        assert_eq!(damage.begin(), None);
        assert_eq!(damage.finish(pair(11, 5)), Some(0));
        assert_eq!(damage.finish(pair(11, 5)), None);
        assert_eq!(damage.begin(), Some(1));
    }
}
