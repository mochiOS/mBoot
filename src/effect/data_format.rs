//! ビルド時と起動時で同じ署名対象を切り分ける。署名の照合は起動時に行う。

pub const METADATA_DOMAIN: &[u8] = b"mBoot-Data-Metadata-1\0";
pub const DIRECTORY_DOMAIN: &[u8] = b"mBoot-Data-Metadata-2\0";
pub const METADATA_RECORD: usize = 40;

pub fn split(body: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (payload, length) = if let Some(payload) = body.strip_prefix(METADATA_DOMAIN) {
        (payload, 0)
    } else {
        let payload = body.strip_prefix(DIRECTORY_DOMAIN)?;
        let (data, trailer) = payload.split_at(payload.len().checked_sub(2)?);
        let length = u16::from_le_bytes(trailer.try_into().ok()?) as usize;
        if !(14..=268).contains(&length) {
            return None;
        }
        (data, length)
    };

    // 機器一覧の最大長を確保してから、残りに範囲表と名前の規則を置く。
    let (device, records) = payload.split_at_checked(12)?;
    if records.len() > 4096 - 288 {
        return None;
    }
    let (rows, rule) = records.split_at(records.len().checked_sub(length)?);
    if rows.is_empty() || rows.len() % METADATA_RECORD != 0 {
        return None;
    }
    Some((device, rows, rule))
}
