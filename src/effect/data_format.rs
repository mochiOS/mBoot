//! ビルド時と起動時で同じ署名対象を切り分ける。署名の照合は起動時に行う。

pub const METADATA_DOMAIN: &[u8] = b"mBoot-Data-Metadata-1\0";
pub const DIRECTORY_DOMAIN: &[u8] = b"mBoot-Data-Metadata-2\0";
pub const RESERVED_DOMAIN: &[u8] = b"mBoot-Data-Metadata-3\0";
pub const EXTENT_DOMAIN: &[u8] = b"mBoot-Data-Metadata-4\0";
pub const CONTENT_DOMAIN: &[u8] = b"mBoot-Data-Metadata-5\0";
pub const BIND_FLAG: u8 = 0x40;
pub const RESERVED_FLAG: u8 = 0x80;
pub const METADATA_RECORD: usize = 40;

pub fn split(body: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (domain, payload) = body.split_at_checked(METADATA_DOMAIN.len())?;
    let (payload, length) = if domain == METADATA_DOMAIN {
        (payload, 0)
    } else {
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

    // 署名形式ごとに許された組み合わせを列挙し、未定義の権限を持ち越さない。
    const CREATE: u8 = 1;
    const UNLINK: u8 = 2;
    const FIRST_RESERVED: u8 = RESERVED_FLAG | CREATE;
    const LAST_RESERVED: u8 = RESERVED_FLAG | CREATE | UNLINK;
    const EXTENT: u8 = FIRST_RESERVED | BIND_FLAG;
    const CONTENT: u8 = EXTENT | 0x30;

    match (domain, rule.get(12).copied()) {
        (METADATA_DOMAIN, None) => {}
        (DIRECTORY_DOMAIN, Some(1..=3)) => {}
        (RESERVED_DOMAIN, Some(FIRST_RESERVED..=LAST_RESERVED)) => {}
        (EXTENT_DOMAIN, Some(EXTENT)) => {}
        (CONTENT_DOMAIN, Some(CONTENT)) => {}
        _ => return None,
    }
    Some((device, rows, rule))
}
