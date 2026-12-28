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
    let content = body.starts_with(CONTENT_DOMAIN);
    let extent = content || body.starts_with(EXTENT_DOMAIN);
    let reserved = extent || body.starts_with(RESERVED_DOMAIN);
    let (payload, length) = if let Some(payload) = body.strip_prefix(METADATA_DOMAIN) {
        (payload, 0)
    } else {
        let domain = match (content, extent, reserved) {
            (true, _, _) => CONTENT_DOMAIN,
            (_, true, _) => EXTENT_DOMAIN,
            (_, _, true) => RESERVED_DOMAIN,
            _ => DIRECTORY_DOMAIN,
        };
        let payload = body.strip_prefix(domain)?;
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
    // 旧形式の署名で専用領域を有効にしない。
    if rule.get(12).is_some_and(|flags| flags & RESERVED_FLAG != 0) != reserved {
        return None;
    }
    let flags = rule.get(12).copied().unwrap_or_default();
    let expected = RESERVED_FLAG | BIND_FLAG | 1 | if content { 0x30 } else { 0 };
    if (flags & BIND_FLAG != 0) != extent || (flags & 0x30 != 0) != content || (extent && flags != expected) {
        return None;
    }
    Some((device, rows, rule))
}
