use crate::error::{Result, WimError};

pub const TAG_OBJECT_ID: u32 = 0x0000_0001;
pub const TAG_XATTRS: u32 = 0x0000_0002;
pub const TAG_WIMLIB_UNIX_DATA: u32 = 0x337D_D873;
pub const TAG_WIMLIB_LINUX_XATTRS: u32 = 0x337D_D874;

/// A raw tagged metadata item stored at the end of a `wim_dentry_on_disk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaggedItem {
    pub tag: u32,
    pub data: Vec<u8>,
}

/// A parsed Windows Extended Attribute (`TAG_XATTRS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XattrEntry {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    pub flags: u8,
}

/// A parsed NTFS Object ID (`TAG_OBJECT_ID`, `FILE_OBJECTID_BUFFER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ObjectId {
    pub object_id: [u8; 16],
    pub birth_volume_id: [u8; 16],
    pub birth_object_id: [u8; 16],
    pub domain_id: [u8; 16],
}

/// POSIX ownership/mode metadata stored by wimlib on Linux (`TAG_WIMLIB_UNIX_DATA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnixData {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub rdev: u32,
}

/// Parses the sequence of 8-byte-aligned tagged metadata items from a dentry's tail slice.
///
/// Matches wimlib's behavior: stops gracefully if truncated/corrupt items are encountered.
pub fn parse_tagged_items(mut buf: &[u8]) -> Vec<TaggedItem> {
    let mut items = Vec::new();
    while buf.len() >= 8 {
        let tag = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let len = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as usize;
        let aligned_len = (len + 7) & !7;
        let Some(full_len) = 8usize.checked_add(aligned_len) else {
            break;
        };
        if full_len > buf.len() {
            break;
        }
        items.push(TaggedItem {
            tag,
            data: buf[8..8 + len].to_vec(),
        });
        buf = &buf[full_len..];
    }
    items
}

/// Parses packed `wim_xattr_entry` records from a `TAG_XATTRS` item payload.
pub fn parse_xattrs(mut data: &[u8]) -> Result<Vec<XattrEntry>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        if data.len() < 6 {
            return Err(WimError::InvalidMetadata("truncated TAG_XATTRS entry header"));
        }
        let value_len = u16::from_le_bytes(data[0..2].try_into().unwrap()) as usize;
        let name_len = data[2] as usize;
        let flags = data[3];
        if name_len == 0 {
            return Err(WimError::InvalidMetadata("empty name in TAG_XATTRS entry"));
        }
        let total = 4 + name_len + 1 + value_len;
        if data.len() < total {
            return Err(WimError::InvalidMetadata("truncated TAG_XATTRS entry payload"));
        }
        let name = &data[4..4 + name_len];
        if data[4 + name_len] != 0 || name.contains(&0) {
            return Err(WimError::InvalidMetadata("invalid NUL in TAG_XATTRS name"));
        }
        let value = &data[4 + name_len + 1..total];
        out.push(XattrEntry {
            name: name.to_vec(),
            value: value.to_vec(),
            flags,
        });
        data = &data[total..];
    }
    Ok(out)
}

/// Parses packed `wimlib_xattr_entry_old` records from a `TAG_WIMLIB_LINUX_XATTRS` item payload.
pub fn parse_old_linux_xattrs(mut data: &[u8]) -> Result<Vec<XattrEntry>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        if data.len() < 8 {
            return Err(WimError::InvalidMetadata(
                "truncated TAG_WIMLIB_LINUX_XATTRS entry header",
            ));
        }
        let name_len = u16::from_le_bytes(data[0..2].try_into().unwrap()) as usize;
        let reserved = u16::from_le_bytes(data[2..4].try_into().unwrap());
        let value_len = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
        if reserved != 0 {
            return Err(WimError::InvalidMetadata(
                "non-zero reserved field in TAG_WIMLIB_LINUX_XATTRS entry",
            ));
        }
        if name_len == 0 || name_len > 255 {
            return Err(WimError::InvalidMetadata(
                "invalid name length in TAG_WIMLIB_LINUX_XATTRS entry",
            ));
        }
        if value_len > 65535 {
            return Err(WimError::InvalidMetadata(
                "invalid value length in TAG_WIMLIB_LINUX_XATTRS entry",
            ));
        }
        let raw_len = 8 + name_len + value_len;
        let padded_len = (raw_len + 3) & !3;
        if data.len() < padded_len {
            return Err(WimError::InvalidMetadata(
                "truncated TAG_WIMLIB_LINUX_XATTRS entry payload",
            ));
        }
        let name = &data[8..8 + name_len];
        if name.contains(&0) {
            return Err(WimError::InvalidMetadata(
                "invalid NUL in TAG_WIMLIB_LINUX_XATTRS name",
            ));
        }
        let value = &data[8 + name_len..raw_len];
        out.push(XattrEntry {
            name: name.to_vec(),
            value: value.to_vec(),
            flags: 0,
        });
        data = &data[padded_len..];
    }
    Ok(out)
}

/// Returns `true` if `name` is a Linux security-sensitive extended attribute.
pub fn is_linux_security_xattr(name: &[u8]) -> bool {
    name.starts_with(b"security.")
        || name == b"system.posix_acl_access"
        || name == b"system.posix_acl_default"
}

/// Parses `TAG_OBJECT_ID` payload into `ObjectId` if valid and non-null.
pub fn parse_object_id(data: &[u8]) -> Option<ObjectId> {
    if data.len() < 16 {
        return None;
    }
    let mut raw = [0u8; 64];
    let n = data.len().min(64);
    raw[..n].copy_from_slice(&data[..n]);
    let object_id: [u8; 16] = raw[0..16].try_into().unwrap();
    if object_id == [0u8; 16] {
        return None;
    }
    Some(ObjectId {
        object_id,
        birth_volume_id: raw[16..32].try_into().unwrap(),
        birth_object_id: raw[32..48].try_into().unwrap(),
        domain_id: raw[48..64].try_into().unwrap(),
    })
}

/// Parses `TAG_WIMLIB_UNIX_DATA` 16-byte payload.
pub fn parse_unix_data(data: &[u8]) -> Option<UnixData> {
    if data.len() != 16 {
        return None;
    }
    Some(UnixData {
        uid: u32::from_le_bytes(data[0..4].try_into().unwrap()),
        gid: u32::from_le_bytes(data[4..8].try_into().unwrap()),
        mode: u32::from_le_bytes(data[8..12].try_into().unwrap()),
        rdev: u32::from_le_bytes(data[12..16].try_into().unwrap()),
    })
}
