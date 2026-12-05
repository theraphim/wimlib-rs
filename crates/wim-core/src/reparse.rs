use crate::error::{Result, WimError};

pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
pub const IO_REPARSE_TAG_DEDUP: u32 = 0x8000_0013;
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
pub const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;

pub const SYMBOLIC_LINK_RELATIVE: u32 = 0x0000_0001;
pub const MAX_REPARSE_DATA_SIZE: usize = 16_384;

/// Decoded Windows junction or symlink target paths (UTF-16LE code units).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkReparseTarget {
    pub substitute_name: Vec<u16>,
    pub print_name: Vec<u16>,
    pub is_relative: bool,
}

/// Reconstructs a complete Windows `REPARSE_DATA_BUFFER` / `REPARSE_GUID_DATA_BUFFER`
/// by prepending the 8-byte header stripped when stored in a WIM reparse stream.
pub fn complete_reparse_point(tag: u32, reserved: u16, wim_blob: &[u8]) -> Result<Vec<u8>> {
    let total = 8usize
        .checked_add(wim_blob.len())
        .ok_or(WimError::InvalidMetadata("reparse buffer length overflow"))?;
    if total > MAX_REPARSE_DATA_SIZE {
        return Err(WimError::InvalidMetadata(
            "reparse point exceeds MAX_REPARSE_DATA_SIZE (16384)",
        ));
    }

    let is_microsoft = (tag & 0x8000_0000) != 0;
    let rpdatalen = if !is_microsoft {
        if wim_blob.len() < 16 {
            return Err(WimError::InvalidMetadata(
                "non-Microsoft reparse point missing 16-byte GUID",
            ));
        }
        (wim_blob.len() - 16) as u16
    } else {
        wim_blob.len() as u16
    };

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&rpdatalen.to_le_bytes());
    out.extend_from_slice(&reserved.to_le_bytes());
    out.extend_from_slice(wim_blob);
    Ok(out)
}

/// Parses `MOUNT_POINT` or `SYMLINK` link targets from the raw WIM reparse stream payload.
pub fn parse_link_reparse_data(tag: u32, wim_blob: &[u8]) -> Option<LinkReparseTarget> {
    let (hdr_len, is_relative) = match tag {
        IO_REPARSE_TAG_MOUNT_POINT => {
            if wim_blob.len() < 8 {
                return None;
            }
            (8usize, false)
        }
        IO_REPARSE_TAG_SYMLINK => {
            if wim_blob.len() < 12 {
                return None;
            }
            let flags = u32::from_le_bytes(wim_blob[8..12].try_into().ok()?);
            (12usize, (flags & SYMBOLIC_LINK_RELATIVE) != 0)
        }
        _ => return None,
    };

    let sub_off = u16::from_le_bytes(wim_blob[0..2].try_into().ok()?) as usize;
    let sub_len = u16::from_le_bytes(wim_blob[2..4].try_into().ok()?) as usize;
    let prt_off = u16::from_le_bytes(wim_blob[4..6].try_into().ok()?) as usize;
    let prt_len = u16::from_le_bytes(wim_blob[6..8].try_into().ok()?) as usize;

    if (sub_off | sub_len | prt_off | prt_len) & 1 != 0 {
        return None;
    }

    let path_buf = &wim_blob[hdr_len..];
    let sub_slice = path_buf.get(sub_off..sub_off.checked_add(sub_len)?)?;
    let prt_slice = path_buf.get(prt_off..prt_off.checked_add(prt_len)?)?;

    Some(LinkReparseTarget {
        substitute_name: bytes_to_u16_le(sub_slice),
        print_name: bytes_to_u16_le(prt_slice),
        is_relative,
    })
}

fn bytes_to_u16_le(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}
