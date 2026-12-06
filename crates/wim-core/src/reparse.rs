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

/// Encodes a `MOUNT_POINT` or `SYMLINK` target into raw WIM reparse stream payload (without the 8-byte header).
pub fn encode_link_reparse_data(tag: u32, target: &LinkReparseTarget) -> Result<Vec<u8>> {
    let hdr_len = match tag {
        IO_REPARSE_TAG_MOUNT_POINT => 8usize,
        IO_REPARSE_TAG_SYMLINK => 12usize,
        _ => {
            return Err(WimError::InvalidMetadata(
                "unsupported reparse tag for link encoding",
            ));
        }
    };
    let sub_nbytes = target
        .substitute_name
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(WimError::InvalidMetadata("substitute name too large"))?;
    let prt_nbytes = target
        .print_name
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(WimError::InvalidMetadata("print name too large"))?;

    let path_bytes = (target.substitute_name.len() + 1 + target.print_name.len() + 1) * 2;
    let payload_len = hdr_len + path_bytes;
    if payload_len > MAX_REPARSE_DATA_SIZE - 8 {
        return Err(WimError::InvalidMetadata(
            "encoded reparse data exceeds MAX_REPARSE_DATA_SIZE",
        ));
    }

    let sub_off = 0u16;
    let prt_off = ((target.substitute_name.len() + 1) * 2) as u16;
    let mut out = Vec::with_capacity(payload_len);
    out.extend_from_slice(&sub_off.to_le_bytes());
    out.extend_from_slice(&sub_nbytes.to_le_bytes());
    out.extend_from_slice(&prt_off.to_le_bytes());
    out.extend_from_slice(&prt_nbytes.to_le_bytes());
    if tag == IO_REPARSE_TAG_SYMLINK {
        let flags = if target.is_relative {
            SYMBOLIC_LINK_RELATIVE
        } else {
            0
        };
        out.extend_from_slice(&flags.to_le_bytes());
    }
    for &u in &target.substitute_name {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    for &u in &target.print_name {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

/// Rewrites absolute Windows junction/symlink reparse targets to point under `target_nt_root`.
///
/// Returns `Ok(None)` if `wim_blob` is not a valid link reparse payload or is already relative.
pub fn fix_windows_link_reparse_data(
    tag: u32,
    wim_blob: &[u8],
    target_nt_root: &[u16],
) -> Result<Option<Vec<u8>>> {
    let Some(link) = parse_link_reparse_data(tag, wim_blob) else {
        return Ok(None);
    };
    if link.is_relative {
        return Ok(None);
    }

    let mut relpath = strip_nt_device_prefix(&link.substitute_name);
    let mut nt_root = target_nt_root;
    if !relpath.is_empty() && nt_root.last() == Some(&(b'\\' as u16)) {
        nt_root = &nt_root[..nt_root.len() - 1];
    }
    while relpath.len() >= 2 && relpath[0] == b'\\' as u16 && relpath[1] == b'\\' as u16 {
        relpath = &relpath[1..];
    }

    let mut fixed_sub = Vec::with_capacity(nt_root.len() + 1 + relpath.len());
    fixed_sub.extend_from_slice(nt_root);
    if !relpath.is_empty() && relpath[0] != b'\\' as u16 && !nt_root.is_empty() && nt_root.last() != Some(&(b'\\' as u16)) {
        fixed_sub.push(b'\\' as u16);
    }
    fixed_sub.extend_from_slice(relpath);

    let fixed_prt = skip_nt_toplevel_u16(&fixed_sub).to_vec();
    let encoded = encode_link_reparse_data(
        tag,
        &LinkReparseTarget {
            substitute_name: fixed_sub,
            print_name: fixed_prt,
            is_relative: false,
        },
    )?;
    Ok(Some(encoded))
}

/// Converts a WIM `MOUNT_POINT` or `SYMLINK` reparse payload into a POSIX symlink target.
pub fn reparse_link_to_posix_target(
    tag: u32,
    wim_blob: &[u8],
    rpfix_root: Option<&[u8]>,
    not_fixed: bool,
) -> Option<Vec<u8>> {
    let link = parse_link_reparse_data(tag, wim_blob)?;
    if link.is_relative {
        let mut s = String::from_utf16(&link.substitute_name).ok()?.into_bytes();
        swap_path_separators(&mut s);
        return Some(s);
    }

    let stripped = strip_nt_device_prefix(&link.substitute_name);
    let mut target = String::from_utf16(stripped).ok()?.into_bytes();
    swap_path_separators(&mut target);

    if !not_fixed {
        if let Some(root) = rpfix_root {
            if !root.is_empty() {
                let mut out = root.to_vec();
                while out.len() > 1 && out.last() == Some(&b'/') {
                    out.pop();
                }
                if target.is_empty() {
                    return Some(out);
                }
                if out == b"/" {
                    let tail = target.trim_ascii_start_only_slash();
                    out.extend_from_slice(tail);
                    return Some(out);
                }
                if !target.starts_with(b"/") {
                    out.push(b'/');
                }
                out.extend_from_slice(&target);
                return Some(out);
            }
        }
    }

    if target.is_empty() {
        Some(b"/".to_vec())
    } else {
        Some(target)
    }
}

trait ByteSlashExt {
    fn trim_ascii_start_only_slash(&self) -> &[u8];
}
impl ByteSlashExt for [u8] {
    fn trim_ascii_start_only_slash(&self) -> &[u8] {
        let mut s = self;
        while s.first() == Some(&b'/') {
            s = &s[1..];
        }
        s
    }
}

fn swap_path_separators(bytes: &mut [u8]) {
    for b in bytes {
        if *b == b'\\' {
            *b = b'/';
        } else if *b == b'/' {
            *b = b'\\';
        }
    }
}

fn skip_nt_toplevel_u16(mut path: &[u16]) -> &[u16] {
    const PREFIXES: [&[u8]; 3] = [b"\\??\\", b"\\DosDevices\\", b"\\Device\\"];
    for prefix in PREFIXES {
        if path.len() >= prefix.len()
            && path[..prefix.len()]
                .iter()
                .zip(prefix.iter())
                .all(|(&a, &b)| (a as u8 as char).eq_ignore_ascii_case(&(b as char)) && a < 128)
        {
            path = &path[prefix.len()..];
            while path.first() == Some(&(b'\\' as u16)) {
                path = &path[1..];
            }
            return path;
        }
    }
    path
}

fn strip_nt_device_prefix(orig: &[u16]) -> &[u16] {
    let after_top = skip_nt_toplevel_u16(orig);
    if after_top.as_ptr() == orig.as_ptr() && after_top.len() == orig.len() {
        return orig;
    }
    let mut idx = 0;
    while idx < after_top.len() && after_top[idx] != b'\\' as u16 {
        idx += 1;
    }
    &after_top[idx..]
}

fn bytes_to_u16_le(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}
