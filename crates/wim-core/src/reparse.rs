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
/// Only rewrites paths whose NT top-level prefix (`\??\` or `\DosDevices\`) resolves to a drive
/// letter (`X:` or `X:\...`), or bare drive-letter paths (`X:\...`). Returns `Ok(None)` if
/// `wim_blob` is not a valid link reparse payload, is already relative, or targets another
/// namespace such as `\??\Volume{...}`, `\??\UNC\...`, or `\Device\...`.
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

    let Some(mut relpath) = extract_drive_relative_path(&link.substitute_name) else {
        return Ok(None);
    };
    let mut nt_root = target_nt_root;
    if !relpath.is_empty() && nt_root.last() == Some(&(b'\\' as u16)) {
        nt_root = &nt_root[..nt_root.len() - 1];
    }
    while relpath.len() >= 2 && relpath[0] == b'\\' as u16 && relpath[1] == b'\\' as u16 {
        relpath = &relpath[1..];
    }

    let mut fixed_sub = Vec::with_capacity(nt_root.len() + 1 + relpath.len());
    fixed_sub.extend_from_slice(nt_root);
    if !relpath.is_empty()
        && relpath[0] != b'\\' as u16
        && !nt_root.is_empty()
        && nt_root.last() != Some(&(b'\\' as u16))
    {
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

fn strip_nt_prefix_ci<'a>(path: &'a [u16], prefixes: &[&[u8]]) -> Option<&'a [u16]> {
    for &prefix in prefixes {
        if path.len() >= prefix.len()
            && path[..prefix.len()]
                .iter()
                .zip(prefix.iter())
                .all(|(&a, &b)| u8::try_from(a).is_ok_and(|c| c.eq_ignore_ascii_case(&b)))
        {
            let mut rest = &path[prefix.len()..];
            while rest.first() == Some(&(b'\\' as u16)) {
                rest = &rest[1..];
            }
            return Some(rest);
        }
    }
    None
}

fn is_ascii_drive_prefix(path: &[u16], allow_end: bool) -> bool {
    let (Some(&drive), Some(&colon)) = (path.first(), path.get(1)) else {
        return false;
    };
    let is_alpha = u8::try_from(drive).is_ok_and(|c| c.is_ascii_alphabetic());
    if !is_alpha || colon != b':' as u16 {
        return false;
    }
    match path.get(2) {
        Some(&c) => c == b'\\' as u16,
        None => allow_end,
    }
}

fn extract_drive_relative_path(path: &[u16]) -> Option<&[u16]> {
    if let Some(after_nt) = strip_nt_prefix_ci(path, &[b"\\??\\", b"\\DosDevices\\"]) {
        return is_ascii_drive_prefix(after_nt, true).then_some(&after_nt[2..]);
    }
    is_ascii_drive_prefix(path, false).then_some(&path[2..])
}

fn skip_nt_toplevel_u16(path: &[u16]) -> &[u16] {
    strip_nt_prefix_ci(path, &[b"\\??\\", b"\\DosDevices\\", b"\\Device\\"]).unwrap_or(path)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn u16s(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn encode_target(tag: u32, sub: &str, prt: &str, is_relative: bool) -> Vec<u8> {
        encode_link_reparse_data(
            tag,
            &LinkReparseTarget {
                substitute_name: u16s(sub),
                print_name: u16s(prt),
                is_relative,
            },
        )
        .unwrap()
    }

    #[test]
    fn fix_windows_link_rewrites_drive_letter_targets() {
        let nt_root = u16s("\\??\\W:\\");

        let blob = encode_target(
            IO_REPARSE_TAG_SYMLINK,
            "\\??\\C:\\Windows\\foo",
            "C:\\Windows\\foo",
            false,
        );
        let fixed = fix_windows_link_reparse_data(IO_REPARSE_TAG_SYMLINK, &blob, &nt_root)
            .unwrap()
            .expect("expected drive-letter symlink to be rewritten");
        let parsed = parse_link_reparse_data(IO_REPARSE_TAG_SYMLINK, &fixed).unwrap();
        assert_eq!(parsed.substitute_name, u16s("\\??\\W:\\Windows\\foo"));
        assert_eq!(parsed.print_name, u16s("W:\\Windows\\foo"));
        assert!(!parsed.is_relative);

        // Case-insensitive \DosDevices\ prefix and lowercase drive letter.
        let dos_blob = encode_target(
            IO_REPARSE_TAG_MOUNT_POINT,
            "\\dosdevices\\c:\\Program Files\\App",
            "c:\\Program Files\\App",
            false,
        );
        let dos_fixed =
            fix_windows_link_reparse_data(IO_REPARSE_TAG_MOUNT_POINT, &dos_blob, &nt_root)
                .unwrap()
                .expect("expected \\DosDevices\\ drive-letter mount point to be rewritten");
        let dos_parsed = parse_link_reparse_data(IO_REPARSE_TAG_MOUNT_POINT, &dos_fixed).unwrap();
        assert_eq!(
            dos_parsed.substitute_name,
            u16s("\\??\\W:\\Program Files\\App")
        );
        assert_eq!(dos_parsed.print_name, u16s("W:\\Program Files\\App"));

        // Bare drive-letter path (X:\...).
        let bare_blob = encode_target(
            IO_REPARSE_TAG_SYMLINK,
            "D:\\Users\\Public",
            "D:\\Users\\Public",
            false,
        );
        let bare_fixed =
            fix_windows_link_reparse_data(IO_REPARSE_TAG_SYMLINK, &bare_blob, &nt_root)
                .unwrap()
                .expect("expected bare drive-letter symlink to be rewritten");
        let bare_parsed = parse_link_reparse_data(IO_REPARSE_TAG_SYMLINK, &bare_fixed).unwrap();
        assert_eq!(bare_parsed.substitute_name, u16s("\\??\\W:\\Users\\Public"));
        assert_eq!(bare_parsed.print_name, u16s("W:\\Users\\Public"));

        // Drive root without trailing backslash under \??\ (end-of-slice after ':').
        let root_blob = encode_target(IO_REPARSE_TAG_MOUNT_POINT, "\\??\\C:", "C:", false);
        let root_fixed =
            fix_windows_link_reparse_data(IO_REPARSE_TAG_MOUNT_POINT, &root_blob, &nt_root)
                .unwrap()
                .expect("expected \\??\\C: target to be rewritten");
        let root_parsed = parse_link_reparse_data(IO_REPARSE_TAG_MOUNT_POINT, &root_fixed).unwrap();
        assert_eq!(root_parsed.substitute_name, u16s("\\??\\W:\\"));
        assert_eq!(root_parsed.print_name, u16s("W:\\"));
    }

    #[test]
    fn fix_windows_link_preserves_volume_guid_and_unc_and_device_targets() {
        let nt_root = u16s("\\??\\W:\\");

        let vol_blob = encode_target(
            IO_REPARSE_TAG_MOUNT_POINT,
            "\\??\\Volume{12345678-1234-1234-1234-1234567890ab}\\foo",
            "\\??\\Volume{12345678-1234-1234-1234-1234567890ab}\\foo",
            false,
        );
        assert_eq!(
            fix_windows_link_reparse_data(IO_REPARSE_TAG_MOUNT_POINT, &vol_blob, &nt_root).unwrap(),
            None
        );

        let unc_blob = encode_target(
            IO_REPARSE_TAG_SYMLINK,
            "\\??\\UNC\\server\\share\\foo",
            "\\\\server\\share\\foo",
            false,
        );
        assert_eq!(
            fix_windows_link_reparse_data(IO_REPARSE_TAG_SYMLINK, &unc_blob, &nt_root).unwrap(),
            None
        );

        let bare_unc_blob = encode_target(
            IO_REPARSE_TAG_SYMLINK,
            "\\\\server\\share\\foo",
            "\\\\server\\share\\foo",
            false,
        );
        assert_eq!(
            fix_windows_link_reparse_data(IO_REPARSE_TAG_SYMLINK, &bare_unc_blob, &nt_root)
                .unwrap(),
            None
        );

        let dev_blob = encode_target(
            IO_REPARSE_TAG_MOUNT_POINT,
            "\\Device\\HarddiskVolume1\\Windows\\foo",
            "",
            false,
        );
        assert_eq!(
            fix_windows_link_reparse_data(IO_REPARSE_TAG_MOUNT_POINT, &dev_blob, &nt_root).unwrap(),
            None
        );

        let drive_rel_blob = encode_target(
            IO_REPARSE_TAG_SYMLINK,
            "C:Windows\\foo",
            "C:Windows\\foo",
            false,
        );
        assert_eq!(
            fix_windows_link_reparse_data(IO_REPARSE_TAG_SYMLINK, &drive_rel_blob, &nt_root)
                .unwrap(),
            None
        );

        let rel_blob = encode_target(
            IO_REPARSE_TAG_SYMLINK,
            "..\\WinSxS\\amd64",
            "..\\WinSxS\\amd64",
            true,
        );
        assert_eq!(
            fix_windows_link_reparse_data(IO_REPARSE_TAG_SYMLINK, &rel_blob, &nt_root).unwrap(),
            None
        );
    }
}
