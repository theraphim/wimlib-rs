use crate::error::{Result, WimError};

/// Sentinel value in on-disk directory entries indicating no security descriptor.
pub const NO_SECURITY_ID: i32 = -1;

/// Security descriptor table at byte offset 0 of an uncompressed WIM image metadata resource.
#[derive(Debug, Clone, Default)]
pub struct SecurityTable {
    /// Raw Windows self-relative `SECURITY_DESCRIPTOR` bytes indexed by `security_id`.
    /// `None` represents a zero-length (`sizes[i] == 0`) entry.
    pub descriptors: Vec<Option<Vec<u8>>>,
}

impl SecurityTable {
    /// Parses the security data block at the start of an uncompressed metadata resource.
    ///
    /// Returns `(SecurityTable, root_dentry_offset)`.
    pub fn parse(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.len() < 8 {
            return Err(WimError::InvalidSecurityTable(
                "metadata resource shorter than 8-byte security header",
            ));
        }

        let raw_total = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as u64;
        let num_entries = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as usize;

        if num_entries > 0x8000_0000 {
            return Err(WimError::InvalidSecurityTable("too many security entries"));
        }

        let mut aligned_total = align8(raw_total);
        // Edge case from wimlib (`src/security.c:90-93`): total_length == 0 denotes an empty
        // security table whose root dentry begins at offset 8.
        if aligned_total == 0 {
            aligned_total = 8;
        }

        if aligned_total > buf.len() as u64 {
            return Err(WimError::InvalidSecurityTable(
                "security table exceeds metadata resource length",
            ));
        }

        let sizes_table_end = 8u64
            .checked_add((num_entries as u64) * 8)
            .ok_or(WimError::InvalidSecurityTable("security table size overflow"))?;
        if sizes_table_end > aligned_total {
            return Err(WimError::InvalidSecurityTable(
                "security descriptor size array exceeds total_length",
            ));
        }

        let mut descriptors = Vec::with_capacity(num_entries);
        let mut cursor = sizes_table_end as usize;

        for i in 0..num_entries {
            let off = 8 + i * 8;
            let sz_u64 = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
            if sz_u64 > u32::MAX as u64 {
                return Err(WimError::InvalidSecurityTable(
                    "security descriptor exceeds 4 GiB",
                ));
            }
            let sz = sz_u64 as usize;
            if sz == 0 {
                descriptors.push(None);
                continue;
            }
            let end = cursor
                .checked_add(sz)
                .ok_or(WimError::InvalidSecurityTable("descriptor offset overflow"))?;
            if end as u64 > aligned_total {
                return Err(WimError::InvalidSecurityTable(
                    "security descriptor extends past total_length",
                ));
            }
            descriptors.push(Some(buf[cursor..end].to_vec()));
            cursor = end;
        }

        Ok((Self { descriptors }, aligned_total as usize))
    }

    /// Returns the raw security descriptor bytes for a valid `security_id`, if present.
    pub fn get(&self, id: Option<u32>) -> Option<&[u8]> {
        id.and_then(|idx| self.descriptors.get(idx as usize))
            .and_then(|opt| opt.as_deref())
    }
}

#[inline]
const fn align8(x: u64) -> u64 {
    (x + 7) & !7
}

/// Windows `SECURITY_DESCRIPTOR_CONTROL` flags.
pub const SE_DACL_PRESENT: u16 = 0x0004;
pub const SE_SACL_PRESENT: u16 = 0x0010;
pub const SE_DACL_AUTO_INHERIT_REQ: u16 = 0x0100;
pub const SE_SACL_AUTO_INHERIT_REQ: u16 = 0x0200;
pub const SE_DACL_AUTO_INHERITED: u16 = 0x0400;
pub const SE_SACL_AUTO_INHERITED: u16 = 0x0800;
pub const SE_DACL_PROTECTED: u16 = 0x1000;
pub const SE_SACL_PROTECTED: u16 = 0x2000;
pub const SE_SELF_RELATIVE: u16 = 0x8000;

/// Normalized 4-byte-aligned Windows `SECURITY_DESCRIPTOR` buffer and presence flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSecurityDescriptor {
    /// 4-byte-aligned security descriptor bytes packed in native word order.
    pub aligned: Vec<u32>,
    pub has_owner: bool,
    pub has_group: bool,
    pub has_dacl: bool,
    pub has_sacl: bool,
}

/// Copies a raw WIM `SECURITY_DESCRIPTOR` into a 4-byte-aligned buffer and normalizes its
/// control flags for `NtSetSecurityObject`.
///
/// For self-relative descriptors with `OffsetSacl == 0`, clears `SE_SACL_PRESENT`,
/// `SE_SACL_AUTO_INHERITED`, and `SE_SACL_AUTO_INHERIT_REQ` before propagating
/// `*_AUTO_INHERIT_REQ` so NTFS does not materialize an explicit empty `S:NO_ACCESS_CONTROL`
/// SACL while preserving `SE_SACL_PROTECTED` and `SE_DACL_PRESENT`.
pub fn prepare_windows_security_descriptor(raw_sd: &[u8]) -> PreparedSecurityDescriptor {
    let mut aligned = Vec::with_capacity(raw_sd.len().div_ceil(4));
    let mut chunks = raw_sd.chunks_exact(4);
    for chunk in &mut chunks {
        aligned.push(u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut tail = [0u8; 4];
        tail[..rem.len()].copy_from_slice(rem);
        aligned.push(u32::from_ne_bytes(tail));
    }

    let (self_relative, orig_control, owner_off, group_off, sacl_off, dacl_off) =
        if raw_sd.len() >= 20 {
            let ctrl = u16::from_le_bytes([raw_sd[2], raw_sd[3]]);
            (
                (ctrl & SE_SELF_RELATIVE) != 0,
                ctrl,
                u32::from_le_bytes([raw_sd[4], raw_sd[5], raw_sd[6], raw_sd[7]]),
                u32::from_le_bytes([raw_sd[8], raw_sd[9], raw_sd[10], raw_sd[11]]),
                u32::from_le_bytes([raw_sd[12], raw_sd[13], raw_sd[14], raw_sd[15]]),
                u32::from_le_bytes([raw_sd[16], raw_sd[17], raw_sd[18], raw_sd[19]]),
            )
        } else {
            (false, 0, 0, 0, 0, 0)
        };

    let has_owner = !self_relative || owner_off != 0;
    let has_group = !self_relative || group_off != 0;
    let has_dacl = !self_relative || dacl_off != 0 || (orig_control & SE_DACL_PRESENT) != 0;
    let has_sacl = !self_relative || sacl_off != 0;

    if raw_sd.len() >= 4 {
        let mut word0 = aligned[0].to_ne_bytes();
        let mut control = u16::from_le_bytes([word0[2], word0[3]]);
        if self_relative && sacl_off == 0 {
            control &= !(SE_SACL_PRESENT | SE_SACL_AUTO_INHERITED | SE_SACL_AUTO_INHERIT_REQ);
        }
        if (control & SE_DACL_AUTO_INHERITED) != 0 {
            control |= SE_DACL_AUTO_INHERIT_REQ;
        }
        if (!self_relative || sacl_off != 0) && (control & SE_SACL_AUTO_INHERITED) != 0 {
            control |= SE_SACL_AUTO_INHERIT_REQ;
        }
        let ctrl_bytes = control.to_le_bytes();
        word0[2] = ctrl_bytes[0];
        word0[3] = ctrl_bytes[1];
        aligned[0] = u32::from_ne_bytes(word0);
    }

    PreparedSecurityDescriptor {
        aligned,
        has_owner,
        has_group,
        has_dacl,
        has_sacl,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_self_relative_sd(
        control: u16,
        owner_off: u32,
        group_off: u32,
        sacl_off: u32,
        dacl_off: u32,
        tail: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(20 + tail.len());
        buf.push(1); // Revision
        buf.push(0); // Sbz1
        buf.extend_from_slice(&control.to_le_bytes());
        buf.extend_from_slice(&owner_off.to_le_bytes());
        buf.extend_from_slice(&group_off.to_le_bytes());
        buf.extend_from_slice(&sacl_off.to_le_bytes());
        buf.extend_from_slice(&dacl_off.to_le_bytes());
        buf.extend_from_slice(tail);
        buf
    }

    fn read_control(aligned: &[u32]) -> u16 {
        let b = aligned[0].to_ne_bytes();
        u16::from_le_bytes([b[2], b[3]])
    }

    fn aligned_as_bytes(aligned: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(aligned.len() * 4);
        for &w in aligned {
            out.extend_from_slice(&w.to_ne_bytes());
        }
        out
    }

    #[test]
    fn clears_spurious_sacl_present_on_0x8414_with_zero_sacl_off() {
        let raw = make_self_relative_sd(0x8414, 20, 40, 0, 60, &[0xAA, 0xBB, 0xCC]);
        let prep = prepare_windows_security_descriptor(&raw);

        assert!(!prep.has_sacl);
        assert!(prep.has_owner);
        assert!(prep.has_group);
        assert!(prep.has_dacl);

        let ctrl = read_control(&prep.aligned);
        assert_eq!(ctrl & SE_SACL_PRESENT, 0);
        assert_ne!(ctrl & SE_DACL_PRESENT, 0);
        assert_ne!(ctrl & SE_DACL_AUTO_INHERIT_REQ, 0);
        assert_eq!(ctrl, 0x8504);

        let bytes = aligned_as_bytes(&prep.aligned);
        assert_eq!(bytes.len(), 24);
        assert_eq!(&bytes[4..23], &raw[4..23]);
        assert_eq!(bytes[23], 0);
    }

    #[test]
    fn clears_sacl_present_and_auto_inherited_without_setting_req_on_0x8c14() {
        let raw = make_self_relative_sd(0x8c14, 20, 40, 0, 60, &[]);
        let prep = prepare_windows_security_descriptor(&raw);

        assert!(!prep.has_sacl);
        let ctrl = read_control(&prep.aligned);
        assert_eq!(ctrl & SE_SACL_PRESENT, 0);
        assert_eq!(ctrl & SE_SACL_AUTO_INHERITED, 0);
        assert_eq!(ctrl & SE_SACL_AUTO_INHERIT_REQ, 0);
        assert_ne!(ctrl & SE_DACL_PRESENT, 0);
        assert_ne!(ctrl & SE_DACL_AUTO_INHERIT_REQ, 0);
        assert_eq!(ctrl, 0x8504);
    }

    #[test]
    fn preserves_sacl_protected_and_clears_preexisting_sacl_req_when_sacl_off_zero() {
        // Includes SE_SACL_PROTECTED (0x2000), SE_SACL_AUTO_INHERITED (0x0800),
        // SE_SACL_AUTO_INHERIT_REQ (0x0200), SE_SACL_PRESENT (0x0010), SE_DACL_PRESENT (0x0004).
        let raw = make_self_relative_sd(0xaa14, 20, 0, 0, 0, &[]);
        let prep = prepare_windows_security_descriptor(&raw);

        assert!(!prep.has_sacl);
        assert!(prep.has_owner);
        assert!(!prep.has_group);
        assert!(prep.has_dacl); // SE_DACL_PRESENT is preserved even with dacl_off == 0
        assert_eq!(read_control(&prep.aligned), 0xa004);
    }

    #[test]
    fn keeps_sacl_and_sets_both_auto_inherit_req_on_0x9c14_with_sacl_off_424() {
        let raw = make_self_relative_sd(0x9c14, 20, 40, 424, 60, &[]);
        let prep = prepare_windows_security_descriptor(&raw);

        assert!(prep.has_sacl);
        assert!(prep.has_owner);
        assert!(prep.has_group);
        assert!(prep.has_dacl);

        let ctrl = read_control(&prep.aligned);
        assert_ne!(ctrl & SE_SACL_PRESENT, 0);
        assert_ne!(ctrl & SE_SACL_AUTO_INHERIT_REQ, 0);
        assert_ne!(ctrl & SE_DACL_AUTO_INHERIT_REQ, 0);
        assert_eq!(ctrl, 0x9f14);
    }

    #[test]
    fn keeps_sacl_on_0xb414_with_sacl_off_216() {
        let raw = make_self_relative_sd(0xb414, 20, 40, 216, 60, &[]);
        let prep = prepare_windows_security_descriptor(&raw);

        assert!(prep.has_sacl);
        let ctrl = read_control(&prep.aligned);
        assert_ne!(ctrl & SE_SACL_PRESENT, 0);
        assert_ne!(ctrl & SE_SACL_PROTECTED, 0);
        assert_ne!(ctrl & SE_DACL_AUTO_INHERIT_REQ, 0);
        assert_eq!(ctrl & SE_SACL_AUTO_INHERIT_REQ, 0);
        assert_eq!(ctrl, 0xb514);
    }

    #[test]
    fn handles_other_windowsapps_zero_sacl_off_variants() {
        for (input_ctrl, expected_ctrl) in [(0x9414, 0x9504), (0x8814, 0x8004), (0x8014, 0x8004)] {
            let raw = make_self_relative_sd(input_ctrl, 20, 40, 0, 60, &[]);
            let prep = prepare_windows_security_descriptor(&raw);
            assert!(!prep.has_sacl, "ctrl={input_ctrl:#06x}");
            assert_eq!(read_control(&prep.aligned), expected_ctrl, "ctrl={input_ctrl:#06x}");
        }
    }

    #[test]
    fn handles_non_self_relative_and_short_descriptors() {
        // Absolute (non-self-relative) descriptor keeps all components and propagates SACL req.
        let abs = make_self_relative_sd(
            SE_DACL_PRESENT | SE_SACL_PRESENT | SE_SACL_AUTO_INHERITED,
            0,
            0,
            0,
            0,
            &[],
        );
        let prep_abs = prepare_windows_security_descriptor(&abs);
        assert!(prep_abs.has_owner);
        assert!(prep_abs.has_group);
        assert!(prep_abs.has_dacl);
        assert!(prep_abs.has_sacl);
        assert_eq!(
            read_control(&prep_abs.aligned),
            SE_DACL_PRESENT | SE_SACL_PRESENT | SE_SACL_AUTO_INHERITED | SE_SACL_AUTO_INHERIT_REQ
        );

        // Short / empty slices do not panic.
        let prep_empty = prepare_windows_security_descriptor(&[]);
        assert!(prep_empty.aligned.is_empty());
        assert!(prep_empty.has_owner);
        assert!(prep_empty.has_sacl);

        let prep_3 = prepare_windows_security_descriptor(&[1, 0, 0x14]);
        assert_eq!(prep_3.aligned.len(), 1);
        assert_eq!(&aligned_as_bytes(&prep_3.aligned), &[1, 0, 0x14, 0]);
    }
}
