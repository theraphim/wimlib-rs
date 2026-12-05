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
