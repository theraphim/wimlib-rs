use crate::error::Result;

/// Granularity in bytes for NTFS/POSIX sparse zero-region detection.
pub const SPARSE_UNIT: usize = 4096;

/// Writes `data` at `base_offset`, skipping all-zero 4 KiB aligned blocks and coalescing
/// contiguous non-zero blocks into single `write_at` calls.
pub fn write_sparse_chunks<F>(data: &[u8], base_offset: u64, mut write_at: F) -> Result<()>
where
    F: FnMut(u64, &[u8]) -> Result<()>,
{
    let mut pos = 0usize;
    let mut run_start: Option<usize> = None;

    while pos < data.len() {
        let end = (pos + SPARSE_UNIT).min(data.len());
        let block = &data[pos..end];
        if is_all_zero(block) {
            if let Some(start) = run_start.take() {
                write_at(base_offset + start as u64, &data[start..pos])?;
            }
        } else if run_start.is_none() {
            run_start = Some(pos);
        }
        pos = end;
    }

    if let Some(start) = run_start {
        write_at(base_offset + start as u64, &data[start..])?;
    }
    Ok(())
}

#[inline]
fn is_all_zero(block: &[u8]) -> bool {
    let (chunks, tail) = block.as_chunks::<8>();
    if chunks.iter().any(|&c| u64::from_ne_bytes(c) != 0) {
        return false;
    }
    tail.iter().all(|&b| b == 0)
}
