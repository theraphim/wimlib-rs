use std::ops::AddAssign;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ring::digest::{Context as Sha1Context, SHA1_FOR_LEGACY_USE_ONLY};

use crate::WimArchive;
use crate::blob_table::{NonSolidBlobEntry, SolidBlobEntry, SolidResource};
use crate::codec::MsCompressDecompressor;
use crate::error::{Result, WimError};
use crate::resource::{read_non_solid_resource_with, stream_solid_resource};
use crate::source::ReadAt;

/// Detailed verification summary and per-stage timings.
#[derive(Debug, Default, Clone)]
pub struct VerifyStats {
    pub total_blobs: u64,
    pub solid_blobs: u64,
    pub non_solid_blobs: u64,
    pub metadata_blobs: u64,
    pub solid_chunks: u64,
    pub non_solid_chunks: u64,
    pub uncompressed_chunks: u64,
    pub compressed_bytes_read: u64,
    pub uncompressed_bytes_verified: u64,
    pub read_time: Duration,
    pub decompress_time: Duration,
    pub hash_time: Duration,
    pub wall_time: Duration,
}

impl AddAssign<&Self> for VerifyStats {
    fn add_assign(&mut self, rhs: &Self) {
        self.total_blobs += rhs.total_blobs;
        self.solid_blobs += rhs.solid_blobs;
        self.non_solid_blobs += rhs.non_solid_blobs;
        self.metadata_blobs += rhs.metadata_blobs;
        self.solid_chunks += rhs.solid_chunks;
        self.non_solid_chunks += rhs.non_solid_chunks;
        self.uncompressed_chunks += rhs.uncompressed_chunks;
        self.compressed_bytes_read += rhs.compressed_bytes_read;
        self.uncompressed_bytes_verified += rhs.uncompressed_bytes_verified;
        self.read_time += rhs.read_time;
        self.decompress_time += rhs.decompress_time;
        self.hash_time += rhs.hash_time;
    }
}

/// Verifies every blob (metadata, standalone non-solid, and solid) against its SHA-1 digest.
pub fn verify_archive(archive: &WimArchive, threads: usize) -> Result<VerifyStats> {
    let t_wall = Instant::now();
    let threads = threads.max(1);
    let mut stats = VerifyStats::default();

    let non_solid = verify_non_solid_blobs(archive.source(), &archive.blob_table.non_solid_blobs, threads)?;
    stats += &non_solid;

    for res in &archive.blob_table.solid_resources {
        if res.blobs.is_empty() {
            continue;
        }
        let s = verify_solid_resource(archive.source(), res, threads)?;
        stats += &s;
    }

    stats.wall_time = t_wall.elapsed();
    Ok(stats)
}

fn verify_non_solid_blobs(
    source: &dyn ReadAt,
    blobs: &[NonSolidBlobEntry],
    threads: usize,
) -> Result<VerifyStats> {
    if blobs.is_empty() {
        return Ok(VerifyStats::default());
    }

    let worker_count = threads.min(blobs.len());
    if worker_count == 1 {
        let mut dec = MsCompressDecompressor::new();
        let mut stats = VerifyStats::default();
        for blob in blobs {
            verify_one_non_solid(source, blob, &mut dec, &mut stats)?;
        }
        return Ok(stats);
    }

    let next_idx = AtomicUsize::new(0);
    let results: Vec<Result<VerifyStats>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..worker_count)
            .map(|_| {
                let next_idx = &next_idx;
                s.spawn(move || -> Result<VerifyStats> {
                    let mut dec = MsCompressDecompressor::new();
                    let mut local = VerifyStats::default();
                    loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        let Some(blob) = blobs.get(idx) else {
                            break;
                        };
                        verify_one_non_solid(source, blob, &mut dec, &mut local)?;
                    }
                    Ok(local)
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err(WimError::Decompression("worker panicked".into()))))
            .collect()
    });

    let mut total = VerifyStats::default();
    for res in results {
        total += &res?;
    }
    Ok(total)
}

fn verify_one_non_solid(
    source: &dyn ReadAt,
    blob: &NonSolidBlobEntry,
    dec: &mut MsCompressDecompressor,
    stats: &mut VerifyStats,
) -> Result<()> {
    let (data, rm) = read_non_solid_resource_with(source, &blob.spec, dec)?;
    let th = Instant::now();
    let mut ctx = Sha1Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(&data);
    let digest = ctx.finish();
    stats.hash_time += th.elapsed();

    if digest.as_ref() != blob.hash {
        let actual: [u8; 20] = digest.as_ref().try_into().unwrap();
        return Err(WimError::HashMismatch {
            expected: blob.hash,
            actual,
            context: format!(
                "{} blob at offset 0x{:x} ({} bytes)",
                if blob.is_metadata { "metadata" } else { "non-solid" },
                blob.spec.offset_in_wim,
                blob.spec.uncompressed_size
            ),
        });
    }

    stats.total_blobs += 1;
    stats.non_solid_blobs += 1;
    if blob.is_metadata {
        stats.metadata_blobs += 1;
    }
    stats.non_solid_chunks += rm.chunks_decoded;
    stats.uncompressed_chunks += rm.uncompressed_chunks;
    stats.compressed_bytes_read += rm.compressed_bytes_read;
    stats.uncompressed_bytes_verified += data.len() as u64;
    stats.read_time += rm.read_time;
    stats.decompress_time += rm.decompress_time;
    Ok(())
}

struct ActiveBlob<'a> {
    entry: &'a SolidBlobEntry,
    end: u64,
    ctx: Sha1Context,
}

fn verify_solid_resource(
    source: &dyn ReadAt,
    res: &SolidResource,
    threads: usize,
) -> Result<VerifyStats> {
    // `res.blobs` is sorted by `offset_in_res`. A blob can span multiple chunks, and multiple blobs
    // could share/overlap offsets, so we track active SHA-1 contexts across sequential chunks.
    let blobs = &res.blobs;
    let mut next_blob = 0usize;
    let mut active: Vec<ActiveBlob<'_>> = Vec::new();
    let mut hash_time = Duration::ZERO;
    let mut bytes_verified = 0u64;
    let mut blobs_verified = 0u64;

    let rm = stream_solid_resource(source, &res.spec, threads, |_chunk_idx, chunk_start, ubuf| {
        let th = Instant::now();
        let chunk_end = chunk_start + ubuf.len() as u64;

        // Skip any blobs that lie entirely before this chunk (none expected since we visit all chunks).
        while next_blob < blobs.len() && blobs[next_blob].offset_in_res < chunk_end {
            let entry = &blobs[next_blob];
            next_blob += 1;
            active.push(ActiveBlob {
                entry,
                end: entry.offset_in_res + entry.size,
                ctx: Sha1Context::new(&SHA1_FOR_LEGACY_USE_ONLY),
            });
        }

        let mut i = 0;
        while i < active.len() {
            let ab = &mut active[i];
            let slice_start = ab.entry.offset_in_res.max(chunk_start);
            let slice_end = ab.end.min(chunk_end);
            if slice_start < slice_end {
                let s = (slice_start - chunk_start) as usize;
                let e = (slice_end - chunk_start) as usize;
                ab.ctx.update(&ubuf[s..e]);
            }

            if ab.end <= chunk_end {
                let finished = active.swap_remove(i);
                let digest = finished.ctx.finish();
                if digest.as_ref() != finished.entry.hash {
                    let actual: [u8; 20] = digest.as_ref().try_into().unwrap();
                    return Err(WimError::HashMismatch {
                        expected: finished.entry.hash,
                        actual,
                        context: format!(
                            "solid resource #{} blob at logical offset 0x{:x} ({} bytes)",
                            res.id, finished.entry.offset_in_res, finished.entry.size
                        ),
                    });
                }
                bytes_verified += finished.entry.size;
                blobs_verified += 1;
            } else {
                i += 1;
            }
        }

        hash_time += th.elapsed();
        Ok(())
    })?;

    debug_assert!(active.is_empty());
    debug_assert_eq!(next_blob, blobs.len());

    Ok(VerifyStats {
        total_blobs: blobs_verified,
        solid_blobs: blobs_verified,
        non_solid_blobs: 0,
        metadata_blobs: 0,
        solid_chunks: rm.chunks_decoded,
        non_solid_chunks: 0,
        uncompressed_chunks: rm.uncompressed_chunks,
        compressed_bytes_read: rm.compressed_bytes_read,
        uncompressed_bytes_verified: bytes_verified,
        read_time: rm.read_time,
        decompress_time: rm.decompress_time,
        hash_time,
        wall_time: Duration::ZERO,
    })
}
