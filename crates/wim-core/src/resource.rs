use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crossbeam_channel as chan;

use crate::blob_table::ALT_CHUNK_TABLE_HEADER_SIZE;
use crate::codec::{CompressionType, Decompressor, MsCompressDecompressor};
use crate::error::{Result, WimError};
use crate::header::{ResourceHeader, WIM_RESHDR_FLAG_COMPRESSED};
use crate::source::ReadAt;

/// Threshold above which non-solid resources read chunk-by-chunk instead of coalescing into one read.
pub(crate) const COALESCE_NON_SOLID_MAX_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const PLAIN_STREAM_BUF_SIZE: usize = 4 * 1024 * 1024;

/// Normalized descriptor of a compressed or uncompressed WIM resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceSpec {
    pub offset_in_wim: u64,
    pub size_in_wim: u64,
    pub uncompressed_size: u64,
    pub compression_type: CompressionType,
    pub chunk_size: u32,
    pub is_solid: bool,
    pub is_pipable: bool,
}

impl ResourceSpec {
    /// Builds a `ResourceSpec` for a non-solid resource header using WIM-level compression parameters.
    pub fn from_non_solid(
        hdr: &ResourceHeader,
        wim_compression: CompressionType,
        wim_chunk_size: u32,
        is_pipable: bool,
    ) -> Result<Self> {
        let compressed = (hdr.flags & WIM_RESHDR_FLAG_COMPRESSED) != 0;
        let (compression_type, chunk_size) = if compressed {
            if wim_compression == CompressionType::None {
                return Err(WimError::InvalidResource(
                    "compressed resource in uncompressed WIM",
                ));
            }
            (wim_compression, wim_chunk_size)
        } else {
            if hdr.size_in_wim != hdr.uncompressed_size {
                return Err(WimError::InvalidResource(
                    "uncompressed resource size mismatch",
                ));
            }
            (CompressionType::None, 0)
        };

        Ok(Self {
            offset_in_wim: hdr.offset_in_wim,
            size_in_wim: hdr.size_in_wim,
            uncompressed_size: hdr.uncompressed_size,
            compression_type,
            chunk_size,
            is_solid: false,
            is_pipable,
        })
    }

    pub fn is_compressed(&self) -> bool {
        self.compression_type != CompressionType::None
    }

    /// Number of chunks in this resource (`0` when `uncompressed_size == 0`).
    pub fn num_chunks(&self) -> u64 {
        if self.uncompressed_size == 0 {
            return 0;
        }
        if !self.is_compressed() {
            return 1;
        }
        let cs = self.chunk_size as u64;
        self.uncompressed_size.div_ceil(cs)
    }
}

/// Chunk-level I/O and decompression timings collected while reading a resource.
#[derive(Debug, Default, Clone, Copy)]
pub struct ResourceReadMetrics {
    pub chunks_decoded: u64,
    pub uncompressed_chunks: u64,
    pub compressed_bytes_read: u64,
    pub read_time: Duration,
    pub decompress_time: Duration,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ChunkSpan {
    pub(crate) file_offset: u64,
    pub(crate) csize: usize,
    pub(crate) usize_: usize,
}

/// Reads an entire non-solid resource (compressed or uncompressed) into a newly allocated `Vec<u8>`.
pub fn read_resource_to_vec(source: &dyn ReadAt, spec: &ResourceSpec) -> Result<Vec<u8>> {
    let mut dec = MsCompressDecompressor::new();
    let (data, _) = read_non_solid_resource_with(source, spec, &mut dec)?;
    Ok(data)
}

/// Reads an entire non-solid resource using a caller-supplied reusable decompressor, returning metrics.
pub fn read_non_solid_resource_with(
    source: &dyn ReadAt,
    spec: &ResourceSpec,
    decompressor: &mut dyn Decompressor,
) -> Result<(Vec<u8>, ResourceReadMetrics)> {
    if spec.is_solid {
        return Err(WimError::InvalidResource(
            "expected non-solid resource",
        ));
    }
    if spec.uncompressed_size == 0 {
        return Ok((Vec::new(), ResourceReadMetrics::default()));
    }

    let total_usize = usize::try_from(spec.uncompressed_size)
        .map_err(|_| WimError::InvalidResource("resource exceeds address space"))?;
    let mut metrics = ResourceReadMetrics::default();

    if !spec.is_compressed() {
        let mut out = vec![0u8; total_usize];
        let t0 = Instant::now();
        source.read_exact_at(spec.offset_in_wim, &mut out)?;
        metrics.read_time += t0.elapsed();
        metrics.compressed_bytes_read = spec.size_in_wim;
        metrics.uncompressed_chunks = 1;
        return Ok((out, metrics));
    }

    if spec.is_pipable {
        return read_pipable_non_solid(source, spec, decompressor);
    }

    let num_chunks = spec.num_chunks();
    let entry_size: usize = if spec.uncompressed_size <= u32::MAX as u64 { 4 } else { 8 };
    let num_entries = usize::try_from(num_chunks - 1)
        .map_err(|_| WimError::InvalidChunk("too many chunks"))?;
    let chunk_table_size = num_entries
        .checked_mul(entry_size)
        .ok_or(WimError::InvalidChunk("chunk table size overflow"))?;

    if spec.size_in_wim < chunk_table_size as u64 {
        return Err(WimError::InvalidChunk("resource smaller than chunk table"));
    }

    // Coalesce chunk table + compressed chunks into one read for typical files to avoid extra IOPS.
    if spec.size_in_wim <= COALESCE_NON_SOLID_MAX_BYTES {
        let total_disk = spec.size_in_wim as usize;
        let mut raw = vec![0u8; total_disk];
        let t0 = Instant::now();
        source.read_exact_at(spec.offset_in_wim, &mut raw)?;
        metrics.read_time += t0.elapsed();
        metrics.compressed_bytes_read = spec.size_in_wim;

        let (table_bytes, payload) = raw.split_at(chunk_table_size);
        let spans = parse_non_solid_chunk_table(
            table_bytes,
            entry_size,
            num_chunks as usize,
            spec.uncompressed_size,
            spec.chunk_size,
            0,
            payload.len() as u64,
        )?;

        let mut out = vec![0u8; total_usize];
        let mut out_pos = 0usize;
        for span in spans {
            let start = span.file_offset as usize;
            let end = start + span.csize;
            let dst = &mut out[out_pos..out_pos + span.usize_];
            if span.csize == span.usize_ {
                dst.copy_from_slice(&payload[start..end]);
                metrics.uncompressed_chunks += 1;
            } else {
                let td = Instant::now();
                decompressor.decompress(spec.compression_type, spec.chunk_size, &payload[start..end], dst)?;
                metrics.decompress_time += td.elapsed();
                metrics.chunks_decoded += 1;
            }
            out_pos += span.usize_;
        }
        return Ok((out, metrics));
    }

    // Large non-solid resource: read chunk table once, then stream chunks into a single reusable cbuf.
    let mut table_bytes = vec![0u8; chunk_table_size];
    if chunk_table_size > 0 {
        let t0 = Instant::now();
        source.read_exact_at(spec.offset_in_wim, &mut table_bytes)?;
        metrics.read_time += t0.elapsed();
    }
    let payload_base = spec.offset_in_wim + chunk_table_size as u64;
    let payload_len = spec.size_in_wim - chunk_table_size as u64;
    let spans = parse_non_solid_chunk_table(
        &table_bytes,
        entry_size,
        num_chunks as usize,
        spec.uncompressed_size,
        spec.chunk_size,
        payload_base,
        payload_len,
    )?;

    let mut out = vec![0u8; total_usize];
    let mut cbuf = Vec::new();
    let mut out_pos = 0usize;
    for span in spans {
        let dst = &mut out[out_pos..out_pos + span.usize_];
        if span.csize == span.usize_ {
            let t0 = Instant::now();
            source.read_exact_at(span.file_offset, dst)?;
            metrics.read_time += t0.elapsed();
            metrics.uncompressed_chunks += 1;
        } else {
            cbuf.resize(span.csize, 0);
            let t0 = Instant::now();
            source.read_exact_at(span.file_offset, &mut cbuf)?;
            metrics.read_time += t0.elapsed();

            let td = Instant::now();
            decompressor.decompress(spec.compression_type, spec.chunk_size, &cbuf, dst)?;
            metrics.decompress_time += td.elapsed();
            metrics.chunks_decoded += 1;
        }
        metrics.compressed_bytes_read += span.csize as u64;
        out_pos += span.usize_;
    }
    metrics.compressed_bytes_read += chunk_table_size as u64;

    Ok((out, metrics))
}

/// Streams a non-solid resource chunk-by-chunk, invoking `on_chunk(uncompressed_offset, chunk_bytes)`.
pub fn stream_non_solid_resource_with<F>(
    source: &dyn ReadAt,
    spec: &ResourceSpec,
    decompressor: &mut dyn Decompressor,
    mut on_chunk: F,
) -> Result<ResourceReadMetrics>
where
    F: FnMut(u64, &[u8]) -> Result<()>,
{
    if spec.is_solid {
        return Err(WimError::InvalidResource("expected non-solid resource"));
    }
    if spec.uncompressed_size == 0 {
        return Ok(ResourceReadMetrics::default());
    }

    let mut metrics = ResourceReadMetrics::default();
    if !spec.is_compressed() {
        let buf_len = (spec.uncompressed_size.min(PLAIN_STREAM_BUF_SIZE as u64)) as usize;
        let mut buf = vec![0u8; buf_len];
        let mut pos = 0u64;
        while pos < spec.uncompressed_size {
            let take = ((spec.uncompressed_size - pos).min(buf_len as u64)) as usize;
            let t0 = Instant::now();
            source.read_exact_at(spec.offset_in_wim + pos, &mut buf[..take])?;
            metrics.read_time += t0.elapsed();
            metrics.compressed_bytes_read += take as u64;
            metrics.uncompressed_chunks += 1;
            on_chunk(pos, &buf[..take])?;
            pos += take as u64;
        }
        return Ok(metrics);
    }

    if spec.is_pipable {
        return stream_pipable_non_solid_with(source, spec, decompressor, on_chunk);
    }

    let num_chunks = spec.num_chunks();
    let entry_size: usize = if spec.uncompressed_size <= u32::MAX as u64 { 4 } else { 8 };
    let num_entries =
        usize::try_from(num_chunks - 1).map_err(|_| WimError::InvalidChunk("too many chunks"))?;
    let chunk_table_size = num_entries
        .checked_mul(entry_size)
        .ok_or(WimError::InvalidChunk("chunk table size overflow"))?;

    if spec.size_in_wim < chunk_table_size as u64 {
        return Err(WimError::InvalidChunk("resource smaller than chunk table"));
    }

    let mut ubuf = vec![0u8; spec.chunk_size as usize];
    if spec.size_in_wim <= COALESCE_NON_SOLID_MAX_BYTES {
        let total_disk = spec.size_in_wim as usize;
        let mut raw = vec![0u8; total_disk];
        let t0 = Instant::now();
        source.read_exact_at(spec.offset_in_wim, &mut raw)?;
        metrics.read_time += t0.elapsed();
        metrics.compressed_bytes_read = spec.size_in_wim;

        let (table_bytes, payload) = raw.split_at(chunk_table_size);
        let spans = parse_non_solid_chunk_table(
            table_bytes,
            entry_size,
            num_chunks as usize,
            spec.uncompressed_size,
            spec.chunk_size,
            0,
            payload.len() as u64,
        )?;

        let mut out_pos = 0u64;
        for span in spans {
            let start = span.file_offset as usize;
            let end = start + span.csize;
            if span.csize == span.usize_ {
                metrics.uncompressed_chunks += 1;
                on_chunk(out_pos, &payload[start..end])?;
            } else {
                let td = Instant::now();
                decompressor.decompress(
                    spec.compression_type,
                    spec.chunk_size,
                    &payload[start..end],
                    &mut ubuf[..span.usize_],
                )?;
                metrics.decompress_time += td.elapsed();
                metrics.chunks_decoded += 1;
                on_chunk(out_pos, &ubuf[..span.usize_])?;
            }
            out_pos += span.usize_ as u64;
        }
        return Ok(metrics);
    }

    let mut table_bytes = vec![0u8; chunk_table_size];
    if chunk_table_size > 0 {
        let t0 = Instant::now();
        source.read_exact_at(spec.offset_in_wim, &mut table_bytes)?;
        metrics.read_time += t0.elapsed();
    }
    let payload_base = spec.offset_in_wim + chunk_table_size as u64;
    let payload_len = spec.size_in_wim - chunk_table_size as u64;
    let spans = parse_non_solid_chunk_table(
        &table_bytes,
        entry_size,
        num_chunks as usize,
        spec.uncompressed_size,
        spec.chunk_size,
        payload_base,
        payload_len,
    )?;

    let mut cbuf = Vec::new();
    let mut out_pos = 0u64;
    for span in spans {
        let dst = &mut ubuf[..span.usize_];
        if span.csize == span.usize_ {
            let t0 = Instant::now();
            source.read_exact_at(span.file_offset, dst)?;
            metrics.read_time += t0.elapsed();
            metrics.uncompressed_chunks += 1;
        } else {
            cbuf.resize(span.csize, 0);
            let t0 = Instant::now();
            source.read_exact_at(span.file_offset, &mut cbuf)?;
            metrics.read_time += t0.elapsed();

            let td = Instant::now();
            decompressor.decompress(spec.compression_type, spec.chunk_size, &cbuf, dst)?;
            metrics.decompress_time += td.elapsed();
            metrics.chunks_decoded += 1;
        }
        metrics.compressed_bytes_read += span.csize as u64;
        on_chunk(out_pos, dst)?;
        out_pos += span.usize_ as u64;
    }
    metrics.compressed_bytes_read += chunk_table_size as u64;

    Ok(metrics)
}

fn read_pipable_non_solid(
    source: &dyn ReadAt,
    spec: &ResourceSpec,
    decompressor: &mut dyn Decompressor,
) -> Result<(Vec<u8>, ResourceReadMetrics)> {
    let total_usize = usize::try_from(spec.uncompressed_size)
        .map_err(|_| WimError::InvalidResource("resource exceeds address space"))?;
    let mut out = vec![0u8; total_usize];
    let metrics = stream_pipable_non_solid_with(source, spec, decompressor, |pos, chunk| {
        let start = pos as usize;
        out[start..start + chunk.len()].copy_from_slice(chunk);
        Ok(())
    })?;
    Ok((out, metrics))
}

fn stream_pipable_non_solid_with<F>(
    source: &dyn ReadAt,
    spec: &ResourceSpec,
    decompressor: &mut dyn Decompressor,
    mut on_chunk: F,
) -> Result<ResourceReadMetrics>
where
    F: FnMut(u64, &[u8]) -> Result<()>,
{
    // Seekable pipable resources place `pwm_chunk_hdr` (4B) before each chunk and chunk table at the end.
    let num_chunks = spec.num_chunks();
    let num_chunks_usize =
        usize::try_from(num_chunks).map_err(|_| WimError::InvalidChunk("too many chunks"))?;
    let entry_size: usize = if spec.uncompressed_size <= u32::MAX as u64 { 4 } else { 8 };
    let num_entries = num_chunks_usize
        .checked_sub(1)
        .ok_or(WimError::InvalidChunk("empty pipable resource"))?;
    let chunk_table_size = num_entries
        .checked_mul(entry_size)
        .ok_or(WimError::InvalidChunk("pipable chunk table overflow"))?;
    let total_pwm_hdrs = num_chunks_usize
        .checked_mul(4)
        .ok_or(WimError::InvalidChunk("pipable chunk header overflow"))?;
    let min_bytes = (chunk_table_size as u64)
        .checked_add(total_pwm_hdrs as u64)
        .ok_or(WimError::InvalidChunk("pipable size overflow"))?;
    if spec.size_in_wim < min_bytes {
        return Err(WimError::InvalidChunk("pipable resource too small"));
    }

    let table_offset = spec.offset_in_wim + spec.size_in_wim - chunk_table_size as u64;
    let mut table_bytes = vec![0u8; chunk_table_size];
    let mut metrics = ResourceReadMetrics::default();
    if chunk_table_size > 0 {
        let t0 = Instant::now();
        source.read_exact_at(table_offset, &mut table_bytes)?;
        metrics.read_time += t0.elapsed();
    }

    let mut offsets = Vec::with_capacity(num_chunks_usize + 1);
    offsets.push(0u64);
    for idx in 0..num_entries {
        let off = read_chunk_entry(&table_bytes, idx, entry_size);
        offsets.push(off);
    }
    let payload_without_hdrs = spec.size_in_wim - min_bytes;
    offsets.push(payload_without_hdrs);

    let mut ubuf = vec![0u8; spec.chunk_size as usize];
    let mut cbuf = Vec::new();
    let mut out_pos = 0u64;
    let mut cur_file_off = spec.offset_in_wim;

    for i in 0..num_chunks_usize {
        let usize_ =
            chunk_uncompressed_size(i as u64, num_chunks, spec.uncompressed_size, spec.chunk_size);
        let csize_u64 = offsets[i + 1]
            .checked_sub(offsets[i])
            .ok_or(WimError::InvalidChunk("non-monotonic pipable chunk offsets"))?;
        let csize =
            usize::try_from(csize_u64).map_err(|_| WimError::InvalidChunk("chunk too large"))?;
        if csize == 0 || csize > usize_ {
            return Err(WimError::InvalidChunk("invalid pipable chunk size"));
        }
        cur_file_off += 4; // skip pwm_chunk_hdr
        let dst = &mut ubuf[..usize_];
        if csize == usize_ {
            let t0 = Instant::now();
            source.read_exact_at(cur_file_off, dst)?;
            metrics.read_time += t0.elapsed();
            metrics.uncompressed_chunks += 1;
        } else {
            cbuf.resize(csize, 0);
            let t0 = Instant::now();
            source.read_exact_at(cur_file_off, &mut cbuf)?;
            metrics.read_time += t0.elapsed();

            let td = Instant::now();
            decompressor.decompress(spec.compression_type, spec.chunk_size, &cbuf, dst)?;
            metrics.decompress_time += td.elapsed();
            metrics.chunks_decoded += 1;
        }
        on_chunk(out_pos, dst)?;
        metrics.compressed_bytes_read += 4 + csize as u64;
        cur_file_off += csize as u64;
        out_pos += usize_ as u64;
    }
    metrics.compressed_bytes_read += chunk_table_size as u64;

    Ok(metrics)
}

/// Streams every chunk of a solid resource in strict chunk index order `0..num_chunks` to `on_chunk`.
///
/// When `threads > 1`, spawns a bounded pipeline (`reader -> N decompressors -> in-order consumer`)
/// with preallocated buffer recycling so peak memory stays bounded to `(threads + 1) * chunk_size`.
pub fn stream_solid_resource<F>(
    source: &dyn ReadAt,
    spec: &ResourceSpec,
    threads: usize,
    on_chunk: F,
) -> Result<ResourceReadMetrics>
where
    F: FnMut(u64, u64, &[u8]) -> Result<()>,
{
    stream_solid_resource_filtered(source, spec, threads, None, None, on_chunk)
}

/// Streams needed chunks of a solid resource in ascending chunk order with an optional memory cap.
pub fn stream_solid_resource_filtered<F>(
    source: &dyn ReadAt,
    spec: &ResourceSpec,
    threads: usize,
    max_in_flight: Option<usize>,
    needed_chunks: Option<&[bool]>,
    on_chunk: F,
) -> Result<ResourceReadMetrics>
where
    F: FnMut(u64, u64, &[u8]) -> Result<()>,
{
    stream_solid_resource_with_setup(
        source,
        spec,
        threads,
        max_in_flight,
        needed_chunks,
        || Ok(()),
        on_chunk,
    )
}

/// Streams needed chunks of a solid resource while overlapping `before_consume` with
/// background prefetching and decompression before the first `on_chunk` callback runs.
pub(crate) fn stream_solid_resource_with_setup<FSetup, FChunk>(
    source: &dyn ReadAt,
    spec: &ResourceSpec,
    threads: usize,
    max_in_flight: Option<usize>,
    needed_chunks: Option<&[bool]>,
    before_consume: FSetup,
    mut on_chunk: FChunk,
) -> Result<ResourceReadMetrics>
where
    FSetup: FnOnce() -> Result<()>,
    FChunk: FnMut(u64, u64, &[u8]) -> Result<()>,
{
    if !spec.is_solid {
        return Err(WimError::InvalidResource("expected solid resource"));
    }
    if spec.uncompressed_size == 0 {
        before_consume()?;
        return Ok(ResourceReadMetrics::default());
    }

    let num_chunks = spec.num_chunks();
    let num_chunks_usize =
        usize::try_from(num_chunks).map_err(|_| WimError::InvalidChunk("too many solid chunks"))?;
    if let Some(mask) = needed_chunks {
        if mask.len() != num_chunks_usize {
            return Err(WimError::InvalidChunk(
                "solid chunk filter length mismatch",
            ));
        }
    }
    let chunk_table_bytes_len = num_chunks_usize
        .checked_mul(4)
        .ok_or(WimError::InvalidChunk("solid chunk table overflow"))?;
    let chunk_table_full_size = ALT_CHUNK_TABLE_HEADER_SIZE as u64 + chunk_table_bytes_len as u64;
    if spec.size_in_wim < chunk_table_full_size {
        return Err(WimError::InvalidChunk("solid resource smaller than chunk table"));
    }

    let mut raw_table = vec![0u8; chunk_table_bytes_len];
    let t_tbl = Instant::now();
    source.read_exact_at(
        spec.offset_in_wim + ALT_CHUNK_TABLE_HEADER_SIZE as u64,
        &mut raw_table,
    )?;
    let table_read_time = t_tbl.elapsed();

    let payload_base = spec.offset_in_wim + chunk_table_full_size;
    let payload_limit = payload_base + (spec.size_in_wim - chunk_table_full_size);
    let mut spans = Vec::with_capacity(num_chunks_usize);
    let mut chunk_uoffs = Vec::with_capacity(num_chunks_usize);
    let mut cur_off = payload_base;
    let mut cur_uoff = 0u64;

    for i in 0..num_chunks_usize {
        let csize = u32::from_le_bytes(raw_table[i * 4..i * 4 + 4].try_into().unwrap()) as usize;
        let usize_ =
            chunk_uncompressed_size(i as u64, num_chunks, spec.uncompressed_size, spec.chunk_size);
        if csize == 0 || csize > usize_ {
            return Err(WimError::InvalidChunk("invalid solid chunk compressed size"));
        }
        let next_off = cur_off
            .checked_add(csize as u64)
            .ok_or(WimError::InvalidChunk("solid chunk offset overflow"))?;
        if next_off > payload_limit {
            return Err(WimError::InvalidChunk("solid chunk table exceeds size_in_wim"));
        }
        spans.push(ChunkSpan {
            file_offset: cur_off,
            csize,
            usize_,
        });
        chunk_uoffs.push(cur_uoff);
        cur_off = next_off;
        cur_uoff += usize_ as u64;
    }

    let needed_indices: Vec<usize> = match needed_chunks {
        Some(mask) => mask
            .iter()
            .enumerate()
            .filter_map(|(i, &keep)| keep.then_some(i))
            .collect(),
        None => (0..num_chunks_usize).collect(),
    };
    if needed_indices.is_empty() {
        before_consume()?;
        return Ok(ResourceReadMetrics {
            read_time: table_read_time,
            compressed_bytes_read: chunk_table_full_size,
            ..Default::default()
        });
    }

    let chunk_size_usize = spec.chunk_size as usize;
    let worker_count = threads.max(1).min(needed_indices.len());
    let needed_ranges: Vec<(u64, usize)> = needed_indices
        .iter()
        .map(|&idx| (spans[idx].file_offset, spans[idx].csize))
        .collect();

    if worker_count == 1 || needed_indices.len() == 1 {
        let mut metrics = ResourceReadMetrics {
            read_time: table_read_time,
            compressed_bytes_read: chunk_table_full_size,
            ..Default::default()
        };
        let mut decompressor = MsCompressDecompressor::new();
        let mut ubuf = vec![0u8; chunk_size_usize];
        let mut cbuf = Vec::new();
        let prefetcher = if needed_indices.len() > 1 {
            source.prefetch_ranges(needed_ranges, max_in_flight.unwrap_or(4).max(1))
        } else {
            None
        };
        if let Err(e) = before_consume() {
            if let Some(cancel) = prefetcher.as_ref().and_then(|p| p.cancel_handle()) {
                cancel();
            }
            return Err(e);
        }

        for &idx in &needed_indices {
            let span = spans[idx];
            ubuf.resize(span.usize_, 0);
            if let Some(pf) = &prefetcher {
                let t0 = Instant::now();
                let chunk_bytes = pf.next().ok_or(WimError::UnexpectedEof)??;
                metrics.read_time += t0.elapsed();
                if chunk_bytes.len() != span.csize {
                    return Err(WimError::UnexpectedEof);
                }
                if span.csize == span.usize_ {
                    ubuf.copy_from_slice(&chunk_bytes);
                    metrics.uncompressed_chunks += 1;
                } else {
                    let td = Instant::now();
                    decompressor.decompress(
                        spec.compression_type,
                        spec.chunk_size,
                        &chunk_bytes,
                        &mut ubuf,
                    )?;
                    metrics.decompress_time += td.elapsed();
                    metrics.chunks_decoded += 1;
                }
            } else if span.csize == span.usize_ {
                let t0 = Instant::now();
                source.read_exact_at(span.file_offset, &mut ubuf)?;
                metrics.read_time += t0.elapsed();
                metrics.uncompressed_chunks += 1;
            } else {
                cbuf.resize(span.csize, 0);
                let t0 = Instant::now();
                source.read_exact_at(span.file_offset, &mut cbuf)?;
                metrics.read_time += t0.elapsed();

                let td = Instant::now();
                decompressor.decompress(spec.compression_type, spec.chunk_size, &cbuf, &mut ubuf)?;
                metrics.decompress_time += td.elapsed();
                metrics.chunks_decoded += 1;
            }
            metrics.compressed_bytes_read += span.csize as u64;
            on_chunk(idx as u64, chunk_uoffs[idx], &ubuf)?;
        }
        return Ok(metrics);
    }

    // Parallel pipeline: bounded in-flight buffer tokens prevent unbounded RAM growth and deadlocks.
    let in_flight = (worker_count + 1)
        .min(needed_indices.len())
        .min(max_in_flight.unwrap_or(usize::MAX).max(1));
    let prefetcher = source.prefetch_ranges(needed_ranges, in_flight);
    let cancel_prefetch = prefetcher.as_ref().and_then(|p| p.cancel_handle());
    let (free_buf_tx, free_buf_rx) = chan::unbounded::<Vec<u8>>();
    for _ in 0..in_flight {
        let _ = free_buf_tx.send(vec![0u8; chunk_size_usize]);
    }

    struct WorkItem {
        order_pos: usize,
        chunk_idx: usize,
        span: ChunkSpan,
        cbuf: Vec<u8>,
        ubuf: Vec<u8>,
    }
    struct DoneItem {
        order_pos: usize,
        chunk_idx: usize,
        ubuf: Vec<u8>,
        decoded: bool,
        uncompressed: bool,
        decompress_time: Duration,
    }

    let (work_tx, work_rx) = chan::unbounded::<WorkItem>();
    let (done_tx, done_rx) = chan::unbounded::<Result<DoneItem>>();
    let abort = AtomicBool::new(false);

    let (metrics, reader_res) = std::thread::scope(|s| {
        let reader_done_tx = done_tx.clone();
        let abort_ref = &abort;
        let spans_ref = &spans;
        let needed_ref = &needed_indices;
        let reader_handle = s.spawn(move || -> Result<(Duration, u64)> {
            let mut total_read_time = table_read_time;
            let mut total_bytes_read = chunk_table_full_size;

            for (order_pos, &chunk_idx) in needed_ref.iter().enumerate() {
                if abort_ref.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut ubuf) = free_buf_rx.recv() else {
                    break;
                };
                if abort_ref.load(Ordering::Relaxed) {
                    break;
                }

                let span = spans_ref[chunk_idx];
                ubuf.resize(span.usize_, 0);
                let cbuf = if let Some(pf) = &prefetcher {
                    let t0 = Instant::now();
                    let next_res = match pf.next() {
                        Some(r) => r,
                        None => Err(WimError::UnexpectedEof),
                    };
                    let chunk_bytes = match next_res {
                        Ok(b) if b.len() == span.csize => b,
                        Ok(_) => {
                            abort_ref.store(true, Ordering::Relaxed);
                            let _ = reader_done_tx.send(Err(WimError::UnexpectedEof));
                            return Ok((total_read_time, total_bytes_read));
                        }
                        Err(e) => {
                            abort_ref.store(true, Ordering::Relaxed);
                            let _ = reader_done_tx.send(Err(e));
                            return Ok((total_read_time, total_bytes_read));
                        }
                    };
                    total_read_time += t0.elapsed();
                    if span.csize == span.usize_ {
                        ubuf.copy_from_slice(&chunk_bytes);
                        Vec::new()
                    } else {
                        chunk_bytes
                    }
                } else if span.csize == span.usize_ {
                    let t0 = Instant::now();
                    if let Err(e) = source.read_exact_at(span.file_offset, &mut ubuf) {
                        abort_ref.store(true, Ordering::Relaxed);
                        let _ = reader_done_tx.send(Err(e));
                        return Ok((total_read_time, total_bytes_read));
                    }
                    total_read_time += t0.elapsed();
                    Vec::new()
                } else {
                    let mut cbuf = vec![0u8; span.csize];
                    let t0 = Instant::now();
                    if let Err(e) = source.read_exact_at(span.file_offset, &mut cbuf) {
                        abort_ref.store(true, Ordering::Relaxed);
                        let _ = reader_done_tx.send(Err(e));
                        return Ok((total_read_time, total_bytes_read));
                    }
                    total_read_time += t0.elapsed();
                    cbuf
                };
                total_bytes_read += span.csize as u64;

                if work_tx
                    .send(WorkItem {
                        order_pos,
                        chunk_idx,
                        span,
                        cbuf,
                        ubuf,
                    })
                    .is_err()
                {
                    break;
                }
            }
            drop(work_tx);
            Ok((total_read_time, total_bytes_read))
        });

        for _ in 0..worker_count {
            let work_rx = work_rx.clone();
            let done_tx = done_tx.clone();
            let abort_ref = &abort;
            let ctype = spec.compression_type;
            let chunk_size = spec.chunk_size;
            s.spawn(move || {
                let mut decompressor = MsCompressDecompressor::new();
                while !abort_ref.load(Ordering::Relaxed) {
                    let Ok(mut item) = work_rx.recv() else {
                        break;
                    };
                    if abort_ref.load(Ordering::Relaxed) {
                        break;
                    }
                    if item.span.csize == item.span.usize_ {
                        if done_tx
                            .send(Ok(DoneItem {
                                order_pos: item.order_pos,
                                chunk_idx: item.chunk_idx,
                                ubuf: item.ubuf,
                                decoded: false,
                                uncompressed: true,
                                decompress_time: Duration::ZERO,
                            }))
                            .is_err()
                        {
                            break;
                        }
                    } else {
                        let td = Instant::now();
                        let res = decompressor.decompress(
                            ctype,
                            chunk_size,
                            &item.cbuf,
                            &mut item.ubuf,
                        );
                        let elapsed = td.elapsed();
                        drop(item.cbuf);
                        match res {
                            Ok(()) => {
                                if done_tx
                                    .send(Ok(DoneItem {
                                        order_pos: item.order_pos,
                                        chunk_idx: item.chunk_idx,
                                        ubuf: item.ubuf,
                                        decoded: true,
                                        uncompressed: false,
                                        decompress_time: elapsed,
                                    }))
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(e) => {
                                abort_ref.store(true, Ordering::Relaxed);
                                let _ = done_tx.send(Err(e));
                                break;
                            }
                        }
                    }
                }
            });
        }
        drop(work_rx);
        drop(done_tx);

        if let Err(e) = before_consume() {
            abort.store(true, Ordering::Relaxed);
            if let Some(cancel) = &cancel_prefetch {
                cancel();
            }
            drop(free_buf_tx);
            drop(done_rx);
            let _ = reader_handle.join();
            return (ResourceReadMetrics::default(), Err(e));
        }

        let mut metrics = ResourceReadMetrics::default();
        let mut pending: BTreeMap<usize, DoneItem> = BTreeMap::new();
        let mut next_order = 0usize;
        let total_needed = needed_indices.len();
        let mut consumer_err: Option<WimError> = None;

        'consume: while next_order < total_needed {
            match done_rx.recv() {
                Ok(Ok(done)) => {
                    pending.insert(done.order_pos, done);
                    while let Some(ready) = pending.remove(&next_order) {
                        if ready.decoded {
                            metrics.chunks_decoded += 1;
                        }
                        if ready.uncompressed {
                            metrics.uncompressed_chunks += 1;
                        }
                        metrics.decompress_time += ready.decompress_time;

                        if let Err(e) =
                            on_chunk(ready.chunk_idx as u64, chunk_uoffs[ready.chunk_idx], &ready.ubuf)
                        {
                            abort.store(true, Ordering::Relaxed);
                            if let Some(cancel) = &cancel_prefetch {
                                cancel();
                            }
                            consumer_err = Some(e);
                            break 'consume;
                        }
                        let _ = free_buf_tx.send(ready.ubuf);
                        next_order += 1;
                    }
                }
                Ok(Err(e)) => {
                    abort.store(true, Ordering::Relaxed);
                    if let Some(cancel) = &cancel_prefetch {
                        cancel();
                    }
                    consumer_err = Some(e);
                    break;
                }
                Err(_) => break,
            }
        }

        // Drop channels inside scope so reader/workers wake and exit cleanly before scope joins.
        drop(pending);
        drop(free_buf_tx);
        drop(done_rx);

        let reader_res = match reader_handle.join() {
            Ok(Ok((read_time, bytes_read))) => {
                metrics.read_time = read_time;
                metrics.compressed_bytes_read = bytes_read;
                Ok(())
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(WimError::Decompression("reader thread panicked".into())),
        };

        if let Some(e) = consumer_err {
            return (metrics, Err(e));
        }
        (metrics, reader_res)
    });

    reader_res?;
    Ok(metrics)
}

pub(crate) fn parse_non_solid_chunk_table(
    table_bytes: &[u8],
    entry_size: usize,
    num_chunks: usize,
    res_usize: u64,
    chunk_size: u32,
    payload_base: u64,
    payload_len: u64,
) -> Result<Vec<ChunkSpan>> {
    let mut offsets = Vec::with_capacity(num_chunks + 1);
    offsets.push(0u64);
    for idx in 0..(num_chunks - 1) {
        let off = read_chunk_entry(table_bytes, idx, entry_size);
        if off < *offsets.last().unwrap() || off > payload_len {
            return Err(WimError::InvalidChunk("invalid non-solid chunk offset"));
        }
        offsets.push(off);
    }
    offsets.push(payload_len);

    let mut spans = Vec::with_capacity(num_chunks);
    for i in 0..num_chunks {
        let usize_ = chunk_uncompressed_size(i as u64, num_chunks as u64, res_usize, chunk_size);
        let csize_u64 = offsets[i + 1] - offsets[i];
        let csize = usize::try_from(csize_u64).map_err(|_| WimError::InvalidChunk("chunk too large"))?;
        if csize == 0 || csize > usize_ {
            return Err(WimError::InvalidChunk("invalid non-solid chunk size"));
        }
        spans.push(ChunkSpan {
            file_offset: payload_base + offsets[i],
            csize,
            usize_,
        });
    }
    Ok(spans)
}

pub(crate) fn read_chunk_entry(table_bytes: &[u8], idx: usize, entry_size: usize) -> u64 {
    let off = idx * entry_size;
    if entry_size == 4 {
        u32::from_le_bytes(table_bytes[off..off + 4].try_into().unwrap()) as u64
    } else {
        u64::from_le_bytes(table_bytes[off..off + 8].try_into().unwrap())
    }
}

pub(crate) fn chunk_uncompressed_size(chunk_idx: u64, num_chunks: u64, res_usize: u64, chunk_size: u32) -> usize {
    let cs = chunk_size as u64;
    if chunk_idx + 1 == num_chunks {
        let rem = res_usize & (cs - 1);
        if rem != 0 {
            return rem as usize;
        }
    }
    chunk_size as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn solid_setup_runs_before_chunks_and_aborts_cleanly_on_err() {
        let mut solid_buf = Vec::new();
        solid_buf.extend_from_slice(&[0u8; 16]);
        solid_buf.extend_from_slice(&4u32.to_le_bytes());
        solid_buf.extend_from_slice(&4u32.to_le_bytes());
        solid_buf.extend_from_slice(&4u32.to_le_bytes());
        solid_buf.extend_from_slice(b"AAAA");
        solid_buf.extend_from_slice(b"BBBB");
        solid_buf.extend_from_slice(b"CCCC");
        let spec = ResourceSpec {
            offset_in_wim: 0,
            size_in_wim: solid_buf.len() as u64,
            uncompressed_size: 12,
            compression_type: CompressionType::Lzms,
            chunk_size: 4,
            is_solid: true,
            is_pipable: false,
        };

        let events = Mutex::new(Vec::<String>::new());
        let mut chunks = Vec::new();
        stream_solid_resource_with_setup(
            &solid_buf,
            &spec,
            2,
            Some(2),
            None,
            || {
                events.lock().unwrap().push("setup".into());
                Ok(())
            },
            |idx, uoff, data| {
                events.lock().unwrap().push(format!("chunk:{idx}"));
                chunks.push((idx, uoff, data.to_vec()));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            vec!["setup", "chunk:0", "chunk:1", "chunk:2"]
        );
        assert_eq!(
            chunks,
            vec![
                (0, 0, b"AAAA".to_vec()),
                (1, 4, b"BBBB".to_vec()),
                (2, 8, b"CCCC".to_vec()),
            ]
        );

        for threads in [1usize, 2] {
            let mut saw_chunk = false;
            let err = stream_solid_resource_with_setup(
                &solid_buf,
                &spec,
                threads,
                Some(2),
                None,
                || Err(WimError::Apply("setup aborted".into())),
                |_idx, _uoff, _data| {
                    saw_chunk = true;
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(!saw_chunk);
            assert!(err.to_string().contains("setup aborted"));
        }
    }
}
