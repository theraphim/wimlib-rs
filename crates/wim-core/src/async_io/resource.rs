use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use crossbeam_channel as chan;
use futures_util::future::Either;
use futures_util::stream::{FuturesOrdered, StreamExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::blob_table::ALT_CHUNK_TABLE_HEADER_SIZE;
use crate::codec::{CompressionType, Decompressor, MsCompressDecompressor};
use crate::error::{Result, WimError};
use crate::resource::{
    COALESCE_NON_SOLID_MAX_BYTES, ChunkSpan, PLAIN_STREAM_BUF_SIZE, ResourceReadMetrics,
    ResourceSpec, chunk_uncompressed_size, parse_non_solid_chunk_table, read_chunk_entry,
};

use super::BoxFuture;
use super::source::AsyncReadAt;

/// Uncompressed chunk size threshold above which decompression is offloaded via `spawn_blocking`.
const BLOCKING_DECOMPRESS_THRESHOLD: usize = 256 * 1024;

struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<T> Future for AbortOnDrop<T> {
    type Output = std::result::Result<T, tokio::task::JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

async fn read_range_exact(source: &Arc<dyn AsyncReadAt>, offset: u64, len: usize) -> Result<Bytes> {
    if len == 0 {
        if offset > source.len() {
            return Err(WimError::UnexpectedEof);
        }
        return Ok(Bytes::new());
    }
    let bytes = source.read_range_at(offset, len).await?;
    if bytes.len() != len {
        return Err(WimError::UnexpectedEof);
    }
    Ok(bytes)
}

async fn run_cancellable<F: Future>(cancel: Option<&CancellationToken>, fut: F) -> Result<F::Output> {
    match cancel {
        Some(token) => token
            .run_until_cancelled(fut)
            .await
            .ok_or(WimError::Cancelled),
        None => Ok(fut.await),
    }
}

fn validate_compressed_chunk_size(spec: &ResourceSpec) -> Result<()> {
    if spec.chunk_size == 0 || !spec.chunk_size.is_power_of_two() {
        return Err(WimError::InvalidResource("invalid compressed chunk size"));
    }
    Ok(())
}

fn non_solid_chunk_table_layout(spec: &ResourceSpec) -> Result<(u64, usize, usize)> {
    validate_compressed_chunk_size(spec)?;
    let num_chunks = spec.num_chunks();
    let entry_size: usize = if spec.uncompressed_size <= u32::MAX as u64 {
        4
    } else {
        8
    };
    let num_entries = usize::try_from(num_chunks - 1)
        .map_err(|_| WimError::InvalidChunk("too many chunks"))?;
    let chunk_table_size = num_entries
        .checked_mul(entry_size)
        .ok_or(WimError::InvalidChunk("chunk table size overflow"))?;
    if spec.size_in_wim < chunk_table_size as u64 {
        return Err(WimError::InvalidChunk("resource smaller than chunk table"));
    }
    Ok((num_chunks, entry_size, chunk_table_size))
}

fn decompress_coalesced_spans(
    raw: &[u8],
    spans: &[ChunkSpan],
    ctype: CompressionType,
    chunk_size: u32,
    out: &mut [u8],
) -> Result<()> {
    let mut dec = MsCompressDecompressor::new();
    let mut out_pos = 0usize;
    for span in spans {
        let start = span.file_offset as usize;
        let end = start + span.csize;
        let dst = &mut out[out_pos..out_pos + span.usize_];
        if span.csize == span.usize_ {
            dst.copy_from_slice(&raw[start..end]);
        } else {
            dec.decompress(ctype, chunk_size, &raw[start..end], dst)?;
        }
        out_pos += span.usize_;
    }
    Ok(())
}

async fn decompress_chunk_maybe_blocking(
    mut dec: MsCompressDecompressor,
    ctype: CompressionType,
    chunk_size: u32,
    cbytes: Bytes,
    mut ubuf: Vec<u8>,
) -> Result<(MsCompressDecompressor, Vec<u8>, Duration)> {
    if ubuf.len() > BLOCKING_DECOMPRESS_THRESHOLD {
        let (dec, ubuf, res) = tokio::task::spawn_blocking(move || {
            let td = Instant::now();
            let res = dec.decompress(ctype, chunk_size, &cbytes, &mut ubuf);
            let elapsed = td.elapsed();
            (dec, ubuf, res.map(|()| elapsed))
        })
        .await
        .map_err(|e| WimError::Decompression(format!("decompression task failed: {e}")))?;
        let elapsed = res?;
        Ok((dec, ubuf, elapsed))
    } else {
        let td = Instant::now();
        dec.decompress(ctype, chunk_size, &cbytes, &mut ubuf)?;
        Ok((dec, ubuf, td.elapsed()))
    }
}

/// Reads an entire non-solid resource (compressed or uncompressed) asynchronously into a `Vec<u8>`.
pub async fn read_resource_to_vec_async(
    source: &Arc<dyn AsyncReadAt>,
    spec: &ResourceSpec,
) -> Result<Vec<u8>> {
    if spec.is_solid {
        return Err(WimError::InvalidResource("expected non-solid resource"));
    }
    if spec.uncompressed_size == 0 {
        return Ok(Vec::new());
    }

    let total_usize = usize::try_from(spec.uncompressed_size)
        .map_err(|_| WimError::InvalidResource("resource exceeds address space"))?;

    if !spec.is_compressed() {
        let bytes = read_range_exact(source, spec.offset_in_wim, total_usize).await?;
        return Ok(Vec::from(bytes));
    }

    if spec.is_pipable || spec.size_in_wim > COALESCE_NON_SOLID_MAX_BYTES {
        let mut out = vec![0u8; total_usize];
        stream_non_solid_resource_async(source, spec, &mut out, |buf, pos, chunk| {
            Box::pin(async move {
                let start = usize::try_from(pos)
                    .map_err(|_| WimError::InvalidResource("resource offset exceeds address space"))?;
                let end = start
                    .checked_add(chunk.len())
                    .ok_or(WimError::InvalidResource("resource chunk exceeds buffer"))?;
                let dst = buf
                    .get_mut(start..end)
                    .ok_or(WimError::InvalidResource("resource chunk out of bounds"))?;
                dst.copy_from_slice(chunk);
                Ok(())
            })
        })
        .await?;
        return Ok(out);
    }

    let (num_chunks, entry_size, chunk_table_size) = non_solid_chunk_table_layout(spec)?;
    let total_disk = spec.size_in_wim as usize;
    let raw = read_range_exact(source, spec.offset_in_wim, total_disk).await?;

    let (table_bytes, payload) = raw.split_at(chunk_table_size);
    let spans = parse_non_solid_chunk_table(
        table_bytes,
        entry_size,
        num_chunks as usize,
        spec.uncompressed_size,
        spec.chunk_size,
        chunk_table_size as u64,
        payload.len() as u64,
    )?;

    let ctype = spec.compression_type;
    let chunk_size = spec.chunk_size;
    if spec.uncompressed_size > BLOCKING_DECOMPRESS_THRESHOLD as u64 {
        tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let mut out = vec![0u8; total_usize];
            decompress_coalesced_spans(&raw, &spans, ctype, chunk_size, &mut out)?;
            Ok(out)
        })
        .await
        .map_err(|e| WimError::Decompression(format!("decompression task failed: {e}")))?
    } else {
        let mut out = vec![0u8; total_usize];
        decompress_coalesced_spans(&raw, &spans, ctype, chunk_size, &mut out)?;
        Ok(out)
    }
}

/// Streams a non-solid resource chunk-by-chunk, invoking `on_chunk(state, uncompressed_offset, chunk_bytes)`.
pub async fn stream_non_solid_resource_async<S, F>(
    source: &Arc<dyn AsyncReadAt>,
    spec: &ResourceSpec,
    state: &mut S,
    mut on_chunk: F,
) -> Result<ResourceReadMetrics>
where
    S: Send,
    F: for<'a> FnMut(&'a mut S, u64, &'a [u8]) -> BoxFuture<'a, Result<()>>,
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
        let mut pos = 0u64;
        while pos < spec.uncompressed_size {
            let take = ((spec.uncompressed_size - pos).min(buf_len as u64)) as usize;
            let t0 = Instant::now();
            let bytes = read_range_exact(source, spec.offset_in_wim + pos, take).await?;
            metrics.read_time += t0.elapsed();
            metrics.compressed_bytes_read += take as u64;
            metrics.uncompressed_chunks += 1;
            on_chunk(state, pos, &bytes).await?;
            pos += take as u64;
        }
        return Ok(metrics);
    }

    if spec.is_pipable {
        return stream_pipable_non_solid_async(source, spec, state, on_chunk).await;
    }

    let (num_chunks, entry_size, chunk_table_size) = non_solid_chunk_table_layout(spec)?;
    let mut dec = MsCompressDecompressor::new();
    let mut ubuf = Vec::new();

    if spec.size_in_wim <= COALESCE_NON_SOLID_MAX_BYTES {
        let total_disk = spec.size_in_wim as usize;
        let t0 = Instant::now();
        let raw = read_range_exact(source, spec.offset_in_wim, total_disk).await?;
        metrics.read_time += t0.elapsed();
        metrics.compressed_bytes_read = spec.size_in_wim;

        let (table_bytes, payload) = raw.split_at(chunk_table_size);
        let spans = parse_non_solid_chunk_table(
            table_bytes,
            entry_size,
            num_chunks as usize,
            spec.uncompressed_size,
            spec.chunk_size,
            chunk_table_size as u64,
            payload.len() as u64,
        )?;

        let mut out_pos = 0u64;
        for span in spans {
            let start = span.file_offset as usize;
            let end = start + span.csize;
            if span.csize == span.usize_ {
                metrics.uncompressed_chunks += 1;
                on_chunk(state, out_pos, &raw[start..end]).await?;
            } else {
                ubuf.resize(span.usize_, 0);
                let (next_dec, next_ubuf, dt) = decompress_chunk_maybe_blocking(
                    dec,
                    spec.compression_type,
                    spec.chunk_size,
                    raw.slice(start..end),
                    ubuf,
                )
                .await?;
                dec = next_dec;
                ubuf = next_ubuf;
                metrics.decompress_time += dt;
                metrics.chunks_decoded += 1;
                on_chunk(state, out_pos, &ubuf[..span.usize_]).await?;
            }
            out_pos += span.usize_ as u64;
        }
        return Ok(metrics);
    }

    stream_large_non_solid_async(
        source,
        spec,
        num_chunks,
        entry_size,
        chunk_table_size,
        state,
        on_chunk,
    )
    .await
}

async fn stream_large_non_solid_async<S, F>(
    source: &Arc<dyn AsyncReadAt>,
    spec: &ResourceSpec,
    num_chunks: u64,
    entry_size: usize,
    chunk_table_size: usize,
    state: &mut S,
    mut on_chunk: F,
) -> Result<ResourceReadMetrics>
where
    S: Send,
    F: for<'a> FnMut(&'a mut S, u64, &'a [u8]) -> BoxFuture<'a, Result<()>>,
{
    let mut metrics = ResourceReadMetrics::default();
    let table_bytes = if chunk_table_size > 0 {
        let t0 = Instant::now();
        let bytes = read_range_exact(source, spec.offset_in_wim, chunk_table_size).await?;
        metrics.read_time += t0.elapsed();
        bytes
    } else {
        Bytes::new()
    };

    let payload_base = spec
        .offset_in_wim
        .checked_add(chunk_table_size as u64)
        .ok_or(WimError::InvalidChunk("chunk payload offset overflow"))?;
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

    let mut dec = MsCompressDecompressor::new();
    let mut ubuf = Vec::new();
    let mut out_pos = 0u64;
    let prefetch = source.preferred_prefetch().max(1).min(spans.len().max(1));

    let mut in_flight: FuturesOrdered<AbortOnDrop<Result<Bytes>>> = FuturesOrdered::new();
    let mut next_spawn = 0usize;
    if prefetch > 1 {
        while next_spawn < prefetch {
            let span = spans[next_spawn];
            let src = Arc::clone(source);
            in_flight.push_back(AbortOnDrop(tokio::task::spawn(async move {
                read_range_exact(&src, span.file_offset, span.csize).await
            })));
            next_spawn += 1;
        }
    }

    for span in &spans {
        let t0 = Instant::now();
        let cbytes = if prefetch <= 1 {
            read_range_exact(source, span.file_offset, span.csize).await?
        } else {
            let bytes = in_flight
                .next()
                .await
                .ok_or(WimError::UnexpectedEof)?
                .map_err(|e| WimError::Io(io::Error::other(format!("range fetch task failed: {e}"))))??;
            if next_spawn < spans.len() {
                let next_span = spans[next_spawn];
                let src = Arc::clone(source);
                in_flight.push_back(AbortOnDrop(tokio::task::spawn(async move {
                    read_range_exact(&src, next_span.file_offset, next_span.csize).await
                })));
                next_spawn += 1;
            }
            bytes
        };
        metrics.read_time += t0.elapsed();

        if span.csize == span.usize_ {
            metrics.uncompressed_chunks += 1;
            on_chunk(state, out_pos, &cbytes).await?;
        } else {
            ubuf.resize(span.usize_, 0);
            let (next_dec, next_ubuf, dt) = decompress_chunk_maybe_blocking(
                dec,
                spec.compression_type,
                spec.chunk_size,
                cbytes,
                ubuf,
            )
            .await?;
            dec = next_dec;
            ubuf = next_ubuf;
            metrics.decompress_time += dt;
            metrics.chunks_decoded += 1;
            on_chunk(state, out_pos, &ubuf[..span.usize_]).await?;
        }
        metrics.compressed_bytes_read += span.csize as u64;
        out_pos += span.usize_ as u64;
    }

    metrics.compressed_bytes_read += chunk_table_size as u64;
    Ok(metrics)
}

async fn stream_pipable_non_solid_async<S, F>(
    source: &Arc<dyn AsyncReadAt>,
    spec: &ResourceSpec,
    state: &mut S,
    mut on_chunk: F,
) -> Result<ResourceReadMetrics>
where
    S: Send,
    F: for<'a> FnMut(&'a mut S, u64, &'a [u8]) -> BoxFuture<'a, Result<()>>,
{
    validate_compressed_chunk_size(spec)?;
    let num_chunks = spec.num_chunks();
    let num_chunks_usize =
        usize::try_from(num_chunks).map_err(|_| WimError::InvalidChunk("too many chunks"))?;
    let entry_size: usize = if spec.uncompressed_size <= u32::MAX as u64 {
        4
    } else {
        8
    };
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
    let mut metrics = ResourceReadMetrics::default();
    let table_bytes = if chunk_table_size > 0 {
        let t0 = Instant::now();
        let bytes = read_range_exact(source, table_offset, chunk_table_size).await?;
        metrics.read_time += t0.elapsed();
        bytes
    } else {
        Bytes::new()
    };

    let mut offsets = Vec::with_capacity(num_chunks_usize + 1);
    offsets.push(0u64);
    for idx in 0..num_entries {
        offsets.push(read_chunk_entry(&table_bytes, idx, entry_size));
    }
    let payload_without_hdrs = spec.size_in_wim - min_bytes;
    offsets.push(payload_without_hdrs);

    let mut dec = MsCompressDecompressor::new();
    let mut ubuf = Vec::new();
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
        let t0 = Instant::now();
        let cbytes = read_range_exact(source, cur_file_off, csize).await?;
        metrics.read_time += t0.elapsed();

        if csize == usize_ {
            metrics.uncompressed_chunks += 1;
            on_chunk(state, out_pos, &cbytes).await?;
        } else {
            ubuf.resize(usize_, 0);
            let (next_dec, next_ubuf, dt) = decompress_chunk_maybe_blocking(
                dec,
                spec.compression_type,
                spec.chunk_size,
                cbytes,
                ubuf,
            )
            .await?;
            dec = next_dec;
            ubuf = next_ubuf;
            metrics.decompress_time += dt;
            metrics.chunks_decoded += 1;
            on_chunk(state, out_pos, &ubuf[..usize_]).await?;
        }
        metrics.compressed_bytes_read += 4 + csize as u64;
        cur_file_off += csize as u64;
        out_pos += usize_ as u64;
    }
    metrics.compressed_bytes_read += chunk_table_size as u64;

    Ok(metrics)
}

/// Streams needed chunks of a solid resource asynchronously in ascending chunk index order.
///
/// Uses a bounded concurrent range-prefetch stage coupled with parallel OS decompression workers
/// and recycled chunk buffers so HTTP/2 pipelining overlaps I/O and CPU without blocking Tokio
/// executor threads or exceeding `max_in_flight`.
#[allow(clippy::too_many_arguments)]
pub async fn stream_solid_resource_async<S, F>(
    source: &Arc<dyn AsyncReadAt>,
    spec: &ResourceSpec,
    threads: usize,
    prefetch: usize,
    max_in_flight: Option<usize>,
    needed_chunks: Option<&[bool]>,
    cancel: Option<&CancellationToken>,
    state: &mut S,
    on_chunk: F,
) -> Result<ResourceReadMetrics>
where
    S: Send,
    F: for<'a> FnMut(&'a mut S, u64, u64, &'a [u8]) -> BoxFuture<'a, Result<()>>,
{
    if cancel.is_some_and(|c| c.is_cancelled()) {
        return Err(WimError::Cancelled);
    }
    if !spec.is_solid {
        return Err(WimError::InvalidResource("expected solid resource"));
    }
    if spec.uncompressed_size == 0 {
        return Ok(ResourceReadMetrics::default());
    }
    validate_compressed_chunk_size(spec)?;

    let num_chunks = spec.num_chunks();
    let num_chunks_usize =
        usize::try_from(num_chunks).map_err(|_| WimError::InvalidChunk("too many solid chunks"))?;
    if let Some(mask) = needed_chunks
        && mask.len() != num_chunks_usize
    {
        return Err(WimError::InvalidChunk("solid chunk filter length mismatch"));
    }

    let chunk_table_bytes_len = num_chunks_usize
        .checked_mul(4)
        .ok_or(WimError::InvalidChunk("solid chunk table overflow"))?;
    let chunk_table_full_size = ALT_CHUNK_TABLE_HEADER_SIZE as u64 + chunk_table_bytes_len as u64;
    if spec.size_in_wim < chunk_table_full_size {
        return Err(WimError::InvalidChunk("solid resource smaller than chunk table"));
    }

    let table_offset = spec
        .offset_in_wim
        .checked_add(ALT_CHUNK_TABLE_HEADER_SIZE as u64)
        .ok_or(WimError::InvalidChunk("solid chunk table offset overflow"))?;
    let t_tbl = Instant::now();
    let raw_table = run_cancellable(
        cancel,
        read_range_exact(source, table_offset, chunk_table_bytes_len),
    )
    .await??;
    let table_read_time = t_tbl.elapsed();

    let payload_base = spec
        .offset_in_wim
        .checked_add(chunk_table_full_size)
        .ok_or(WimError::InvalidChunk("solid payload base overflow"))?;
    let payload_limit = payload_base
        .checked_add(spec.size_in_wim - chunk_table_full_size)
        .ok_or(WimError::InvalidChunk("solid payload limit overflow"))?;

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
        return Ok(ResourceReadMetrics {
            read_time: table_read_time,
            compressed_bytes_read: chunk_table_full_size,
            ..Default::default()
        });
    }

    if needed_indices.len() == 1 {
        let idx = needed_indices[0];
        return stream_solid_single_chunk_async(
            source,
            spec,
            idx,
            spans[idx],
            chunk_uoffs[idx],
            table_read_time,
            chunk_table_full_size,
            cancel,
            state,
            on_chunk,
        )
        .await;
    }

    stream_solid_multi_chunk_async(
        source,
        spec,
        threads,
        prefetch,
        max_in_flight,
        &spans,
        &chunk_uoffs,
        &needed_indices,
        table_read_time,
        chunk_table_full_size,
        cancel,
        state,
        on_chunk,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn stream_solid_single_chunk_async<S, F>(
    source: &Arc<dyn AsyncReadAt>,
    spec: &ResourceSpec,
    chunk_idx: usize,
    span: ChunkSpan,
    chunk_uoff: u64,
    table_read_time: Duration,
    chunk_table_full_size: u64,
    cancel: Option<&CancellationToken>,
    state: &mut S,
    mut on_chunk: F,
) -> Result<ResourceReadMetrics>
where
    S: Send,
    F: for<'a> FnMut(&'a mut S, u64, u64, &'a [u8]) -> BoxFuture<'a, Result<()>>,
{
    let mut metrics = ResourceReadMetrics {
        read_time: table_read_time,
        compressed_bytes_read: chunk_table_full_size,
        ..Default::default()
    };

    let t0 = Instant::now();
    let cbytes = run_cancellable(cancel, read_range_exact(source, span.file_offset, span.csize)).await??;
    metrics.read_time += t0.elapsed();
    metrics.compressed_bytes_read += span.csize as u64;

    if span.csize == span.usize_ {
        metrics.uncompressed_chunks += 1;
        if cancel.is_some_and(|c| c.is_cancelled()) {
            return Err(WimError::Cancelled);
        }
        on_chunk(state, chunk_idx as u64, chunk_uoff, &cbytes).await?;
    } else {
        let ubuf = vec![0u8; span.usize_];
        let (_dec, ubuf, dt) = run_cancellable(
            cancel,
            decompress_chunk_maybe_blocking(
                MsCompressDecompressor::new(),
                spec.compression_type,
                spec.chunk_size,
                cbytes,
                ubuf,
            ),
        )
        .await??;
        metrics.decompress_time += dt;
        metrics.chunks_decoded += 1;
        if cancel.is_some_and(|c| c.is_cancelled()) {
            return Err(WimError::Cancelled);
        }
        on_chunk(state, chunk_idx as u64, chunk_uoff, &ubuf).await?;
    }

    Ok(metrics)
}

type PrefetchOutput = (
    usize,
    usize,
    ChunkSpan,
    Result<Bytes>,
    OwnedSemaphorePermit,
);

struct PrefetchedChunk {
    order_pos: usize,
    chunk_idx: usize,
    span: ChunkSpan,
    cbytes: Bytes,
    permit: OwnedSemaphorePermit,
}

enum ChunkPayload {
    Buf(Vec<u8>),
    Bytes(Bytes),
}

impl ChunkPayload {
    fn as_slice(&self) -> &[u8] {
        match self {
            ChunkPayload::Buf(v) => v,
            ChunkPayload::Bytes(b) => b,
        }
    }
}

struct WorkItem {
    order_pos: usize,
    chunk_idx: usize,
    span: ChunkSpan,
    cbytes: Bytes,
    ubuf: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

struct DoneItem {
    order_pos: usize,
    chunk_idx: usize,
    payload: ChunkPayload,
    recycled_buf: Option<Vec<u8>>,
    decoded: bool,
    uncompressed: bool,
    decompress_time: Duration,
    _permit: Option<OwnedSemaphorePermit>,
}

struct SolidPipelineGuard {
    abort: Arc<AtomicBool>,
    cancel: CancellationToken,
    prefetch_handle: Option<JoinHandle<()>>,
    dispatch_handle: Option<JoinHandle<(Duration, u64)>>,
}

impl Drop for SolidPipelineGuard {
    fn drop(&mut self) {
        self.abort.store(true, Ordering::Release);
        self.cancel.cancel();
        if let Some(h) = self.prefetch_handle.take() {
            h.abort();
        }
        if let Some(h) = self.dispatch_handle.take() {
            h.abort();
        }
    }
}

fn spawn_prefetch_chunk(
    source: &Arc<dyn AsyncReadAt>,
    cancel: &CancellationToken,
    order_pos: usize,
    chunk_idx: usize,
    span: ChunkSpan,
    permit: OwnedSemaphorePermit,
) -> AbortOnDrop<PrefetchOutput> {
    let src = Arc::clone(source);
    let cancel_task = cancel.clone();
    AbortOnDrop(tokio::task::spawn(async move {
        let res = cancel_task
            .run_until_cancelled(read_range_exact(&src, span.file_offset, span.csize))
            .await
            .unwrap_or(Err(WimError::Cancelled));
        (order_pos, chunk_idx, span, res, permit)
    }))
}

async fn run_prefetch_task(
    source: Arc<dyn AsyncReadAt>,
    ranges: Vec<(usize, usize, ChunkSpan)>,
    eff_prefetch: usize,
    inner_cancel: CancellationToken,
    abort: Arc<AtomicBool>,
    prefetched_tx: mpsc::UnboundedSender<PrefetchedChunk>,
    done_tx: mpsc::UnboundedSender<Result<DoneItem>>,
) {
    let prefetch_sem = Arc::new(Semaphore::new(eff_prefetch));
    let mut in_flight: FuturesOrdered<AbortOnDrop<PrefetchOutput>> = FuturesOrdered::new();
    let mut iter = ranges.into_iter().peekable();
    let mut pending_acquire: Option<
        BoxFuture<'static, std::result::Result<OwnedSemaphorePermit, tokio::sync::AcquireError>>,
    > = None;

    loop {
        if inner_cancel.is_cancelled() {
            break;
        }

        while pending_acquire.is_none() && iter.peek().is_some() {
            match Arc::clone(&prefetch_sem).try_acquire_owned() {
                Ok(permit) => {
                    if let Some((order_pos, chunk_idx, span)) = iter.next() {
                        in_flight.push_back(spawn_prefetch_chunk(
                            &source,
                            &inner_cancel,
                            order_pos,
                            chunk_idx,
                            span,
                            permit,
                        ));
                    }
                }
                Err(_) => {
                    pending_acquire = Some(Box::pin(Arc::clone(&prefetch_sem).acquire_owned()));
                    break;
                }
            }
        }

        if in_flight.is_empty() {
            if let Some(acq) = pending_acquire.take() {
                match inner_cancel.run_until_cancelled(acq).await {
                    Some(Ok(permit)) => {
                        if let Some((order_pos, chunk_idx, span)) = iter.next() {
                            in_flight.push_back(spawn_prefetch_chunk(
                                &source,
                                &inner_cancel,
                                order_pos,
                                chunk_idx,
                                span,
                                permit,
                            ));
                        }
                        continue;
                    }
                    _ => break,
                }
            } else {
                break;
            }
        }

        enum Step {
            Acquired(std::result::Result<OwnedSemaphorePermit, tokio::sync::AcquireError>),
            Fetched(Option<std::result::Result<PrefetchOutput, tokio::task::JoinError>>),
        }

        let step = if let Some(acq) = pending_acquire.take() {
            let next_fut = in_flight.next();
            match inner_cancel
                .run_until_cancelled(futures_util::future::select(acq, next_fut))
                .await
            {
                None => break,
                Some(Either::Left((acq_res, _))) => Step::Acquired(acq_res),
                Some(Either::Right((fetched_res, leftover_acq))) => {
                    pending_acquire = Some(leftover_acq);
                    Step::Fetched(fetched_res)
                }
            }
        } else {
            match inner_cancel.run_until_cancelled(in_flight.next()).await {
                None => break,
                Some(fetched_res) => Step::Fetched(fetched_res),
            }
        };

        match step {
            Step::Acquired(Ok(permit)) => {
                if let Some((order_pos, chunk_idx, span)) = iter.next() {
                    in_flight.push_back(spawn_prefetch_chunk(
                        &source,
                        &inner_cancel,
                        order_pos,
                        chunk_idx,
                        span,
                        permit,
                    ));
                }
            }
            Step::Acquired(Err(_)) => break,
            Step::Fetched(Some(Ok((order_pos, chunk_idx, span, Ok(cbytes), permit)))) => {
                if prefetched_tx
                    .send(PrefetchedChunk {
                        order_pos,
                        chunk_idx,
                        span,
                        cbytes,
                        permit,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Step::Fetched(Some(Ok((_, _, _, Err(e), _)))) => {
                abort.store(true, Ordering::Release);
                inner_cancel.cancel();
                let _ = done_tx.send(Err(e));
                break;
            }
            Step::Fetched(Some(Err(join_err))) => {
                if !join_err.is_cancelled() {
                    abort.store(true, Ordering::Release);
                    inner_cancel.cancel();
                    let _ = done_tx.send(Err(WimError::Io(io::Error::other(format!(
                        "prefetch range task failed: {join_err}"
                    )))));
                }
                break;
            }
            Step::Fetched(None) => break,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_dispatch_task(
    total_needed: usize,
    table_read_time: Duration,
    chunk_table_full_size: u64,
    inner_cancel: CancellationToken,
    mut prefetched_rx: mpsc::UnboundedReceiver<PrefetchedChunk>,
    mut free_buf_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    work_tx: chan::Sender<WorkItem>,
    done_tx: mpsc::UnboundedSender<Result<DoneItem>>,
) -> (Duration, u64) {
    let mut total_read_time = table_read_time;
    let mut total_bytes_read = chunk_table_full_size;
    let mut dispatched = 0usize;

    loop {
        let t0 = Instant::now();
        let Some(maybe_chunk) = inner_cancel.run_until_cancelled(prefetched_rx.recv()).await else {
            break;
        };
        let Some(chunk) = maybe_chunk else {
            if dispatched < total_needed && !inner_cancel.is_cancelled() {
                let _ = done_tx.send(Err(WimError::UnexpectedEof));
            }
            break;
        };
        total_read_time += t0.elapsed();
        total_bytes_read += chunk.span.csize as u64;
        dispatched += 1;

        let Some(ubuf) = inner_cancel
            .run_until_cancelled(free_buf_rx.recv())
            .await
            .flatten()
        else {
            break;
        };

        if chunk.span.csize == chunk.span.usize_ {
            if done_tx
                .send(Ok(DoneItem {
                    order_pos: chunk.order_pos,
                    chunk_idx: chunk.chunk_idx,
                    payload: ChunkPayload::Bytes(chunk.cbytes),
                    recycled_buf: Some(ubuf),
                    decoded: false,
                    uncompressed: true,
                    decompress_time: Duration::ZERO,
                    _permit: Some(chunk.permit),
                }))
                .is_err()
            {
                break;
            }
        } else if work_tx
            .send(WorkItem {
                order_pos: chunk.order_pos,
                chunk_idx: chunk.chunk_idx,
                span: chunk.span,
                cbytes: chunk.cbytes,
                ubuf,
                _permit: chunk.permit,
            })
            .is_err()
        {
            break;
        }
    }

    drop(work_tx);
    (total_read_time, total_bytes_read)
}

async fn join_workers(handles: Vec<std::thread::JoinHandle<()>>) -> Result<()> {
    if handles.is_empty() {
        return Ok(());
    }
    let panicked = tokio::task::spawn_blocking(move || {
        let mut any_panic = false;
        for h in handles {
            if h.join().is_err() {
                any_panic = true;
            }
        }
        any_panic
    })
    .await
    .map_err(|e| WimError::Decompression(format!("worker join task failed: {e}")))?;
    if panicked {
        return Err(WimError::Decompression(
            "decompression worker thread panicked".into(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn stream_solid_multi_chunk_async<S, F>(
    source: &Arc<dyn AsyncReadAt>,
    spec: &ResourceSpec,
    threads: usize,
    prefetch: usize,
    max_in_flight: Option<usize>,
    spans: &[ChunkSpan],
    chunk_uoffs: &[u64],
    needed_indices: &[usize],
    table_read_time: Duration,
    chunk_table_full_size: u64,
    cancel: Option<&CancellationToken>,
    state: &mut S,
    mut on_chunk: F,
) -> Result<ResourceReadMetrics>
where
    S: Send,
    F: for<'a> FnMut(&'a mut S, u64, u64, &'a [u8]) -> BoxFuture<'a, Result<()>>,
{
    let total_needed = needed_indices.len();
    let eff_threads = threads.max(1).min(total_needed);
    let in_flight_limit = max_in_flight.unwrap_or(usize::MAX).max(1);
    let eff_prefetch = prefetch
        .max(source.preferred_prefetch())
        .max(1)
        .min(total_needed)
        .min(in_flight_limit);
    let pool_cap = (eff_threads + 1).min(total_needed).min(in_flight_limit);

    let inner_cancel = match cancel {
        Some(c) => c.child_token(),
        None => CancellationToken::new(),
    };
    let abort = Arc::new(AtomicBool::new(false));

    let (free_buf_tx, free_buf_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    for _ in 0..pool_cap {
        let _ = free_buf_tx.send(Vec::new());
    }
    let (prefetched_tx, prefetched_rx) = mpsc::unbounded_channel::<PrefetchedChunk>();
    let (work_tx, work_rx) = chan::unbounded::<WorkItem>();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<Result<DoneItem>>();

    let mut worker_handles = Vec::with_capacity(eff_threads);
    for _ in 0..eff_threads {
        let work_rx_w = work_rx.clone();
        let done_tx_w = done_tx.clone();
        let abort_worker = Arc::clone(&abort);
        let cancel_worker = inner_cancel.clone();
        let ctype = spec.compression_type;
        let chunk_size = spec.chunk_size;
        let spawn_res = std::thread::Builder::new()
            .name("wim-solid-dec".into())
            .spawn(move || {
                let mut decompressor = MsCompressDecompressor::new();
                while !abort_worker.load(Ordering::Acquire) {
                    let Ok(mut item) = work_rx_w.recv() else {
                        break;
                    };
                    if abort_worker.load(Ordering::Acquire) {
                        break;
                    }
                    item.ubuf.resize(item.span.usize_, 0);
                    let td = Instant::now();
                    let res =
                        decompressor.decompress(ctype, chunk_size, &item.cbytes, &mut item.ubuf);
                    let elapsed = td.elapsed();
                    drop(item.cbytes);
                    drop(item._permit);
                    match res {
                        Ok(()) => {
                            if done_tx_w
                                .send(Ok(DoneItem {
                                    order_pos: item.order_pos,
                                    chunk_idx: item.chunk_idx,
                                    payload: ChunkPayload::Buf(item.ubuf),
                                    recycled_buf: None,
                                    decoded: true,
                                    uncompressed: false,
                                    decompress_time: elapsed,
                                    _permit: None,
                                }))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            abort_worker.store(true, Ordering::Release);
                            cancel_worker.cancel();
                            let _ = done_tx_w.send(Err(e));
                            break;
                        }
                    }
                }
            });
        match spawn_res {
            Ok(h) => worker_handles.push(h),
            Err(e) => {
                abort.store(true, Ordering::Release);
                inner_cancel.cancel();
                drop(work_tx);
                drop(work_rx);
                drop(done_tx);
                let _ = join_workers(worker_handles).await;
                return Err(WimError::Io(e));
            }
        }
    }
    drop(work_rx);

    let ranges: Vec<(usize, usize, ChunkSpan)> = needed_indices
        .iter()
        .enumerate()
        .map(|(order_pos, &chunk_idx)| (order_pos, chunk_idx, spans[chunk_idx]))
        .collect();

    let prefetch_handle = tokio::task::spawn(run_prefetch_task(
        Arc::clone(source),
        ranges,
        eff_prefetch,
        inner_cancel.clone(),
        Arc::clone(&abort),
        prefetched_tx,
        done_tx.clone(),
    ));
    let dispatch_handle = tokio::task::spawn(run_dispatch_task(
        total_needed,
        table_read_time,
        chunk_table_full_size,
        inner_cancel.clone(),
        prefetched_rx,
        free_buf_rx,
        work_tx,
        done_tx,
    ));

    let mut guard = SolidPipelineGuard {
        abort: Arc::clone(&abort),
        cancel: inner_cancel.clone(),
        prefetch_handle: Some(prefetch_handle),
        dispatch_handle: Some(dispatch_handle),
    };

    let mut metrics = ResourceReadMetrics::default();
    let mut pending: BTreeMap<usize, DoneItem> = BTreeMap::new();
    let mut next_order = 0usize;
    let mut consumer_err: Option<WimError> = None;

    'consume: while next_order < total_needed {
        if cancel.is_some_and(|c| c.is_cancelled()) {
            consumer_err = Some(WimError::Cancelled);
            break;
        }
        let received = match run_cancellable(cancel, done_rx.recv()).await {
            Ok(Some(item)) => item,
            Ok(None) => {
                consumer_err = Some(WimError::UnexpectedEof);
                break;
            }
            Err(e) => {
                consumer_err = Some(e);
                break;
            }
        };

        match received {
            Ok(done) => {
                pending.insert(done.order_pos, done);
                while let Some(mut ready) = pending.remove(&next_order) {
                    if ready.decoded {
                        metrics.chunks_decoded += 1;
                    }
                    if ready.uncompressed {
                        metrics.uncompressed_chunks += 1;
                    }
                    metrics.decompress_time += ready.decompress_time;

                    if cancel.is_some_and(|c| c.is_cancelled()) {
                        consumer_err = Some(WimError::Cancelled);
                        break 'consume;
                    }
                    if let Err(e) = on_chunk(
                        state,
                        ready.chunk_idx as u64,
                        chunk_uoffs[ready.chunk_idx],
                        ready.payload.as_slice(),
                    )
                    .await
                    {
                        consumer_err = Some(e);
                        break 'consume;
                    }

                    let recycled = match ready.payload {
                        ChunkPayload::Buf(v) => Some(v),
                        ChunkPayload::Bytes(_) => ready.recycled_buf.take(),
                    };
                    if let Some(buf) = recycled {
                        let _ = free_buf_tx.send(buf);
                    }
                    next_order += 1;
                }
            }
            Err(e) => {
                consumer_err = Some(e);
                break;
            }
        }
    }

    if let Some(err) = consumer_err {
        abort.store(true, Ordering::Release);
        inner_cancel.cancel();
        if let Some(h) = guard.prefetch_handle.take() {
            h.abort();
            let _ = h.await;
        }
        if let Some(h) = guard.dispatch_handle.take() {
            h.abort();
            let _ = h.await;
        }
        drop(pending);
        drop(free_buf_tx);
        drop(done_rx);
        let _ = join_workers(worker_handles).await;
        if cancel.is_some_and(|c| c.is_cancelled()) {
            return Err(WimError::Cancelled);
        }
        return Err(err);
    }

    let mut join_err: Option<WimError> = None;
    if let Some(h) = guard.prefetch_handle.take()
        && let Err(e) = h.await
        && !e.is_cancelled()
    {
        join_err = Some(WimError::Io(io::Error::other(format!(
            "prefetch coordinator task failed: {e}"
        ))));
    }

    if let Some(h) = guard.dispatch_handle.take() {
        if join_err.is_some() {
            inner_cancel.cancel();
            h.abort();
        }
        match h.await {
            Ok((read_time, bytes_read)) => {
                metrics.read_time = read_time;
                metrics.compressed_bytes_read = bytes_read;
            }
            Err(e) if join_err.is_none() => {
                join_err = Some(WimError::Io(io::Error::other(format!(
                    "dispatch coordinator task failed: {e}"
                ))));
            }
            Err(_) => {}
        }
    }

    drop(pending);
    drop(free_buf_tx);
    drop(done_rx);
    let workers_res = join_workers(worker_handles).await;
    if let Some(err) = join_err {
        return Err(err);
    }
    workers_res?;

    Ok(metrics)
}
