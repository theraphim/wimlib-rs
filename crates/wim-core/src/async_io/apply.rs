use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use futures_util::stream::{StreamExt, TryStreamExt};
use sha1::{Digest, Sha1};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::apply::plan::{
    ApplyPlan, NonSolidJob, SolidBlobJob, SolidResourcePlan, StreamTarget, SupportedFeatures,
    TargetStreamKind,
};
use crate::apply::progress::{
    ApplyPhase, ApplyProgress, ProgressAction, ProgressCallback, ProgressReporter,
};
use crate::apply::{ApplyOptions, ApplyStats};
use crate::error::{Result, WimError};
use crate::metadata::{ImageMetadata, WIM_RP_FLAG_NOT_FIXED, utf16_to_display};
use crate::reparse::reparse_link_to_posix_target;

use super::BoxAsyncWrite;
use super::archive::AsyncWimArchive;
use super::resource::{stream_non_solid_resource_async, stream_solid_resource_async};
use super::writer::{AsyncApplySink, SinkEntryInfo, SinkStreamKind};

/// Options controlling asynchronous image extraction and sink streaming.
#[derive(Clone, Default)]
pub struct AsyncApplyOptions {
    pub apply: ApplyOptions,
    /// Optional `watch` sender updated with the latest progress snapshot.
    pub progress_watch: Option<tokio::sync::watch::Sender<ApplyProgress>>,
    /// Optional `mpsc` sender receiving every throttled progress snapshot in order.
    pub progress_tx: Option<tokio::sync::mpsc::Sender<ApplyProgress>>,
    /// Optional cancellation token aborting extraction cleanly with [`WimError::Cancelled`].
    pub cancel: Option<CancellationToken>,
    /// Optional POSIX root override when rewriting absolute symlinks into an [`AsyncApplySink`].
    pub sink_rpfix_root: Option<Vec<u8>>,
}

struct CancelWatcherGuard(Option<JoinHandle<()>>);

impl Drop for CancelWatcherGuard {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

fn prepare_apply_options(
    options: &AsyncApplyOptions,
) -> (ApplyOptions, Arc<AtomicBool>, CancelWatcherGuard) {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let guard = if let Some(token) = &options.cancel {
        if token.is_cancelled() {
            cancel_flag.store(true, Ordering::Release);
            CancelWatcherGuard(None)
        } else {
            let t = token.clone();
            let flag = Arc::clone(&cancel_flag);
            CancelWatcherGuard(Some(tokio::spawn(async move {
                t.cancelled().await;
                flag.store(true, Ordering::Release);
            })))
        }
    } else {
        CancelWatcherGuard(None)
    };

    let mut effective = options.apply.clone();
    let has_async_progress = options.progress_watch.is_some() || options.progress_tx.is_some();
    if has_async_progress || effective.progress.is_some() {
        let inner_cb = effective.progress.take();
        let watch_cb = options.progress_watch.clone();
        let mpsc_cb = options.progress_tx.clone();
        let flag_cb = Arc::clone(&cancel_flag);

        let wrapped: ProgressCallback = Arc::new(move |p: &ApplyProgress| {
            if flag_cb.load(Ordering::Acquire) {
                return ProgressAction::Cancel;
            }
            if let Some(w) = &watch_cb {
                w.send_replace(p.clone());
            }
            if let Some(tx) = &mpsc_cb {
                let _ = tx.try_send(p.clone());
            }
            if let Some(cb) = &inner_cb {
                if cb(p) == ProgressAction::Cancel {
                    flag_cb.store(true, Ordering::Release);
                    return ProgressAction::Cancel;
                }
            }
            ProgressAction::Continue
        });
        effective.progress = Some(wrapped);
    }

    (effective, cancel_flag, guard)
}

/// Extracts `image_index` (1-based) from `archive` to `target_dir` asynchronously.
///
/// Network `Range` requests run concurrently via `archive`'s async source (including HTTP/2 chunk
/// prefetching), while local filesystem extraction and CPU decompression execute on blocking workers.
pub async fn apply_image_async(
    archive: &AsyncWimArchive,
    image_index: u32,
    target_dir: impl AsRef<Path>,
    options: AsyncApplyOptions,
) -> Result<ApplyStats> {
    options.apply.validate()?;
    if options
        .cancel
        .as_ref()
        .is_some_and(CancellationToken::is_cancelled)
    {
        return Err(WimError::Cancelled);
    }

    let (effective_apply, cancel_flag, _watcher_guard) = prepare_apply_options(&options);
    let sync_archive = archive.to_sync_archive();
    let target = target_dir.as_ref().to_path_buf();

    tokio::task::spawn_blocking(move || {
        crate::apply::apply_image_with_cancel(
            &sync_archive,
            image_index,
            target,
            &effective_apply,
            Some(cancel_flag),
        )
    })
    .await
    .map_err(|e| WimError::Io(std::io::Error::other(format!("apply task failed: {e}"))))?
}

fn sink_entry_info(
    metadata: &ImageMetadata,
    plan: &ApplyPlan,
    plan_idx: usize,
    no_acls: bool,
) -> SinkEntryInfo {
    let pd = &plan.planned_dentries[plan_idx];
    let inode = &metadata.inodes[pd.inode_idx];
    SinkEntryInfo {
        rel_path: pd.rel_path_unix.clone(),
        rel_path_utf16: pd.rel_path_utf16.clone(),
        short_name: pd.short_name.clone(),
        inode_idx: pd.inode_idx,
        attributes: inode.attributes,
        creation_time: inode.creation_time,
        last_access_time: inode.last_access_time,
        last_write_time: inode.last_write_time,
        unix_data: inode.unix_data(),
        security_descriptor: if no_acls {
            None
        } else {
            metadata
                .security_table
                .get(inode.security_id)
                .map(|b| b.to_vec())
        },
    }
}

fn sink_plan_totals(plan: &ApplyPlan, features: SupportedFeatures) -> (u64, u64, u64, u64) {
    let dirs_total = plan.dir_plan_idxs.len() as u64;
    let mut files_total = 0u64;
    for &inode_idx in &plan.empty_nondir_inodes {
        if plan.inode_primary_alias[inode_idx].is_some() {
            if features.hard_links {
                files_total += 1;
            } else {
                files_total += plan.inode_aliases[inode_idx].len() as u64;
            }
        }
    }

    let mut bytes_total = 0u64;
    let mut unique_bytes_total = 0u64;
    let mut accum = |size: u64, targets: &[StreamTarget]| {
        if size == 0 {
            return;
        }
        unique_bytes_total += size;
        for t in targets {
            let copies = t.alias_plan_idxs.len() as u64;
            match t.kind {
                TargetStreamKind::UnnamedData | TargetStreamKind::EfsRawData => {
                    files_total += if features.hard_links { 1 } else { copies };
                    bytes_total += size * copies;
                }
                TargetStreamKind::ReparsePoint => {
                    files_total += if features.hard_links { 1 } else { copies };
                }
                TargetStreamKind::NamedData(_) => {}
            }
        }
    };

    for job in &plan.non_solid_jobs {
        accum(job.spec.uncompressed_size, &job.targets);
    }
    for splan in &plan.solid_resources {
        for job in &splan.blobs {
            accum(job.size, &job.targets);
        }
    }

    (dirs_total, files_total, bytes_total, unique_bytes_total)
}

fn target_open_plan_idxs(target: &StreamTarget, features: SupportedFeatures) -> &[usize] {
    if features.hard_links {
        std::slice::from_ref(&target.primary_plan_idx)
    } else {
        &target.alias_plan_idxs
    }
}

fn target_to_sink_kind(kind: &TargetStreamKind, inode_reparse_tag: u32) -> SinkStreamKind {
    match kind {
        TargetStreamKind::UnnamedData => SinkStreamKind::UnnamedData,
        TargetStreamKind::NamedData(u16_name) => SinkStreamKind::NamedData {
            name: utf16_to_display(u16_name),
            name_utf16: u16_name.clone(),
        },
        TargetStreamKind::ReparsePoint => SinkStreamKind::ReparsePoint {
            tag: inode_reparse_tag,
        },
        TargetStreamKind::EfsRawData => SinkStreamKind::EfsRawData,
    }
}

/// Streams an entire WIM image asynchronously into any custom [`AsyncApplySink`].
pub async fn apply_to_sink_async<S: AsyncApplySink + ?Sized>(
    archive: &AsyncWimArchive,
    image_index: u32,
    sink: &S,
    options: AsyncApplyOptions,
) -> Result<ApplyStats> {
    options.apply.validate()?;
    if options
        .cancel
        .as_ref()
        .is_some_and(CancellationToken::is_cancelled)
    {
        return Err(WimError::Cancelled);
    }

    let (effective_apply, cancel_flag, _watcher_guard) = prepare_apply_options(&options);
    let mut reporter = ProgressReporter::with_cancel(
        effective_apply.progress.clone(),
        effective_apply.progress_interval,
        Some(Arc::clone(&cancel_flag)),
    );
    reporter.emit_phase(ApplyPhase::ReadingMetadata)?;

    let t_meta = Instant::now();
    let metadata = archive.read_image_metadata(image_index).await?;
    let metadata_time = t_meta.elapsed();
    reporter.check_cancelled()?;

    reporter.emit_phase(ApplyPhase::Planning)?;
    let features = sink.supported_features();
    let t_plan = Instant::now();
    let plan = ApplyPlan::build_from_parts(
        archive.header.flags,
        &archive.blob_table,
        &metadata,
        features,
        &effective_apply,
    )?;
    let plan_time = t_plan.elapsed();

    let (dirs_total, files_total, bytes_total, unique_bytes_total) =
        sink_plan_totals(&plan, features);
    reporter.set_totals(dirs_total, files_total, bytes_total, unique_bytes_total);
    let reporter = Arc::new(reporter);

    let eff_threads = if effective_apply.threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        effective_apply.threads
    };
    let sink_rpfix_root = if plan.effective_rpfix {
        options.sink_rpfix_root.as_deref()
    } else {
        None
    };

    let mut stats = ApplyStats {
        image_index,
        metadata_time,
        plan_time,
        warnings: plan.warnings,
        ..Default::default()
    };

    // Phase 1: create directories top-down, empty files, hard links, empty ADS.
    reporter.emit_phase(ApplyPhase::CreatingTree)?;
    let t_tree = Instant::now();
    for &plan_idx in &plan.dir_plan_idxs {
        reporter.check_cancelled()?;
        let entry = sink_entry_info(&metadata, &plan, plan_idx, effective_apply.no_acls);
        sink.create_dir(entry).await?;
        stats.dirs_created += 1;
        reporter.add_dirs(1);
        reporter.maybe_emit(ApplyPhase::CreatingTree)?;
    }

    for &inode_idx in &plan.empty_nondir_inodes {
        reporter.check_cancelled()?;
        let Some(primary_pi) = plan.inode_primary_alias[inode_idx] else {
            continue;
        };
        let primary_rel = plan.planned_dentries[primary_pi].rel_path_unix.clone();
        let primary_entry = sink_entry_info(&metadata, &plan, primary_pi, effective_apply.no_acls);
        sink.create_empty_file(primary_entry).await?;
        stats.empty_files_created += 1;
        reporter.add_files(1);

        for &alias_pi in &plan.inode_aliases[inode_idx] {
            if alias_pi == primary_pi {
                continue;
            }
            let alias_entry = sink_entry_info(&metadata, &plan, alias_pi, effective_apply.no_acls);
            if features.hard_links {
                sink.create_hard_link(primary_rel.clone(), alias_entry)
                    .await?;
                stats.hard_links_created += 1;
            } else {
                sink.create_empty_file(alias_entry).await?;
                stats.empty_files_created += 1;
                reporter.add_files(1);
            }
        }
        reporter.maybe_emit(ApplyPhase::CreatingTree)?;
    }

    for &(primary_pi, ref name_u16) in &plan.empty_ads {
        reporter.check_cancelled()?;
        let inode_idx = plan.planned_dentries[primary_pi].inode_idx;
        let open_idxs: &[usize] = if features.hard_links {
            std::slice::from_ref(&primary_pi)
        } else {
            &plan.inode_aliases[inode_idx]
        };
        let kind = SinkStreamKind::NamedData {
            name: utf16_to_display(name_u16),
            name_utf16: name_u16.clone(),
        };
        for &pi in open_idxs {
            let entry = sink_entry_info(&metadata, &plan, pi, effective_apply.no_acls);
            let mut w = sink.open_stream(entry.clone(), kind.clone(), 0).await?;
            w.flush().await?;
            w.shutdown().await?;
            sink.finish_stream(entry, kind.clone()).await?;
            stats.named_streams_extracted += 1;
        }
    }

    for &rp_pi in &plan.empty_reparse_dentries {
        reporter.check_cancelled()?;
        let inode_idx = plan.planned_dentries[rp_pi].inode_idx;
        let tag = metadata.inodes[inode_idx].reparse_tag;
        if features.reparse_points {
            let kind = SinkStreamKind::ReparsePoint { tag };
            let entry = sink_entry_info(&metadata, &plan, rp_pi, effective_apply.no_acls);
            let mut w = sink.open_stream(entry.clone(), kind.clone(), 0).await?;
            w.flush().await?;
            w.shutdown().await?;
            sink.finish_stream(entry, kind).await?;
            stats.reparse_points_set += 1;
        } else {
            if effective_apply.strict_symlinks {
                return Err(WimError::Apply("empty symlink reparse point payload".into()));
            }
            stats.warnings.symlink_failures += 1;
        }
    }
    stats.create_tree_time = t_tree.elapsed();

    // Phase 2: extract non-solid and solid blobs.
    reporter.emit_phase(ApplyPhase::ExtractingData)?;
    let t_extract = Instant::now();

    let files_extracted = AtomicU64::new(0);
    let hard_links_created = AtomicU64::new(0);
    let symlinks_created = AtomicU64::new(0);
    let reparse_points_set = AtomicU64::new(0);
    let named_streams_extracted = AtomicU64::new(0);
    let bytes_written = AtomicU64::new(0);
    let unique_blob_bytes = AtomicU64::new(0);
    let symlink_failures = AtomicU64::new(0);

    let counters = SinkCounters {
        files_extracted: &files_extracted,
        hard_links_created: &hard_links_created,
        symlinks_created: &symlinks_created,
        reparse_points_set: &reparse_points_set,
        named_streams_extracted: &named_streams_extracted,
        bytes_written: &bytes_written,
        unique_blob_bytes: &unique_blob_bytes,
        symlink_failures: &symlink_failures,
    };

    // Phase 2a: concurrent non-solid jobs.
    if !plan.non_solid_jobs.is_empty() {
        let concurrency = eff_threads
            .max(archive.source().preferred_prefetch())
            .clamp(1, 16)
            .min(plan.non_solid_jobs.len());
        futures_util::stream::iter(plan.non_solid_jobs.iter().map(|job| {
            extract_non_solid_to_sink(
                archive,
                job,
                sink,
                sink_rpfix_root,
                &plan,
                &metadata,
                &effective_apply,
                features,
                &counters,
                &reporter,
            )
        }))
        .buffer_unordered(concurrency)
        .try_collect::<()>()
        .await?;
    }

    // Phase 2b: pipelined solid resources.
    for splan in &plan.solid_resources {
        reporter.check_cancelled()?;
        extract_solid_resource_to_sink(
            archive,
            splan,
            sink,
            sink_rpfix_root,
            &plan,
            &metadata,
            &effective_apply,
            features,
            eff_threads,
            options.cancel.as_ref(),
            &counters,
            &reporter,
        )
        .await?;
    }

    stats.files_extracted = files_extracted.into_inner();
    stats.hard_links_created += hard_links_created.into_inner();
    stats.symlinks_created = symlinks_created.into_inner();
    stats.reparse_points_set = reparse_points_set.into_inner();
    stats.named_streams_extracted += named_streams_extracted.into_inner();
    stats.uncompressed_bytes_written = bytes_written.into_inner();
    stats.unique_blob_bytes = unique_blob_bytes.into_inner();
    stats.warnings.symlink_failures += symlink_failures.into_inner();
    stats.extract_time = t_extract.elapsed();

    // Phase 3: finalize directories bottom-up.
    reporter.emit_phase(ApplyPhase::ApplyingMetadata)?;
    let t_meta_apply = Instant::now();
    for &plan_idx in plan.dir_plan_idxs.iter().rev() {
        reporter.check_cancelled()?;
        let entry = sink_entry_info(&metadata, &plan, plan_idx, effective_apply.no_acls);
        sink.finish_dir(entry).await?;
        reporter.maybe_emit(ApplyPhase::ApplyingMetadata)?;
    }
    stats.metadata_apply_time = t_meta_apply.elapsed();
    reporter.emit_phase(ApplyPhase::Done)?;

    Ok(stats)
}

#[derive(Clone, Copy)]
struct SinkCounters<'a> {
    files_extracted: &'a AtomicU64,
    hard_links_created: &'a AtomicU64,
    symlinks_created: &'a AtomicU64,
    reparse_points_set: &'a AtomicU64,
    named_streams_extracted: &'a AtomicU64,
    bytes_written: &'a AtomicU64,
    unique_blob_bytes: &'a AtomicU64,
    symlink_failures: &'a AtomicU64,
}

#[allow(clippy::too_many_arguments)]
async fn extract_non_solid_to_sink<S: AsyncApplySink + ?Sized>(
    archive: &AsyncWimArchive,
    job: &NonSolidJob,
    sink: &S,
    sink_rpfix_root: Option<&[u8]>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    options: &ApplyOptions,
    features: SupportedFeatures,
    counters: &SinkCounters<'_>,
    reporter: &Arc<ProgressReporter>,
) -> Result<()> {
    reporter.check_cancelled()?;
    let open_streams = open_job_stream_writers(
        job.spec.uncompressed_size,
        &job.targets,
        sink,
        plan,
        metadata,
        options,
        features,
    )
    .await?;

    let need_reparse_buf = !features.reparse_points
        && job
            .targets
            .iter()
            .any(|t| matches!(t.kind, TargetStreamKind::ReparsePoint));
    let data_copies: u64 = job
        .targets
        .iter()
        .filter(|t| matches!(t.kind, TargetStreamKind::UnnamedData | TargetStreamKind::EfsRawData))
        .map(|t| t.alias_plan_idxs.len() as u64)
        .sum();

    struct NonSolidSinkState<'a> {
        writers: Vec<OpenedStreamTarget>,
        hasher: Option<Sha1>,
        reparse_buf: Option<Vec<u8>>,
        reporter: &'a Arc<ProgressReporter>,
        data_copies: u64,
    }

    let mut state = NonSolidSinkState {
        writers: open_streams,
        hasher: options.verify_hashes.then(Sha1::new),
        reparse_buf: need_reparse_buf.then(|| Vec::with_capacity(job.spec.uncompressed_size.min(16_384) as usize)),
        reporter,
        data_copies,
    };

    stream_non_solid_resource_async(
        archive.source(),
        &job.spec,
        &mut state,
        |st, _off, chunk| {
            Box::pin(async move {
                st.reporter.check_cancelled()?;
                if let Some(h) = &mut st.hasher {
                    h.update(chunk);
                }
                if let Some(rb) = &mut st.reparse_buf {
                    rb.extend_from_slice(chunk);
                }
                for opened in &mut st.writers {
                    for (_pi, _entry, w) in &mut opened.handles {
                        w.write_all(chunk).await?;
                    }
                }
                st.reporter
                    .add_bytes(chunk.len() as u64 * st.data_copies, chunk.len() as u64);
                st.reporter.maybe_emit(ApplyPhase::ExtractingData)?;
                Ok(())
            })
        },
    )
    .await?;

    if let Some(h) = state.hasher {
        let actual: [u8; 20] = h.finalize().into();
        if actual != job.hash {
            return Err(WimError::HashMismatch {
                expected: job.hash,
                actual,
                context: format!("non-solid blob #{}", job.blob_idx),
            });
        }
    }

    finalize_stream_targets(
        job.spec.uncompressed_size,
        &job.targets,
        state.writers,
        state.reparse_buf.as_deref(),
        sink,
        sink_rpfix_root,
        plan,
        metadata,
        options,
        features,
        counters,
        reporter,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn extract_solid_resource_to_sink<S: AsyncApplySink + ?Sized>(
    archive: &AsyncWimArchive,
    splan: &SolidResourcePlan,
    sink: &S,
    sink_rpfix_root: Option<&[u8]>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    options: &ApplyOptions,
    features: SupportedFeatures,
    eff_threads: usize,
    cancel: Option<&CancellationToken>,
    counters: &SinkCounters<'_>,
    reporter: &Arc<ProgressReporter>,
) -> Result<()> {
    let cs = splan.spec.chunk_size.max(1) as usize;
    let max_in_flight = options
        .max_solid_in_flight
        .or_else(|| Some((1024 * 1024 * 1024 / cs).clamp(2, 12)));

    struct ActiveSolidSinkBlob {
        job_idx: usize,
        end: u64,
        hasher: Option<Sha1>,
        writers: Vec<OpenedStreamTarget>,
        reparse_buf: Option<Vec<u8>>,
    }

    struct SolidSinkState<'a, S: AsyncApplySink + ?Sized> {
        splan: &'a SolidResourcePlan,
        sink: &'a S,
        sink_rpfix_root: Option<&'a [u8]>,
        plan: &'a ApplyPlan,
        metadata: &'a ImageMetadata,
        options: &'a ApplyOptions,
        features: SupportedFeatures,
        eff_threads: usize,
        counters: &'a SinkCounters<'a>,
        reporter: &'a Arc<ProgressReporter>,
        blob_cursor: usize,
        active: Vec<ActiveSolidSinkBlob>,
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_solid_sink_chunk<S: AsyncApplySink + ?Sized>(
        st: &mut SolidSinkState<'_, S>,
        chunk_start: u64,
        chunk_data: &[u8],
    ) -> Result<()> {
        st.reporter.check_cancelled()?;
        let chunk_end = chunk_start + chunk_data.len() as u64;
        let mut contained_idxs: Vec<usize> = Vec::new();

        let mut still_active = Vec::with_capacity(st.active.len());
        for mut act in st.active.drain(..) {
            let job = &st.splan.blobs[act.job_idx];
            let overlap_start = chunk_start.max(job.offset_in_res);
            let overlap_end = chunk_end.min(act.end);
            if overlap_start < overlap_end {
                let rel_s = (overlap_start - chunk_start) as usize;
                let rel_e = (overlap_end - chunk_start) as usize;
                let slice = &chunk_data[rel_s..rel_e];
                if let Some(h) = &mut act.hasher {
                    h.update(slice);
                }
                if let Some(rb) = &mut act.reparse_buf {
                    rb.extend_from_slice(slice);
                }
                for opened in &mut act.writers {
                    for (_pi, _entry, w) in &mut opened.handles {
                        w.write_all(slice).await?;
                    }
                }
            }

            if act.end <= chunk_end {
                if let Some(h) = act.hasher.take() {
                    let actual: [u8; 20] = h.finalize().into();
                    if actual != job.hash {
                        return Err(WimError::HashMismatch {
                            expected: job.hash,
                            actual,
                            context: format!("solid blob #{}", job.blob_idx),
                        });
                    }
                }
                finalize_stream_targets(
                    job.size,
                    &job.targets,
                    act.writers,
                    act.reparse_buf.as_deref(),
                    st.sink,
                    st.sink_rpfix_root,
                    st.plan,
                    st.metadata,
                    st.options,
                    st.features,
                    st.counters,
                    st.reporter,
                    false,
                )
                .await?;
            } else {
                still_active.push(act);
            }
        }
        st.active = still_active;

        while st.blob_cursor < st.splan.blobs.len()
            && st.splan.blobs[st.blob_cursor].offset_in_res < chunk_end
        {
            let job_idx = st.blob_cursor;
            let job = &st.splan.blobs[job_idx];
            st.blob_cursor += 1;
            let end = job.offset_in_res + job.size;
            if end <= chunk_start || job.size == 0 {
                continue;
            }
            if job.offset_in_res >= chunk_start && end <= chunk_end {
                contained_idxs.push(job_idx);
                continue;
            }

            let writers = open_job_stream_writers(
                job.size,
                &job.targets,
                st.sink,
                st.plan,
                st.metadata,
                st.options,
                st.features,
            )
            .await?;
            let need_reparse_buf = !st.features.reparse_points
                && job
                    .targets
                    .iter()
                    .any(|t| matches!(t.kind, TargetStreamKind::ReparsePoint));
            let mut act = ActiveSolidSinkBlob {
                job_idx,
                end,
                hasher: st.options.verify_hashes.then(Sha1::new),
                writers,
                reparse_buf: need_reparse_buf
                    .then(|| Vec::with_capacity(job.size.min(16_384) as usize)),
            };

            let rel_s = (job.offset_in_res - chunk_start) as usize;
            let slice = &chunk_data[rel_s..];
            if let Some(h) = &mut act.hasher {
                h.update(slice);
            }
            if let Some(rb) = &mut act.reparse_buf {
                rb.extend_from_slice(slice);
            }
            for opened in &mut act.writers {
                for (_pi, _entry, w) in &mut opened.handles {
                    w.write_all(slice).await?;
                }
            }
            st.active.push(act);
        }

        let fanout = st.eff_threads.min(8).max(1);
        if fanout <= 1 || contained_idxs.len() < 4 {
            for job_idx in contained_idxs {
                let job = &st.splan.blobs[job_idx];
                let rel_s = (job.offset_in_res - chunk_start) as usize;
                let rel_e = rel_s + job.size as usize;
                extract_in_memory_blob_to_sink(
                    job,
                    &chunk_data[rel_s..rel_e],
                    st.sink,
                    st.sink_rpfix_root,
                    st.plan,
                    st.metadata,
                    st.options,
                    st.features,
                    st.counters,
                    st.reporter,
                )
                .await?;
            }
        } else {
            futures_util::stream::iter(contained_idxs.into_iter().map(|job_idx| {
                let job = &st.splan.blobs[job_idx];
                let rel_s = (job.offset_in_res - chunk_start) as usize;
                let rel_e = rel_s + job.size as usize;
                extract_in_memory_blob_to_sink(
                    job,
                    &chunk_data[rel_s..rel_e],
                    st.sink,
                    st.sink_rpfix_root,
                    st.plan,
                    st.metadata,
                    st.options,
                    st.features,
                    st.counters,
                    st.reporter,
                )
            }))
            .buffer_unordered(fanout)
            .try_collect::<()>()
            .await?;
        }

        st.reporter.maybe_emit(ApplyPhase::ExtractingData)?;
        Ok(())
    }

    let mut state = SolidSinkState {
        splan,
        sink,
        sink_rpfix_root,
        plan,
        metadata,
        options,
        features,
        eff_threads,
        counters,
        reporter,
        blob_cursor: 0,
        active: Vec::new(),
    };

    stream_solid_resource_async(
        archive.source(),
        &splan.spec,
        eff_threads,
        archive.source().preferred_prefetch(),
        max_in_flight,
        Some(&splan.needed_chunks),
        cancel,
        &mut state,
        |st, _chunk_idx, chunk_start, chunk_data| {
            Box::pin(process_solid_sink_chunk(st, chunk_start, chunk_data))
        },
    )
    .await?;

    if !state.active.is_empty() {
        return Err(WimError::InvalidChunk(
            "solid blob extended past resource EOF",
        ));
    }

    Ok(())
}

struct OpenedStreamTarget {
    target_idx: usize,
    kind: SinkStreamKind,
    handles: Vec<(usize, SinkEntryInfo, BoxAsyncWrite)>,
}

async fn open_job_stream_writers<S: AsyncApplySink + ?Sized>(
    blob_size: u64,
    targets: &[StreamTarget],
    sink: &S,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    options: &ApplyOptions,
    features: SupportedFeatures,
) -> Result<Vec<OpenedStreamTarget>> {
    let mut out = Vec::with_capacity(targets.len());
    for (t_idx, target) in targets.iter().enumerate() {
        if matches!(target.kind, TargetStreamKind::ReparsePoint) && !features.reparse_points {
            continue;
        }
        let inode = &metadata.inodes[target.inode_idx];
        let kind = target_to_sink_kind(&target.kind, inode.reparse_tag);
        let open_idxs = target_open_plan_idxs(target, features);
        let mut handles = Vec::with_capacity(open_idxs.len());
        for &pi in open_idxs {
            let entry = sink_entry_info(metadata, plan, pi, options.no_acls);
            let w = sink.open_stream(entry.clone(), kind.clone(), blob_size).await?;
            handles.push((pi, entry, w));
        }
        out.push(OpenedStreamTarget {
            target_idx: t_idx,
            kind,
            handles,
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn finalize_stream_targets<S: AsyncApplySink + ?Sized>(
    blob_size: u64,
    targets: &[StreamTarget],
    opened: Vec<OpenedStreamTarget>,
    reparse_buf: Option<&[u8]>,
    sink: &S,
    sink_rpfix_root: Option<&[u8]>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    options: &ApplyOptions,
    features: SupportedFeatures,
    counters: &SinkCounters<'_>,
    reporter: &Arc<ProgressReporter>,
    bytes_already_reported: bool,
) -> Result<()> {
    counters.unique_blob_bytes.fetch_add(blob_size, Ordering::Relaxed);
    if !bytes_already_reported {
        reporter.add_bytes(0, blob_size);
    }

    for item in opened {
        let target = &targets[item.target_idx];
        let is_named = matches!(item.kind, SinkStreamKind::NamedData { .. });
        let is_reparse = matches!(item.kind, SinkStreamKind::ReparsePoint { .. });
        let has_unnamed_sibling = is_reparse
            && targets.iter().any(|other| {
                other.inode_idx == target.inode_idx
                    && matches!(other.kind, TargetStreamKind::UnnamedData)
            });

        for (_pi, entry, mut w) in item.handles {
            w.flush().await?;
            w.shutdown().await?;
            sink.finish_stream(entry, item.kind.clone()).await?;
        }

        if features.hard_links && !is_named && !has_unnamed_sibling {
            let primary_rel = plan.planned_dentries[target.primary_plan_idx]
                .rel_path_unix
                .clone();
            for &alias_pi in &target.alias_plan_idxs {
                if alias_pi != target.primary_plan_idx {
                    let alias_entry = sink_entry_info(metadata, plan, alias_pi, options.no_acls);
                    sink.create_hard_link(primary_rel.clone(), alias_entry).await?;
                    counters.hard_links_created.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let extracted_copies = if features.hard_links {
            1
        } else {
            target.alias_plan_idxs.len() as u64
        };
        if is_named {
            counters
                .named_streams_extracted
                .fetch_add(extracted_copies, Ordering::Relaxed);
        } else if is_reparse {
            counters
                .reparse_points_set
                .fetch_add(extracted_copies, Ordering::Relaxed);
            if !has_unnamed_sibling {
                reporter.add_files(extracted_copies);
            }
        } else {
            let written = blob_size * target.alias_plan_idxs.len() as u64;
            counters
                .files_extracted
                .fetch_add(extracted_copies, Ordering::Relaxed);
            counters.bytes_written.fetch_add(written, Ordering::Relaxed);
            reporter.add_files(extracted_copies);
            if !bytes_already_reported {
                reporter.add_bytes(written, 0);
            }
        }
    }

    if let Some(rp_bytes) = reparse_buf {
        for target in targets {
            if matches!(target.kind, TargetStreamKind::ReparsePoint) {
                emit_symlink_to_sink(
                    target,
                    rp_bytes,
                    sink,
                    sink_rpfix_root,
                    plan,
                    metadata,
                    options,
                    features,
                    counters,
                    reporter,
                )
                .await?;
            }
        }
    }

    reporter.maybe_emit(ApplyPhase::ExtractingData)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn extract_in_memory_blob_to_sink<S: AsyncApplySink + ?Sized>(
    job: &SolidBlobJob,
    data: &[u8],
    sink: &S,
    sink_rpfix_root: Option<&[u8]>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    options: &ApplyOptions,
    features: SupportedFeatures,
    counters: &SinkCounters<'_>,
    reporter: &Arc<ProgressReporter>,
) -> Result<()> {
    reporter.check_cancelled()?;
    if options.verify_hashes {
        let actual: [u8; 20] = Sha1::digest(data).into();
        if actual != job.hash {
            return Err(WimError::HashMismatch {
                expected: job.hash,
                actual,
                context: format!("solid blob #{}", job.blob_idx),
            });
        }
    }

    counters.unique_blob_bytes.fetch_add(job.size, Ordering::Relaxed);
    reporter.add_bytes(0, job.size);

    for target in &job.targets {
        let inode = &metadata.inodes[target.inode_idx];
        if matches!(target.kind, TargetStreamKind::ReparsePoint) && !features.reparse_points {
            emit_symlink_to_sink(
                target,
                data,
                sink,
                sink_rpfix_root,
                plan,
                metadata,
                options,
                features,
                counters,
                reporter,
            )
            .await?;
            continue;
        }

        let kind = target_to_sink_kind(&target.kind, inode.reparse_tag);
        let open_idxs = target_open_plan_idxs(target, features);
        for &pi in open_idxs {
            let entry = sink_entry_info(metadata, plan, pi, options.no_acls);
            let mut w = sink.open_stream(entry.clone(), kind.clone(), job.size).await?;
            if !data.is_empty() {
                w.write_all(data).await?;
            }
            w.flush().await?;
            w.shutdown().await?;
            sink.finish_stream(entry, kind.clone()).await?;
        }

        let is_named = matches!(kind, SinkStreamKind::NamedData { .. });
        let is_reparse = matches!(kind, SinkStreamKind::ReparsePoint { .. });
        let has_unnamed_sibling = is_reparse
            && job.targets.iter().any(|other| {
                other.inode_idx == target.inode_idx
                    && matches!(other.kind, TargetStreamKind::UnnamedData)
            });

        if features.hard_links && !is_named && !has_unnamed_sibling {
            let primary_rel = plan.planned_dentries[target.primary_plan_idx]
                .rel_path_unix
                .clone();
            for &alias_pi in &target.alias_plan_idxs {
                if alias_pi != target.primary_plan_idx {
                    let alias_entry = sink_entry_info(metadata, plan, alias_pi, options.no_acls);
                    sink.create_hard_link(primary_rel.clone(), alias_entry).await?;
                    counters.hard_links_created.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let extracted_copies = open_idxs.len() as u64;
        if is_named {
            counters
                .named_streams_extracted
                .fetch_add(extracted_copies, Ordering::Relaxed);
        } else if is_reparse {
            counters
                .reparse_points_set
                .fetch_add(extracted_copies, Ordering::Relaxed);
            if !has_unnamed_sibling {
                reporter.add_files(extracted_copies);
            }
        } else {
            let written = job.size * target.alias_plan_idxs.len() as u64;
            counters
                .files_extracted
                .fetch_add(extracted_copies, Ordering::Relaxed);
            counters.bytes_written.fetch_add(written, Ordering::Relaxed);
            reporter.add_files(extracted_copies);
            reporter.add_bytes(written, 0);
        }
    }

    reporter.maybe_emit(ApplyPhase::ExtractingData)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn emit_symlink_to_sink<S: AsyncApplySink + ?Sized>(
    target: &StreamTarget,
    rp_bytes: &[u8],
    sink: &S,
    sink_rpfix_root: Option<&[u8]>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    options: &ApplyOptions,
    features: SupportedFeatures,
    counters: &SinkCounters<'_>,
    reporter: &Arc<ProgressReporter>,
) -> Result<()> {
    let inode = &metadata.inodes[target.inode_idx];
    let Some(link_bytes) = reparse_link_to_posix_target(
        inode.reparse_tag,
        rp_bytes,
        sink_rpfix_root,
        (inode.rp_flags & WIM_RP_FLAG_NOT_FIXED) != 0,
    ) else {
        if options.strict_symlinks {
            return Err(WimError::InvalidMetadata("invalid symlink reparse payload"));
        }
        counters.symlink_failures.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    };
    let target_str = String::from_utf8(link_bytes)
        .map_err(|_| WimError::InvalidPath("non-UTF-8 symbolic link target".into()))?;
    let is_dir_link = inode.has_directory_attr();
    let open_idxs = target_open_plan_idxs(target, features);
    for &pi in open_idxs {
        let entry = sink_entry_info(metadata, plan, pi, options.no_acls);
        sink.create_symlink(entry, target_str.clone(), is_dir_link)
            .await?;
        counters.symlinks_created.fetch_add(1, Ordering::Relaxed);
        reporter.add_files(1);
    }
    if features.hard_links {
        let primary_rel = plan.planned_dentries[target.primary_plan_idx]
            .rel_path_unix
            .clone();
        for &alias_pi in &target.alias_plan_idxs {
            if alias_pi != target.primary_plan_idx {
                let alias_entry = sink_entry_info(metadata, plan, alias_pi, options.no_acls);
                sink.create_hard_link(primary_rel.clone(), alias_entry).await?;
                counters.hard_links_created.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    Ok(())
}
