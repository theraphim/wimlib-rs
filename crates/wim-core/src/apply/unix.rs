use std::ffi::{CStr, CString};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use sha1::{Digest, Sha1};

use crate::WimArchive;
use crate::codec::MsCompressDecompressor;
use crate::error::{Result, WimError};
use crate::metadata::{ImageMetadata, Inode, filetime_to_unix_timespec};
use crate::reparse::reparse_link_to_posix_target;
use crate::resource::{stream_non_solid_resource_with, stream_solid_resource_filtered};
#[cfg(target_os = "linux")]
use crate::tagged_items::is_linux_security_xattr;

use super::plan::{ApplyPlan, NonSolidJob, SolidBlobJob, StreamTarget, SupportedFeatures, TargetStreamKind};
use super::progress::{ApplyPhase, ProgressReporter};
use super::sparse::write_sparse_chunks;
use super::{ApplyOptions, ApplyStats};

fn compute_worker_direct_fds(workers: usize) -> usize {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let cap = 65_536 as libc::rlim_t;
    let soft = unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 {
            let target_cur = rlim.rlim_max.min(cap);
            if target_cur > rlim.rlim_cur {
                let raised = libc::rlimit {
                    rlim_cur: target_cur,
                    rlim_max: rlim.rlim_max,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                    target_cur as usize
                } else {
                    rlim.rlim_cur as usize
                }
            } else {
                rlim.rlim_cur as usize
            }
        } else {
            1024
        }
    };
    let avail = soft.saturating_sub(128);
    (avail / workers.max(1)).clamp(1, 16)
}

pub fn unix_supported_features(options: &ApplyOptions) -> SupportedFeatures {
    SupportedFeatures {
        case_sensitive_filenames: true,
        windows_filename_rules: false,
        hard_links: true,
        named_data_streams: false,
        reparse_points: false,
        symlink_reparse_points: true,
        directory_reparse_points: false,
        security_descriptors: false,
        dos_attributes: false,
        short_names: false,
        sparse_files: true,
        ntfs_compression: false,
        object_ids: false,
        windows_xattrs: false,
        linux_xattrs: cfg!(target_os = "linux"),
        unix_data: options.unix_data,
        efs: false,
        timestamps: true,
    }
}

fn unix_plan_totals(plan: &ApplyPlan) -> (u64, u64, u64, u64) {
    let dirs_total = plan.dir_plan_idxs.len() as u64;
    let mut files_total = plan
        .empty_nondir_inodes
        .iter()
        .filter(|&&i| plan.inode_primary_alias[i].is_some())
        .count() as u64;
    let mut bytes_total = 0u64;
    let mut unique_bytes_total = 0u64;

    let mut accum = |size: u64, targets: &[StreamTarget]| {
        if size == 0 {
            return;
        }
        unique_bytes_total += size;
        for t in targets {
            match t.kind {
                TargetStreamKind::UnnamedData => {
                    files_total += 1;
                    bytes_total += size * t.alias_plan_idxs.len() as u64;
                }
                TargetStreamKind::ReparsePoint => {
                    files_total += 1;
                }
                TargetStreamKind::NamedData(_) | TargetStreamKind::EfsRawData => {}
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

pub(crate) fn apply_unix(
    archive: &WimArchive,
    image_index: u32,
    metadata: &ImageMetadata,
    metadata_time: std::time::Duration,
    target_dir: &Path,
    options: &ApplyOptions,
    reporter: &mut ProgressReporter,
) -> Result<ApplyStats> {
    reporter.emit_phase(ApplyPhase::Planning)?;
    let features = unix_supported_features(options);
    let t_plan = Instant::now();
    let plan = ApplyPlan::build(archive, metadata, features, options)?;
    let plan_time = t_plan.elapsed();

    let (dirs_total, files_total, bytes_total, unique_bytes_total) = unix_plan_totals(&plan);
    reporter.set_totals(dirs_total, files_total, bytes_total, unique_bytes_total);
    let tree_items_total = (plan.dir_plan_idxs.len() + plan.empty_nondir_inodes.len()) as u64;
    let metadata_total =
        (plan.dir_plan_idxs.len() + usize::from(plan.root_inode_idx.is_some())) as u64;
    reporter.set_phase_totals(tree_items_total, metadata_total);

    let eff_threads = if options.threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        options.threads
    };

    std::fs::create_dir_all(target_dir)?;
    let rpfix_root = if plan.effective_rpfix {
        let canon = std::fs::canonicalize(target_dir)?;
        Some(canon.as_os_str().as_bytes().to_vec())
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

    // Phase 1: create directories top-down and empty/special files.
    reporter.emit_phase(ApplyPhase::CreatingTree)?;
    let t_tree = Instant::now();
    for &plan_idx in &plan.dir_plan_idxs {
        reporter.check_cancelled()?;
        let pd = &plan.planned_dentries[plan_idx];
        let dir_path = target_dir.join(&pd.rel_path_unix);
        mkdir_replace(&dir_path)?;
        stats.dirs_created += 1;
        reporter.add_dirs(1);
        reporter.add_tree_items(1);
        reporter.maybe_emit(ApplyPhase::CreatingTree)?;
    }

    let empty_counter = AtomicUsize::new(0);
    let empty_files_created = AtomicU64::new(0);
    let hard_links_created = AtomicU64::new(0);
    let special_workers = eff_threads.min(plan.empty_nondir_inodes.len().max(1));

    if special_workers <= 1 || plan.empty_nondir_inodes.len() < 64 {
        for &inode_idx in &plan.empty_nondir_inodes {
            reporter.check_cancelled()?;
            let (created, links) =
                create_empty_or_special_inode(target_dir, &plan, metadata, inode_idx, options)?;
            empty_files_created.fetch_add(created, Ordering::Relaxed);
            hard_links_created.fetch_add(links, Ordering::Relaxed);
            reporter.add_files(created);
            reporter.add_tree_items(1);
            reporter.maybe_emit(ApplyPhase::CreatingTree)?;
        }
    } else {
        std::thread::scope(|s| -> Result<()> {
            let mut handles = Vec::with_capacity(special_workers);
            for _ in 0..special_workers {
                handles.push(s.spawn(|| -> Result<()> {
                    loop {
                        reporter.check_cancelled()?;
                        let idx = empty_counter.fetch_add(1, Ordering::Relaxed);
                        if idx >= plan.empty_nondir_inodes.len() {
                            break;
                        }
                        let inode_idx = plan.empty_nondir_inodes[idx];
                        let (created, links) = create_empty_or_special_inode(
                            target_dir,
                            &plan,
                            metadata,
                            inode_idx,
                            options,
                        )?;
                        empty_files_created.fetch_add(created, Ordering::Relaxed);
                        hard_links_created.fetch_add(links, Ordering::Relaxed);
                        reporter.add_files(created);
                        reporter.add_tree_items(1);
                        reporter.maybe_emit(ApplyPhase::CreatingTree)?;
                    }
                    Ok(())
                }));
            }
            for h in handles {
                h.join()
                    .map_err(|_| WimError::Apply("phase 1 worker panicked".into()))??;
            }
            Ok(())
        })?;
    }
    stats.empty_files_created = empty_files_created.into_inner();
    stats.hard_links_created += hard_links_created.into_inner();
    if !plan.empty_reparse_dentries.is_empty() {
        if options.strict_symlinks {
            return Err(WimError::Apply("empty symlink reparse point payload".into()));
        }
        stats.warnings.symlink_failures += plan.empty_reparse_dentries.len() as u64;
    }
    stats.create_tree_time = t_tree.elapsed();

    // Phase 2: extract non-solid and solid blobs.
    reporter.emit_phase(ApplyPhase::ExtractingData)?;
    let t_extract = Instant::now();
    let files_extracted = AtomicU64::new(0);
    let hl_extracted = AtomicU64::new(0);
    let symlinks_created = AtomicU64::new(0);
    let bytes_written = AtomicU64::new(0);
    let unique_blob_bytes = AtomicU64::new(0);
    let symlink_failures = AtomicU64::new(0);

    // Phase 2a: non-solid blobs.
    let ns_count = plan.non_solid_jobs.len();
    let max_direct_fds = compute_worker_direct_fds(eff_threads);
    if eff_threads <= 1 || ns_count <= 1 {
        let mut dec = MsCompressDecompressor::new();
        for job in &plan.non_solid_jobs {
            extract_non_solid_job(
                archive,
                job,
                target_dir,
                rpfix_root.as_deref(),
                &plan,
                metadata,
                options,
                &mut dec,
                max_direct_fds,
                &files_extracted,
                &hl_extracted,
                &symlinks_created,
                &bytes_written,
                &unique_blob_bytes,
                &symlink_failures,
                reporter,
            )?;
        }
    } else {
        let next_ns = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let ns_workers = eff_threads.min(ns_count);
        let max_direct_fds = compute_worker_direct_fds(ns_workers);
        std::thread::scope(|s| -> Result<()> {
            let mut handles = Vec::with_capacity(ns_workers);
            for _ in 0..ns_workers {
                handles.push(s.spawn(|| -> Result<()> {
                    let mut dec = MsCompressDecompressor::new();
                    while !abort.load(Ordering::Relaxed) && !reporter.is_cancelled() {
                        let idx = next_ns.fetch_add(1, Ordering::Relaxed);
                        if idx >= ns_count {
                            break;
                        }
                        if let Err(e) = extract_non_solid_job(
                            archive,
                            &plan.non_solid_jobs[idx],
                            target_dir,
                            rpfix_root.as_deref(),
                            &plan,
                            metadata,
                            options,
                            &mut dec,
                            max_direct_fds,
                            &files_extracted,
                            &hl_extracted,
                            &symlinks_created,
                            &bytes_written,
                            &unique_blob_bytes,
                            &symlink_failures,
                            reporter,
                        ) {
                            abort.store(true, Ordering::Relaxed);
                            return Err(e);
                        }
                    }
                    reporter.check_cancelled()?;
                    Ok(())
                }));
            }
            for h in handles {
                h.join()
                    .map_err(|_| WimError::Apply("non-solid extract worker panicked".into()))??;
            }
            Ok(())
        })?;
    }

    // Phase 2b: solid resources (parallel decompression + chunk fan-out writes).
    for splan in &plan.solid_resources {
        reporter.check_cancelled()?;
        let cs = splan.spec.chunk_size.max(1) as usize;
        let max_in_flight = options
            .max_solid_in_flight
            .or_else(|| Some((1024 * 1024 * 1024 / cs).clamp(2, 12)));

        struct ActiveSolidBlob<'a> {
            job: &'a SolidBlobJob,
            end: u64,
            hasher: Option<Sha1>,
            data_files: Vec<(usize, File, PathBuf)>,
            overflow_targets: Vec<usize>,
            first_path: Option<PathBuf>,
            reparse_buf: Option<Vec<u8>>,
        }

        let mut blob_cursor = 0usize;
        let mut active: Vec<ActiveSolidBlob<'_>> = Vec::new();

        stream_solid_resource_filtered(
            archive.source(),
            &splan.spec,
            eff_threads,
            max_in_flight,
            Some(&splan.needed_chunks),
            |_chunk_idx, chunk_start, chunk_data| {
                reporter.check_cancelled()?;
                let chunk_end = chunk_start + chunk_data.len() as u64;
                let mut contained: Vec<&SolidBlobJob> = Vec::new();

                // Continue existing active spanning blobs.
                let mut still_active = Vec::with_capacity(active.len());
                for mut act in active.drain(..) {
                    let overlap_start = chunk_start.max(act.job.offset_in_res);
                    let overlap_end = chunk_end.min(act.end);
                    if overlap_start < overlap_end {
                        let rel_s = (overlap_start - chunk_start) as usize;
                        let rel_e = (overlap_end - chunk_start) as usize;
                        let slice = &chunk_data[rel_s..rel_e];
                        let blob_off = overlap_start - act.job.offset_in_res;
                        if let Some(h) = &mut act.hasher {
                            h.update(slice);
                        }
                        if let Some(rb) = &mut act.reparse_buf {
                            rb.extend_from_slice(slice);
                        }
                        for &(t_idx, ref fd, _) in &act.data_files {
                            let target = &act.job.targets[t_idx];
                            let inode = &metadata.inodes[target.inode_idx];
                            if inode.is_sparse() {
                                write_sparse_chunks(slice, blob_off, |off, b| {
                                    fd.write_all_at(b, off)?;
                                    Ok(())
                                })?;
                            } else {
                                fd.write_all_at(slice, blob_off)?;
                            }
                        }
                    }

                    if act.end <= chunk_end {
                        if let Some(h) = act.hasher.take() {
                            let actual: [u8; 20] = h.finalize().into();
                            if actual != act.job.hash {
                                return Err(WimError::HashMismatch {
                                    expected: act.job.hash,
                                    actual,
                                    context: format!("solid blob #{}", act.job.blob_idx),
                                });
                            }
                        }
                        finish_blob_targets(
                            act.job.size,
                            &act.job.targets,
                            act.data_files,
                            &act.overflow_targets,
                            act.first_path.as_deref(),
                            act.reparse_buf.as_deref(),
                            target_dir,
                            rpfix_root.as_deref(),
                            &plan,
                            metadata,
                            options,
                            &files_extracted,
                            &hl_extracted,
                            &symlinks_created,
                            &bytes_written,
                            &unique_blob_bytes,
                            &symlink_failures,
                            reporter,
                            false,
                        )?;
                    } else {
                        still_active.push(act);
                    }
                }
                active = still_active;

                // Start newly reachable blobs in this chunk.
                while blob_cursor < splan.blobs.len()
                    && splan.blobs[blob_cursor].offset_in_res < chunk_end
                {
                    let job = &splan.blobs[blob_cursor];
                    blob_cursor += 1;
                    let end = job.offset_in_res + job.size;
                    if end <= chunk_start || job.size == 0 {
                        continue;
                    }
                    if job.offset_in_res >= chunk_start && end <= chunk_end {
                        contained.push(job);
                        continue;
                    }

                    // Spanning blob starting in this chunk and continuing past `chunk_end`.
                    let has_reparse = job
                        .targets
                        .iter()
                        .any(|t| matches!(t.kind, TargetStreamKind::ReparsePoint));
                    let mut data_files = Vec::new();
                    let mut overflow_targets = Vec::new();
                    let mut first_path = None;
                    for (t_idx, target) in job.targets.iter().enumerate() {
                        if matches!(target.kind, TargetStreamKind::UnnamedData) {
                            if data_files.len() < max_direct_fds {
                                let primary = &plan.planned_dentries[target.primary_plan_idx];
                                let p = target_dir.join(&primary.rel_path_unix);
                                let fd = open_create_nofollow(&p)?;
                                for &alias_pi in &target.alias_plan_idxs {
                                    if alias_pi != target.primary_plan_idx {
                                        let ap = target_dir
                                            .join(&plan.planned_dentries[alias_pi].rel_path_unix);
                                        link_replace(&p, &ap)?;
                                        hl_extracted.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                if first_path.is_none() {
                                    first_path = Some(p.clone());
                                }
                                data_files.push((t_idx, fd, p));
                            } else {
                                overflow_targets.push(t_idx);
                            }
                        }
                    }

                    let mut act = ActiveSolidBlob {
                        job,
                        end,
                        hasher: options.verify_hashes.then(Sha1::new),
                        data_files,
                        overflow_targets,
                        first_path,
                        reparse_buf: has_reparse.then(|| Vec::with_capacity(job.size.min(16_384) as usize)),
                    };

                    let rel_s = (job.offset_in_res - chunk_start) as usize;
                    let rel_e = chunk_data.len();
                    let slice = &chunk_data[rel_s..rel_e];
                    if let Some(h) = &mut act.hasher {
                        h.update(slice);
                    }
                    if let Some(rb) = &mut act.reparse_buf {
                        rb.extend_from_slice(slice);
                    }
                    for &(t_idx, ref fd, _) in &act.data_files {
                        let target = &job.targets[t_idx];
                        let inode = &metadata.inodes[target.inode_idx];
                        if inode.is_sparse() {
                            write_sparse_chunks(slice, 0, |off, b| {
                                fd.write_all_at(b, off)?;
                                Ok(())
                            })?;
                        } else {
                            fd.write_all_at(slice, 0)?;
                        }
                    }
                    active.push(act);
                }

                // Fan out contained blobs in parallel!
                let fanout = eff_threads.min(8).min(contained.len());
                if fanout <= 1 || contained.len() < 4 {
                    for job in contained {
                        reporter.check_cancelled()?;
                        let rel_s = (job.offset_in_res - chunk_start) as usize;
                        let rel_e = rel_s + job.size as usize;
                        extract_in_memory_blob(
                            job,
                            &chunk_data[rel_s..rel_e],
                            target_dir,
                            rpfix_root.as_deref(),
                            &plan,
                            metadata,
                            options,
                            &files_extracted,
                            &hl_extracted,
                            &symlinks_created,
                            &bytes_written,
                            &unique_blob_bytes,
                            &symlink_failures,
                            reporter,
                        )?;
                        reporter.maybe_emit(ApplyPhase::ExtractingData)?;
                    }
                } else {
                    let next_c = AtomicUsize::new(0);
                    let abort = AtomicBool::new(false);
                    let c_ref = &contained;
                    std::thread::scope(|s| -> Result<()> {
                        let mut handles = Vec::with_capacity(fanout);
                        for _ in 0..fanout {
                            handles.push(s.spawn(|| -> Result<()> {
                                while !abort.load(Ordering::Relaxed) && !reporter.is_cancelled() {
                                    let idx = next_c.fetch_add(1, Ordering::Relaxed);
                                    if idx >= c_ref.len() {
                                        break;
                                    }
                                    let job = c_ref[idx];
                                    let rel_s = (job.offset_in_res - chunk_start) as usize;
                                    let rel_e = rel_s + job.size as usize;
                                    if let Err(e) = extract_in_memory_blob(
                                        job,
                                        &chunk_data[rel_s..rel_e],
                                        target_dir,
                                        rpfix_root.as_deref(),
                                        &plan,
                                        metadata,
                                        options,
                                        &files_extracted,
                                        &hl_extracted,
                                        &symlinks_created,
                                        &bytes_written,
                                        &unique_blob_bytes,
                                        &symlink_failures,
                                        reporter,
                                    ) {
                                        abort.store(true, Ordering::Relaxed);
                                        return Err(e);
                                    }
                                    if let Err(e) = reporter.maybe_emit(ApplyPhase::ExtractingData) {
                                        abort.store(true, Ordering::Relaxed);
                                        return Err(e);
                                    }
                                }
                                reporter.check_cancelled()?;
                                Ok(())
                            }));
                        }
                        for h in handles {
                            h.join()
                                .map_err(|_| WimError::Apply("solid fan-out worker panicked".into()))??;
                        }
                        Ok(())
                    })?;
                }

                reporter.maybe_emit(ApplyPhase::ExtractingData)?;
                Ok(())
            },
        )?;

        if !active.is_empty() {
            return Err(WimError::InvalidChunk("solid blob extended past resource EOF"));
        }
    }

    stats.files_extracted = files_extracted.into_inner();
    stats.hard_links_created += hl_extracted.into_inner();
    stats.symlinks_created = symlinks_created.into_inner();
    stats.uncompressed_bytes_written = bytes_written.into_inner();
    stats.unique_blob_bytes = unique_blob_bytes.into_inner();
    stats.warnings.symlink_failures += symlink_failures.into_inner();
    stats.extract_time = t_extract.elapsed();

    // Phase 3: apply directory metadata in reverse pre-order (bottom-up).
    reporter.emit_phase(ApplyPhase::ApplyingMetadata)?;
    let t_meta = Instant::now();
    for &plan_idx in plan.dir_plan_idxs.iter().rev() {
        reporter.check_cancelled()?;
        let pd = &plan.planned_dentries[plan_idx];
        let inode = &metadata.inodes[pd.inode_idx];
        let dir_path = target_dir.join(&pd.rel_path_unix);
        apply_unix_metadata_path(&dir_path, inode, false, options)?;
        reporter.add_metadata(1);
        reporter.maybe_emit(ApplyPhase::ApplyingMetadata)?;
    }
    if let Some(root_inode_idx) = plan.root_inode_idx {
        apply_unix_metadata_path(target_dir, &metadata.inodes[root_inode_idx], false, options)?;
        reporter.add_metadata(1);
    }
    stats.metadata_apply_time = t_meta.elapsed();
    reporter.emit_phase(ApplyPhase::Done)?;

    Ok(stats)
}

fn create_empty_or_special_inode(
    target_dir: &Path,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    inode_idx: usize,
    options: &ApplyOptions,
) -> Result<(u64, u64)> {
    let Some(primary_pi) = plan.inode_primary_alias[inode_idx] else {
        return Ok((0, 0));
    };
    let aliases = &plan.inode_aliases[inode_idx];
    let inode = &metadata.inodes[inode_idx];
    let primary_path = target_dir.join(&plan.planned_dentries[primary_pi].rel_path_unix);

    if options.unix_data {
        if let Some(ud) = inode.unix_data() {
            let ftype = ud.mode & (libc::S_IFMT as u32);
            if ftype != 0 && ftype != (libc::S_IFREG as u32) {
                if !mknod_replace(&primary_path, ud.mode, ud.rdev, options.strict_acls)? {
                    return Ok((0, 0));
                }
                apply_unix_metadata_path(&primary_path, inode, false, options)?;
                let mut links = 0u64;
                for &alias_pi in aliases {
                    if alias_pi != primary_pi {
                        let ap = target_dir.join(&plan.planned_dentries[alias_pi].rel_path_unix);
                        link_replace(&primary_path, &ap)?;
                        links += 1;
                    }
                }
                return Ok((1, links));
            }
        }
    }

    let fd = open_create_nofollow(&primary_path)?;
    apply_unix_metadata_fd(&fd, inode, options)?;
    drop(fd);

    let mut links = 0u64;
    for &alias_pi in aliases {
        if alias_pi != primary_pi {
            let ap = target_dir.join(&plan.planned_dentries[alias_pi].rel_path_unix);
            link_replace(&primary_path, &ap)?;
            links += 1;
        }
    }
    Ok((1, links))
}

#[allow(clippy::too_many_arguments)]
fn extract_non_solid_job(
    archive: &WimArchive,
    job: &NonSolidJob,
    target_dir: &Path,
    rpfix_root: Option<&[u8]>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    options: &ApplyOptions,
    dec: &mut MsCompressDecompressor,
    max_direct_fds: usize,
    files_extracted: &AtomicU64,
    hl_extracted: &AtomicU64,
    symlinks_created: &AtomicU64,
    bytes_written: &AtomicU64,
    unique_blob_bytes: &AtomicU64,
    symlink_failures: &AtomicU64,
    reporter: &ProgressReporter,
) -> Result<()> {
    reporter.check_cancelled()?;
    let has_reparse = job
        .targets
        .iter()
        .any(|t| matches!(t.kind, TargetStreamKind::ReparsePoint));
    let data_copies: u64 = job
        .targets
        .iter()
        .filter(|t| matches!(t.kind, TargetStreamKind::UnnamedData))
        .map(|t| t.alias_plan_idxs.len() as u64)
        .sum();

    let mut data_files = Vec::new();
    let mut overflow_targets = Vec::new();
    let mut first_path = None;
    for (t_idx, target) in job.targets.iter().enumerate() {
        if matches!(target.kind, TargetStreamKind::UnnamedData) {
            if data_files.len() < max_direct_fds {
                let primary = &plan.planned_dentries[target.primary_plan_idx];
                let p = target_dir.join(&primary.rel_path_unix);
                let fd = open_create_nofollow(&p)?;
                for &alias_pi in &target.alias_plan_idxs {
                    if alias_pi != target.primary_plan_idx {
                        let ap = target_dir.join(&plan.planned_dentries[alias_pi].rel_path_unix);
                        link_replace(&p, &ap)?;
                        hl_extracted.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if first_path.is_none() {
                    first_path = Some(p.clone());
                }
                data_files.push((t_idx, fd, p));
            } else {
                overflow_targets.push(t_idx);
            }
        }
    }

    let mut hasher = options.verify_hashes.then(Sha1::new);
    let mut reparse_buf = has_reparse.then(Vec::new);

    stream_non_solid_resource_with(archive.source(), &job.spec, dec, |off, chunk| {
        reporter.check_cancelled()?;
        if let Some(h) = &mut hasher {
            h.update(chunk);
        }
        if let Some(rb) = &mut reparse_buf {
            rb.extend_from_slice(chunk);
        }
        for &(t_idx, ref fd, _) in &data_files {
            let target = &job.targets[t_idx];
            let inode = &metadata.inodes[target.inode_idx];
            if inode.is_sparse() {
                write_sparse_chunks(chunk, off, |w_off, b| {
                    fd.write_all_at(b, w_off)?;
                    Ok(())
                })?;
            } else {
                fd.write_all_at(chunk, off)?;
            }
        }
        reporter.add_bytes(chunk.len() as u64 * data_copies, chunk.len() as u64);
        reporter.maybe_emit(ApplyPhase::ExtractingData)?;
        Ok(())
    })?;

    if let Some(h) = hasher {
        let actual: [u8; 20] = h.finalize().into();
        if actual != job.hash {
            return Err(WimError::HashMismatch {
                expected: job.hash,
                actual,
                context: format!("non-solid blob #{}", job.blob_idx),
            });
        }
    }

    finish_blob_targets(
        job.spec.uncompressed_size,
        &job.targets,
        data_files,
        &overflow_targets,
        first_path.as_deref(),
        reparse_buf.as_deref(),
        target_dir,
        rpfix_root,
        plan,
        metadata,
        options,
        files_extracted,
        hl_extracted,
        symlinks_created,
        bytes_written,
        unique_blob_bytes,
        symlink_failures,
        reporter,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_in_memory_blob(
    job: &SolidBlobJob,
    data: &[u8],
    target_dir: &Path,
    rpfix_root: Option<&[u8]>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    options: &ApplyOptions,
    files_extracted: &AtomicU64,
    hl_extracted: &AtomicU64,
    symlinks_created: &AtomicU64,
    bytes_written: &AtomicU64,
    unique_blob_bytes: &AtomicU64,
    symlink_failures: &AtomicU64,
    reporter: &ProgressReporter,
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

    unique_blob_bytes.fetch_add(job.size, Ordering::Relaxed);
    reporter.add_bytes(0, job.size);
    for target in &job.targets {
        let inode = &metadata.inodes[target.inode_idx];
        let primary = &plan.planned_dentries[target.primary_plan_idx];
        let p = target_dir.join(&primary.rel_path_unix);
        match target.kind {
            TargetStreamKind::UnnamedData => {
                let fd = open_create_nofollow(&p)?;
                if inode.is_sparse() {
                    write_sparse_chunks(data, 0, |off, b| {
                        fd.write_all_at(b, off)?;
                        Ok(())
                    })?;
                    fd.set_len(job.size)?;
                } else if !data.is_empty() {
                    fd.write_all_at(data, 0)?;
                }
                apply_unix_metadata_fd(&fd, inode, options)?;
                drop(fd);
                for &alias_pi in &target.alias_plan_idxs {
                    if alias_pi != target.primary_plan_idx {
                        let ap = target_dir.join(&plan.planned_dentries[alias_pi].rel_path_unix);
                        link_replace(&p, &ap)?;
                        hl_extracted.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let written = job.size * target.alias_plan_idxs.len() as u64;
                files_extracted.fetch_add(1, Ordering::Relaxed);
                bytes_written.fetch_add(written, Ordering::Relaxed);
                reporter.add_files(1);
                reporter.add_bytes(written, 0);
            }
            TargetStreamKind::ReparsePoint => {
                apply_unix_symlink_target(
                    target,
                    inode,
                    data,
                    target_dir,
                    rpfix_root,
                    plan,
                    options,
                    symlinks_created,
                    hl_extracted,
                    symlink_failures,
                )?;
                reporter.add_files(1);
            }
            TargetStreamKind::NamedData(_) | TargetStreamKind::EfsRawData => {}
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finish_blob_targets(
    blob_size: u64,
    targets: &[StreamTarget],
    data_files: Vec<(usize, File, PathBuf)>,
    overflow_targets: &[usize],
    first_path: Option<&Path>,
    reparse_buf: Option<&[u8]>,
    target_dir: &Path,
    rpfix_root: Option<&[u8]>,
    plan: &ApplyPlan,
    metadata: &ImageMetadata,
    options: &ApplyOptions,
    files_extracted: &AtomicU64,
    hl_extracted: &AtomicU64,
    symlinks_created: &AtomicU64,
    bytes_written: &AtomicU64,
    unique_blob_bytes: &AtomicU64,
    symlink_failures: &AtomicU64,
    reporter: &ProgressReporter,
    bytes_already_reported: bool,
) -> Result<()> {
    unique_blob_bytes.fetch_add(blob_size, Ordering::Relaxed);
    if !bytes_already_reported {
        reporter.add_bytes(0, blob_size);
    }

    for (t_idx, fd, _path) in data_files {
        let target = &targets[t_idx];
        let inode = &metadata.inodes[target.inode_idx];
        if inode.is_sparse() {
            fd.set_len(blob_size)?;
        }
        apply_unix_metadata_fd(&fd, inode, options)?;
        drop(fd);
        let written = blob_size * target.alias_plan_idxs.len() as u64;
        files_extracted.fetch_add(1, Ordering::Relaxed);
        bytes_written.fetch_add(written, Ordering::Relaxed);
        reporter.add_files(1);
        if !bytes_already_reported {
            reporter.add_bytes(written, 0);
        }
    }

    if !overflow_targets.is_empty() {
        let src = first_path.ok_or_else(|| WimError::Apply("missing source path for overflow target".into()))?;
        for &t_idx in overflow_targets {
            let target = &targets[t_idx];
            let inode = &metadata.inodes[target.inode_idx];
            let p = target_dir.join(&plan.planned_dentries[target.primary_plan_idx].rel_path_unix);
            let _ = std::fs::remove_file(&p);
            std::fs::copy(src, &p)?;
            apply_unix_metadata_path(&p, inode, false, options)?;
            for &alias_pi in &target.alias_plan_idxs {
                if alias_pi != target.primary_plan_idx {
                    let ap = target_dir.join(&plan.planned_dentries[alias_pi].rel_path_unix);
                    link_replace(&p, &ap)?;
                    hl_extracted.fetch_add(1, Ordering::Relaxed);
                }
            }
            let written = blob_size * target.alias_plan_idxs.len() as u64;
            files_extracted.fetch_add(1, Ordering::Relaxed);
            bytes_written.fetch_add(written, Ordering::Relaxed);
            reporter.add_files(1);
            if !bytes_already_reported {
                reporter.add_bytes(written, 0);
            }
        }
    }

    if let Some(rp_bytes) = reparse_buf {
        for target in targets {
            if matches!(target.kind, TargetStreamKind::ReparsePoint) {
                let inode = &metadata.inodes[target.inode_idx];
                apply_unix_symlink_target(
                    target,
                    inode,
                    rp_bytes,
                    target_dir,
                    rpfix_root,
                    plan,
                    options,
                    symlinks_created,
                    hl_extracted,
                    symlink_failures,
                )?;
                reporter.add_files(1);
            }
        }
    }

    reporter.maybe_emit(ApplyPhase::ExtractingData)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_unix_symlink_target(
    target: &StreamTarget,
    inode: &Inode,
    rp_bytes: &[u8],
    target_dir: &Path,
    rpfix_root: Option<&[u8]>,
    plan: &ApplyPlan,
    options: &ApplyOptions,
    symlinks_created: &AtomicU64,
    hl_extracted: &AtomicU64,
    symlink_failures: &AtomicU64,
) -> Result<()> {
    let Some(link_target) = reparse_link_to_posix_target(
        inode.reparse_tag,
        rp_bytes,
        rpfix_root,
        (inode.rp_flags & crate::metadata::WIM_RP_FLAG_NOT_FIXED) != 0,
    ) else {
        if options.strict_symlinks {
            return Err(WimError::InvalidMetadata("invalid symlink reparse payload"));
        }
        symlink_failures.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    };
    let primary = &plan.planned_dentries[target.primary_plan_idx];
    let p = target_dir.join(&primary.rel_path_unix);
    symlink_replace(&link_target, &p)?;
    apply_unix_metadata_path(&p, inode, true, options)?;
    for &alias_pi in &target.alias_plan_idxs {
        if alias_pi != target.primary_plan_idx {
            let ap = target_dir.join(&plan.planned_dentries[alias_pi].rel_path_unix);
            link_replace(&p, &ap)?;
            hl_extracted.fetch_add(1, Ordering::Relaxed);
        }
    }
    symlinks_created.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn cstring_from_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| WimError::InvalidPath(format!("interior NUL in {}", path.display())))
}

fn mkdir_replace(path: &Path) -> Result<()> {
    let cpath = cstring_from_path(path)?;
    // SAFETY: valid NUL-terminated path pointer passed to libc::mkdir.
    if unsafe { libc::mkdir(cpath.as_ptr(), 0o755) } == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EEXIST) {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.is_dir() {
            return Ok(());
        }
        std::fs::remove_file(path)?;
        if unsafe { libc::mkdir(cpath.as_ptr(), 0o755) } == 0 {
            return Ok(());
        }
    }
    Err(std::io::Error::last_os_error().into())
}

fn open_create_nofollow(path: &Path) -> Result<File> {
    let cpath = cstring_from_path(path)?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: valid CString pointer passed to libc::open; returned fd checked before wrapping.
    let mut fd = unsafe { libc::open(cpath.as_ptr(), flags, 0o644) };
    if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
        unsafe { libc::unlink(cpath.as_ptr()) };
        fd = unsafe { libc::open(cpath.as_ptr(), flags, 0o644) };
    }
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: newly created exclusive file descriptor is owned exclusively here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn link_replace(existing: &Path, newpath: &Path) -> Result<()> {
    let cold = cstring_from_path(existing)?;
    let cnew = cstring_from_path(newpath)?;
    // SAFETY: valid NUL-terminated CStrings for link(2).
    let mut rc = unsafe { libc::link(cold.as_ptr(), cnew.as_ptr()) };
    if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
        unsafe { libc::unlink(cnew.as_ptr()) };
        rc = unsafe { libc::link(cold.as_ptr(), cnew.as_ptr()) };
    }
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

fn symlink_replace(target: &[u8], linkpath: &Path) -> Result<()> {
    let ctarget = CString::new(target)
        .map_err(|_| WimError::InvalidPath("interior NUL in symlink target".into()))?;
    let clink = cstring_from_path(linkpath)?;
    // SAFETY: valid NUL-terminated CStrings for symlink(2).
    let mut rc = unsafe { libc::symlink(ctarget.as_ptr(), clink.as_ptr()) };
    if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
        unsafe { libc::unlink(clink.as_ptr()) };
        rc = unsafe { libc::symlink(ctarget.as_ptr(), clink.as_ptr()) };
    }
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

fn mknod_replace(path: &Path, mode: u32, rdev: u32, strict_acls: bool) -> Result<bool> {
    let cpath = cstring_from_path(path)?;
    // SAFETY: valid NUL-terminated CString for mknod(2).
    let mut rc = unsafe { libc::mknod(cpath.as_ptr(), mode as libc::mode_t, rdev as libc::dev_t) };
    if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
        unsafe { libc::unlink(cpath.as_ptr()) };
        rc = unsafe { libc::mknod(cpath.as_ptr(), mode as libc::mode_t, rdev as libc::dev_t) };
    }
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if !strict_acls && matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
            return Ok(false);
        }
        return Err(err.into());
    }
    Ok(true)
}

fn to_timespec(ft: u64) -> libc::timespec {
    match filetime_to_unix_timespec(ft) {
        Some((tv_sec, tv_nsec)) => libc::timespec { tv_sec, tv_nsec },
        None => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
    }
}

fn apply_unix_metadata_fd(fd: &File, inode: &Inode, options: &ApplyOptions) -> Result<()> {
    let raw = fd.as_raw_fd();
    let unix_dat = if options.unix_data {
        inode.unix_data()
    } else {
        None
    };

    if let Some(ud) = unix_dat {
        if !options.no_acls {
            // SAFETY: valid open fd.
            if unsafe { libc::fchown(raw, ud.uid as libc::uid_t, ud.gid as libc::gid_t) } != 0 {
                let err = std::io::Error::last_os_error();
                if options.strict_acls {
                    return Err(err.into());
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    apply_linux_xattrs(Some(raw), None, inode, options)?;

    if let Some(ud) = unix_dat {
        // SAFETY: valid open fd; mask to permission + setid/sticky bits.
        if unsafe { libc::fchmod(raw, (ud.mode & 0o7777) as libc::mode_t) } != 0 {
            let err = std::io::Error::last_os_error();
            if options.strict_acls {
                return Err(err.into());
            }
        }
    }

    if options.preserve_timestamps && (inode.last_access_time != 0 || inode.last_write_time != 0) {
        let times = [
            to_timespec(inode.last_access_time),
            to_timespec(inode.last_write_time),
        ];
        // SAFETY: valid open fd and 2-element timespec array.
        if unsafe { libc::futimens(raw, times.as_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            if options.strict_timestamps {
                return Err(err.into());
            }
        }
    }
    Ok(())
}

fn apply_unix_metadata_path(
    path: &Path,
    inode: &Inode,
    is_symlink: bool,
    options: &ApplyOptions,
) -> Result<()> {
    let cpath = cstring_from_path(path)?;
    let unix_dat = if options.unix_data {
        inode.unix_data()
    } else {
        None
    };

    if let Some(ud) = unix_dat {
        if !options.no_acls {
            // SAFETY: valid CString path.
            if unsafe { libc::lchown(cpath.as_ptr(), ud.uid as libc::uid_t, ud.gid as libc::gid_t) }
                != 0
            {
                let err = std::io::Error::last_os_error();
                if options.strict_acls {
                    return Err(err.into());
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    apply_linux_xattrs(None, Some(&cpath), inode, options)?;

    if !is_symlink {
        if let Some(ud) = unix_dat {
            // SAFETY: valid non-symlink CString path.
            if unsafe { libc::chmod(cpath.as_ptr(), (ud.mode & 0o7777) as libc::mode_t) } != 0 {
                let err = std::io::Error::last_os_error();
                if options.strict_acls {
                    return Err(err.into());
                }
            }
        }
    }

    if options.preserve_timestamps && (inode.last_access_time != 0 || inode.last_write_time != 0) {
        let times = [
            to_timespec(inode.last_access_time),
            to_timespec(inode.last_write_time),
        ];
        // SAFETY: valid CString path and 2-element timespec array.
        if unsafe { libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) }
            != 0
        {
            let err = std::io::Error::last_os_error();
            if options.strict_timestamps {
                return Err(err.into());
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_linux_xattrs(
    fd: Option<i32>,
    cpath: Option<&CStr>,
    inode: &Inode,
    options: &ApplyOptions,
) -> Result<()> {
    let Ok(xattrs) = inode.linux_xattrs() else {
        return Ok(());
    };
    for entry in xattrs {
        let Ok(cname) = CString::new(entry.name.clone()) else {
            continue;
        };
        let val_ptr = if entry.value.is_empty() {
            core::ptr::null()
        } else {
            entry.value.as_ptr().cast()
        };
        // SAFETY: valid fd/cpath, CString name, and slice byte length.
        let rc = if let Some(raw_fd) = fd {
            unsafe { libc::fsetxattr(raw_fd, cname.as_ptr(), val_ptr, entry.value.len(), 0) }
        } else if let Some(p) = cpath {
            unsafe { libc::lsetxattr(p.as_ptr(), cname.as_ptr(), val_ptr, entry.value.len(), 0) }
        } else {
            0
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if options.strict_acls && is_linux_security_xattr(&entry.name) {
                return Err(err.into());
            }
        }
    }
    Ok(())
}
