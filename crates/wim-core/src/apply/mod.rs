pub mod plan;
pub mod progress;
pub mod sparse;
#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use crate::WimArchive;
use crate::error::Result;

pub use plan::{
    ApplyPlan, NonSolidJob, PlannedDentry, SolidBlobJob, SolidResourcePlan, StreamTarget,
    SupportedFeatures, TargetStreamKind,
};
pub use progress::{ApplyPhase, ApplyProgress, ProgressAction, ProgressCallback};
use progress::ProgressReporter;
pub use sparse::{SPARSE_UNIT, write_sparse_chunks};

/// Options controlling image extraction (`apply`).
#[derive(Clone)]
pub struct ApplyOptions {
    /// Worker threads for decompression and parallel I/O (`0` = all available CPUs).
    pub threads: usize,
    /// Verify uncompressed stream SHA-1 digests against WIM metadata (`true` by default).
    pub verify_hashes: bool,
    /// Rewrite absolute symlink/junction targets (`None` = auto from `WIM_HDR_FLAG_RP_FIX`).
    pub rpfix: Option<bool>,
    /// Do not restore ACLs / security descriptors or Linux security xattrs.
    pub no_acls: bool,
    /// Fail instead of warning when security descriptors / POSIX ownership cannot be applied.
    pub strict_acls: bool,
    /// Fail when symbolic links or reparse points cannot be applied.
    pub strict_symlinks: bool,
    /// Do not restore or clear DOS 8.3 short names on NTFS targets.
    pub no_short_names: bool,
    /// Fail instead of warning when 8.3 short names cannot be applied or are unsupported.
    pub strict_short_names: bool,
    /// Fail instead of warning when timestamps cannot be restored.
    pub strict_timestamps: bool,
    /// Restore `TAG_WIMLIB_UNIX_DATA` ownership/mode/device nodes on Unix targets.
    pub unix_data: bool,
    /// Restore timestamps on files, symlinks, and directories (`true` by default).
    pub preserve_timestamps: bool,
    /// Optional cap on concurrent in-flight solid chunks in memory.
    pub max_solid_in_flight: Option<usize>,
    /// Optional progress and cancellation callback.
    pub progress: Option<ProgressCallback>,
    /// Minimum interval between periodic in-phase progress notifications (`100ms` by default).
    pub progress_interval: Duration,
}

impl fmt::Debug for ApplyOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplyOptions")
            .field("threads", &self.threads)
            .field("verify_hashes", &self.verify_hashes)
            .field("rpfix", &self.rpfix)
            .field("no_acls", &self.no_acls)
            .field("strict_acls", &self.strict_acls)
            .field("strict_symlinks", &self.strict_symlinks)
            .field("no_short_names", &self.no_short_names)
            .field("strict_short_names", &self.strict_short_names)
            .field("strict_timestamps", &self.strict_timestamps)
            .field("unix_data", &self.unix_data)
            .field("preserve_timestamps", &self.preserve_timestamps)
            .field("max_solid_in_flight", &self.max_solid_in_flight)
            .field("progress", &self.progress.is_some())
            .field("progress_interval", &self.progress_interval)
            .finish()
    }
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            threads: 0,
            verify_hashes: true,
            rpfix: None,
            no_acls: false,
            strict_acls: false,
            strict_symlinks: false,
            no_short_names: false,
            strict_short_names: false,
            strict_timestamps: false,
            unix_data: false,
            preserve_timestamps: true,
            max_solid_in_flight: None,
            progress: None,
            progress_interval: Duration::from_millis(100),
        }
    }
}

impl ApplyOptions {
    /// Validates mutually exclusive option flags before opening metadata.
    pub fn validate(&self) -> Result<()> {
        if self.no_acls && self.strict_acls {
            return Err(crate::error::WimError::Apply(
                "--no-acls and --strict-acls cannot be used together".into(),
            ));
        }
        if self.no_short_names && self.strict_short_names {
            return Err(crate::error::WimError::Apply(
                "--no-short-names and --strict-short-names cannot be used together".into(),
            ));
        }
        Ok(())
    }
}

/// Summary counts of skipped or downgraded unsupported metadata/features during extraction.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ApplyWarnings {
    pub invalid_names_skipped: u64,
    pub case_conflicts_skipped: u64,
    pub security_descriptors_ignored: u64,
    pub security_descriptors_degraded: u64,
    pub named_streams_ignored: u64,
    pub dos_attributes_ignored: u64,
    pub short_names_ignored: u64,
    pub short_name_failures: u64,
    pub sparse_files_ignored: u64,
    pub compressed_files_ignored: u64,
    pub object_ids_ignored: u64,
    pub xattrs_ignored: u64,
    pub other_reparse_points_ignored: u64,
    pub symlink_failures: u64,
    pub efs_ignored: u64,
    pub timestamps_unsupported: bool,
}

/// Extraction counts and stage timings returned by [`apply_image`].
#[derive(Debug, Default, Clone)]
pub struct ApplyStats {
    pub image_index: u32,
    pub dirs_created: u64,
    pub files_extracted: u64,
    pub empty_files_created: u64,
    pub hard_links_created: u64,
    pub symlinks_created: u64,
    pub reparse_points_set: u64,
    pub named_streams_extracted: u64,
    pub uncompressed_bytes_written: u64,
    pub unique_blob_bytes: u64,
    pub metadata_time: Duration,
    pub plan_time: Duration,
    pub create_tree_time: Duration,
    pub extract_time: Duration,
    pub metadata_apply_time: Duration,
    pub warnings: ApplyWarnings,
}

/// Extracts `image_index` (1-based) from `archive` into `target_dir`.
pub fn apply_image(
    archive: &WimArchive,
    image_index: u32,
    target_dir: impl AsRef<Path>,
    options: &ApplyOptions,
) -> Result<ApplyStats> {
    apply_image_with_cancel(archive, image_index, target_dir, options, None)
}

#[cfg_attr(not(feature = "async"), allow(dead_code))]
pub(crate) fn apply_image_with_cancel(
    archive: &WimArchive,
    image_index: u32,
    target_dir: impl AsRef<Path>,
    options: &ApplyOptions,
    external_cancel: Option<Arc<AtomicBool>>,
) -> Result<ApplyStats> {
    options.validate()?;
    let target_dir = target_dir.as_ref();
    let mut reporter = ProgressReporter::with_cancel(
        options.progress.clone(),
        options.progress_interval,
        external_cancel,
    );
    reporter.emit_phase(ApplyPhase::ReadingMetadata)?;

    let t_meta = Instant::now();
    let metadata = archive.read_image_metadata(image_index)?;
    let metadata_time = t_meta.elapsed();

    #[cfg(unix)]
    {
        unix::apply_unix(
            archive,
            image_index,
            &metadata,
            metadata_time,
            target_dir,
            options,
            &mut reporter,
        )
    }

    #[cfg(windows)]
    {
        windows::apply_windows(
            archive,
            image_index,
            &metadata,
            metadata_time,
            target_dir,
            options,
            &mut reporter,
        )
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target_dir, metadata, metadata_time, &mut reporter);
        Err(crate::error::WimError::UnsupportedFeature(
            "target extraction backend is not implemented for this platform".into(),
        ))
    }
}
