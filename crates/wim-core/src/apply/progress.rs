use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::error::{Result, WimError};

/// Extraction stage reported to [`ProgressCallback`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyPhase {
    ReadingMetadata,
    Planning,
    CreatingTree,
    ExtractingData,
    ApplyingMetadata,
    Done,
}

impl ApplyPhase {
    /// Returns a stable lowercase snake_case identifier for CLI/JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadingMetadata => "reading_metadata",
            Self::Planning => "planning",
            Self::CreatingTree => "creating_tree",
            Self::ExtractingData => "extracting_data",
            Self::ApplyingMetadata => "applying_metadata",
            Self::Done => "done",
        }
    }
}

/// Snapshot of image extraction progress delivered to a [`ProgressCallback`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyProgress {
    pub phase: ApplyPhase,
    pub dirs_created: u64,
    pub dirs_total: u64,
    pub tree_items_created: u64,
    pub tree_items_total: u64,
    pub files_extracted: u64,
    pub files_total: u64,
    pub bytes_written: u64,
    pub bytes_total: u64,
    pub unique_bytes_read: u64,
    pub unique_bytes_total: u64,
    pub metadata_applied: u64,
    pub metadata_total: u64,
}

impl Default for ApplyProgress {
    fn default() -> Self {
        Self {
            phase: ApplyPhase::ReadingMetadata,
            dirs_created: 0,
            dirs_total: 0,
            tree_items_created: 0,
            tree_items_total: 0,
            files_extracted: 0,
            files_total: 0,
            bytes_written: 0,
            bytes_total: 0,
            unique_bytes_read: 0,
            unique_bytes_total: 0,
            metadata_applied: 0,
            metadata_total: 0,
        }
    }
}

impl ApplyProgress {
    /// Returns an initial zeroed progress snapshot in [`ApplyPhase::ReadingMetadata`].
    pub fn initial() -> Self {
        Self::default()
    }
}

/// Action returned by [`ProgressCallback`] to continue or abort extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressAction {
    Continue,
    Cancel,
}

/// Thread-safe progress and cancellation hook invoked during [`crate::apply_image`].
pub type ProgressCallback = Arc<dyn Fn(&ApplyProgress) -> ProgressAction + Send + Sync>;

pub(crate) struct ProgressReporter {
    callback: Option<ProgressCallback>,
    interval_ns: u64,
    start: Instant,
    last_emit_ns: AtomicU64,
    cancelled: AtomicBool,
    external_cancel: Option<Arc<AtomicBool>>,
    emit_lock: Mutex<()>,
    dirs_total: u64,
    tree_items_total: u64,
    files_total: u64,
    bytes_total: u64,
    unique_bytes_total: u64,
    metadata_total: u64,
    dirs_created: AtomicU64,
    tree_items_created: AtomicU64,
    files_extracted: AtomicU64,
    bytes_written: AtomicU64,
    unique_bytes_read: AtomicU64,
    metadata_applied: AtomicU64,
}

impl ProgressReporter {
    #[allow(dead_code)]
    pub(crate) fn new(callback: Option<ProgressCallback>, interval: Duration) -> Self {
        Self::with_cancel(callback, interval, None)
    }

    pub(crate) fn with_cancel(
        callback: Option<ProgressCallback>,
        interval: Duration,
        external_cancel: Option<Arc<AtomicBool>>,
    ) -> Self {
        let interval_ns = u64::try_from(interval.as_nanos()).unwrap_or(u64::MAX);
        Self {
            callback,
            interval_ns,
            start: Instant::now(),
            last_emit_ns: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
            external_cancel,
            emit_lock: Mutex::new(()),
            dirs_total: 0,
            tree_items_total: 0,
            files_total: 0,
            bytes_total: 0,
            unique_bytes_total: 0,
            metadata_total: 0,
            dirs_created: AtomicU64::new(0),
            tree_items_created: AtomicU64::new(0),
            files_extracted: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
            unique_bytes_read: AtomicU64::new(0),
            metadata_applied: AtomicU64::new(0),
        }
    }

    pub(crate) fn set_totals(
        &mut self,
        dirs_total: u64,
        files_total: u64,
        bytes_total: u64,
        unique_bytes_total: u64,
    ) {
        self.dirs_total = dirs_total;
        self.files_total = files_total;
        self.bytes_total = bytes_total;
        self.unique_bytes_total = unique_bytes_total;
    }

    pub(crate) fn set_phase_totals(&mut self, tree_items_total: u64, metadata_total: u64) {
        self.tree_items_total = tree_items_total;
        self.metadata_total = metadata_total;
    }

    #[inline]
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self
                .external_cancel
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    #[inline]
    pub(crate) fn check_cancelled(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(WimError::Cancelled)
        } else {
            Ok(())
        }
    }

    #[inline]
    pub(crate) fn add_dirs(&self, n: u64) {
        if n > 0 {
            self.dirs_created.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn add_tree_items(&self, n: u64) {
        if n > 0 {
            self.tree_items_created.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn add_files(&self, n: u64) {
        if n > 0 {
            self.files_extracted.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn add_bytes(&self, written: u64, unique: u64) {
        if written > 0 {
            self.bytes_written.fetch_add(written, Ordering::Relaxed);
        }
        if unique > 0 {
            self.unique_bytes_read.fetch_add(unique, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn add_metadata(&self, n: u64) {
        if n > 0 {
            self.metadata_applied.fetch_add(n, Ordering::Relaxed);
        }
    }

    fn snapshot(&self, phase: ApplyPhase) -> ApplyProgress {
        ApplyProgress {
            phase,
            dirs_created: self.dirs_created.load(Ordering::Relaxed),
            dirs_total: self.dirs_total,
            tree_items_created: self.tree_items_created.load(Ordering::Relaxed),
            tree_items_total: self.tree_items_total,
            files_extracted: self.files_extracted.load(Ordering::Relaxed),
            files_total: self.files_total,
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
            bytes_total: self.bytes_total,
            unique_bytes_read: self.unique_bytes_read.load(Ordering::Relaxed),
            unique_bytes_total: self.unique_bytes_total,
            metadata_applied: self.metadata_applied.load(Ordering::Relaxed),
            metadata_total: self.metadata_total,
        }
    }

    fn invoke(&self, phase: ApplyPhase) -> Result<()> {
        let Some(cb) = &self.callback else {
            return self.check_cancelled();
        };
        let _guard = self
            .emit_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.is_cancelled() {
            return Err(WimError::Cancelled);
        }
        let now_ns = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.last_emit_ns.store(now_ns, Ordering::Release);
        let action = cb(&self.snapshot(phase));
        if action == ProgressAction::Cancel {
            self.cancelled.store(true, Ordering::Release);
            return Err(WimError::Cancelled);
        }
        Ok(())
    }

    pub(crate) fn emit_phase(&self, phase: ApplyPhase) -> Result<()> {
        self.invoke(phase)
    }

    pub(crate) fn maybe_emit(&self, phase: ApplyPhase) -> Result<()> {
        if self.is_cancelled() {
            return Err(WimError::Cancelled);
        }
        if self.callback.is_none() {
            return Ok(());
        }
        let now_ns = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let prev = self.last_emit_ns.load(Ordering::Acquire);
        if now_ns.saturating_sub(prev) < self.interval_ns {
            return Ok(());
        }
        if self
            .last_emit_ns
            .compare_exchange(prev, now_ns, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return self.check_cancelled();
        }
        self.invoke(phase)
    }
}
