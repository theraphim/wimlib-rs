use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::AsyncWrite;

use crate::apply::SupportedFeatures;
use crate::error::{Result, WimError};
use crate::tagged_items::UnixData;

use super::{BoxAsyncWrite, BoxFuture};

/// Asynchronous random-access byte writer (file or in-memory target backing async WIM operations).
pub trait AsyncWriteAt: Send + Sync {
    /// Writes all bytes in `buf` at `offset`.
    fn write_all_at<'a>(&'a self, offset: u64, buf: Bytes) -> BoxFuture<'a, Result<()>>;

    /// Flushes buffered data and syncs metadata to stable storage where supported.
    fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>>;

    /// Truncates or extends the underlying destination to `len` bytes.
    fn set_len<'a>(&'a self, len: u64) -> BoxFuture<'a, Result<()>>;
}

/// Synchronous OS file wrapped for Tokio via `spawn_blocking` positional writes.
pub struct TokioFileWriter {
    file: Arc<File>,
}

impl TokioFileWriter {
    /// Creates or truncates `path` for read/write access on a blocking Tokio thread.
    pub async fn create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = tokio::task::spawn_blocking(move || {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
        })
        .await
        .map_err(|e| WimError::Io(io::Error::other(format!("file create task failed: {e}"))))??;
        Ok(Self {
            file: Arc::new(file),
        })
    }

    /// Opens an existing file for positional writes on a blocking Tokio thread.
    pub async fn open_rw(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = tokio::task::spawn_blocking(move || {
            OpenOptions::new().read(true).write(true).open(path)
        })
        .await
        .map_err(|e| WimError::Io(io::Error::other(format!("file open task failed: {e}"))))??;
        Ok(Self {
            file: Arc::new(file),
        })
    }

    /// Wraps an already-opened [`std::fs::File`].
    pub fn from_std(file: File) -> Self {
        Self {
            file: Arc::new(file),
        }
    }
}

impl AsyncWriteAt for TokioFileWriter {
    fn write_all_at<'a>(&'a self, offset: u64, buf: Bytes) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(());
            }
            let file = Arc::clone(&self.file);
            tokio::task::spawn_blocking(move || -> io::Result<()> {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::FileExt;
                    file.write_all_at(&buf, offset)
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::FileExt;
                    let mut slice: &[u8] = &buf;
                    let mut pos = offset;
                    while !slice.is_empty() {
                        match file.seek_write(slice, pos) {
                            Ok(0) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "short write to file",
                                ));
                            }
                            Ok(n) => {
                                pos += n as u64;
                                slice = &slice[n..];
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(())
                }
                #[cfg(not(any(unix, windows)))]
                {
                    let _ = (file, offset, buf);
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "positional file write unsupported on this platform",
                    ))
                }
            })
            .await
            .map_err(|e| WimError::Io(io::Error::other(format!("file write task failed: {e}"))))??;
            Ok(())
        })
    }

    fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let file = Arc::clone(&self.file);
            tokio::task::spawn_blocking(move || file.sync_data())
                .await
                .map_err(|e| WimError::Io(io::Error::other(format!("file sync task failed: {e}"))))??;
            Ok(())
        })
    }

    fn set_len<'a>(&'a self, len: u64) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let file = Arc::clone(&self.file);
            tokio::task::spawn_blocking(move || file.set_len(len))
                .await
                .map_err(|e| WimError::Io(io::Error::other(format!("set_len task failed: {e}"))))??;
            Ok(())
        })
    }
}

/// Thread-safe in-memory [`AsyncWriteAt`] destination.
#[derive(Debug, Default, Clone)]
pub struct MemoryWriteAt {
    data: Arc<Mutex<Vec<u8>>>,
}

impl MemoryWriteAt {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            data: Arc::new(Mutex::new(Vec::with_capacity(capacity))),
        }
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.data.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn into_bytes(&self) -> Vec<u8> {
        std::mem::take(&mut *self.data.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

impl AsyncWriteAt for MemoryWriteAt {
    fn write_all_at<'a>(&'a self, offset: u64, buf: Bytes) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(());
            }
            let start = usize::try_from(offset).map_err(|_| {
                WimError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "write offset overflows address space",
                ))
            })?;
            let end = start.checked_add(buf.len()).ok_or_else(|| {
                WimError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "write range overflows address space",
                ))
            })?;
            let mut guard = self.data.lock().unwrap_or_else(|p| p.into_inner());
            if end > guard.len() {
                guard.resize(end, 0);
            }
            guard[start..end].copy_from_slice(&buf);
            Ok(())
        })
    }

    fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn set_len<'a>(&'a self, len: u64) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let new_len = usize::try_from(len).map_err(|_| {
                WimError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "length overflows address space",
                ))
            })?;
            self.data
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .resize(new_len, 0);
            Ok(())
        })
    }
}

/// Entry metadata passed to [`AsyncApplySink`] hooks.
#[derive(Debug, Clone)]
pub struct SinkEntryInfo {
    pub rel_path: String,
    pub rel_path_utf16: Vec<u16>,
    pub short_name: Vec<u16>,
    pub inode_idx: usize,
    pub attributes: u32,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub unix_data: Option<UnixData>,
    pub security_descriptor: Option<Vec<u8>>,
}

/// Identifies the payload stream being written into an [`AsyncApplySink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinkStreamKind {
    UnnamedData,
    NamedData { name: String, name_utf16: Vec<u16> },
    ReparsePoint { tag: u32 },
    EfsRawData,
}

/// Pluggable asynchronous extraction target for [`super::apply_to_sink_async`].
pub trait AsyncApplySink: Send + Sync {
    /// Declares capabilities (hard links, named streams, reparse points, filename rules) for planning.
    fn supported_features(&self) -> SupportedFeatures;

    /// Creates a directory entry top-down.
    fn create_dir<'a>(&'a self, entry: SinkEntryInfo) -> BoxFuture<'a, Result<()>>;

    /// Creates an empty (0-byte) regular file entry.
    fn create_empty_file<'a>(&'a self, entry: SinkEntryInfo) -> BoxFuture<'a, Result<()>>;

    /// Creates a hard link `link_entry` aliasing an already-created `target_rel_path`.
    fn create_hard_link<'a>(
        &'a self,
        _target_rel_path: String,
        _link_entry: SinkEntryInfo,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async {
            Err(WimError::UnsupportedFeature(
                "sink does not support hard links".into(),
            ))
        })
    }

    /// Creates a symbolic link (`is_dir_link == true` for directory symlinks/junctions).
    fn create_symlink<'a>(
        &'a self,
        _entry: SinkEntryInfo,
        _target: String,
        _is_dir_link: bool,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async {
            Err(WimError::UnsupportedFeature(
                "sink does not support symbolic links".into(),
            ))
        })
    }

    /// Opens an [`AsyncWrite`] stream for `entry` and `kind` expecting `uncompressed_size` bytes.
    fn open_stream<'a>(
        &'a self,
        entry: SinkEntryInfo,
        kind: SinkStreamKind,
        uncompressed_size: u64,
    ) -> BoxFuture<'a, Result<BoxAsyncWrite>>;

    /// Finalizes metadata on `entry` after `kind` finishes writing and shutting down.
    fn finish_stream<'a>(
        &'a self,
        _entry: SinkEntryInfo,
        _kind: SinkStreamKind,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// Finalizes directory metadata bottom-up after all children have been extracted.
    fn finish_dir<'a>(&'a self, _entry: SinkEntryInfo) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug, Default)]
struct MemorySinkState {
    dirs: BTreeMap<String, SinkEntryInfo>,
    files: BTreeMap<String, Vec<u8>>,
    file_entries: BTreeMap<String, SinkEntryInfo>,
    named_streams: BTreeMap<(String, String), Vec<u8>>,
    symlinks: BTreeMap<String, (String, bool)>,
    hard_links: BTreeMap<String, String>,
    reparse_blobs: BTreeMap<String, (u32, Vec<u8>)>,
    efs_blobs: BTreeMap<String, Vec<u8>>,
}

/// Thread-safe in-memory [`AsyncApplySink`] suitable for testing, inspection, and custom pipelines.
#[derive(Debug, Clone)]
pub struct MemoryApplySink {
    features: SupportedFeatures,
    state: Arc<Mutex<MemorySinkState>>,
}

impl Default for MemoryApplySink {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryApplySink {
    /// Creates an in-memory sink supporting hard links, POSIX-decoded symlinks, named streams, and metadata.
    pub fn new() -> Self {
        Self::with_features(SupportedFeatures {
            case_sensitive_filenames: true,
            windows_filename_rules: false,
            hard_links: true,
            named_data_streams: true,
            reparse_points: false,
            symlink_reparse_points: true,
            directory_reparse_points: false,
            security_descriptors: true,
            dos_attributes: true,
            short_names: false,
            sparse_files: false,
            ntfs_compression: false,
            object_ids: false,
            windows_xattrs: false,
            linux_xattrs: false,
            unix_data: true,
            efs: true,
            timestamps: true,
        })
    }

    pub fn with_features(features: SupportedFeatures) -> Self {
        Self {
            features,
            state: Arc::new(Mutex::new(MemorySinkState::default())),
        }
    }

    pub fn get_file(&self, rel_path: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .files
            .get(rel_path)
            .cloned()
    }

    pub fn dirs(&self) -> BTreeMap<String, SinkEntryInfo> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .dirs
            .clone()
    }

    pub fn files(&self) -> BTreeMap<String, Vec<u8>> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .files
            .clone()
    }

    pub fn file_entries(&self) -> BTreeMap<String, SinkEntryInfo> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .file_entries
            .clone()
    }

    pub fn named_streams(&self) -> BTreeMap<(String, String), Vec<u8>> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .named_streams
            .clone()
    }

    pub fn symlinks(&self) -> BTreeMap<String, (String, bool)> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .symlinks
            .clone()
    }

    pub fn hard_links(&self) -> BTreeMap<String, String> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .hard_links
            .clone()
    }

    pub fn reparse_blobs(&self) -> BTreeMap<String, (u32, Vec<u8>)> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .reparse_blobs
            .clone()
    }

    pub fn efs_blobs(&self) -> BTreeMap<String, Vec<u8>> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .efs_blobs
            .clone()
    }
}

struct MemoryStreamWriter {
    state: Arc<Mutex<MemorySinkState>>,
    entry: SinkEntryInfo,
    kind: SinkStreamKind,
    buf: Vec<u8>,
    committed: bool,
}

impl MemoryStreamWriter {
    fn commit(&mut self) {
        if self.committed {
            return;
        }
        self.committed = true;
        let data = std::mem::take(&mut self.buf);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match &self.kind {
            SinkStreamKind::UnnamedData => {
                let path = self.entry.rel_path.clone();
                st.file_entries.insert(path.clone(), self.entry.clone());
                st.files.insert(path, data);
            }
            SinkStreamKind::NamedData { name, .. } => {
                st.named_streams
                    .insert((self.entry.rel_path.clone(), name.clone()), data);
            }
            SinkStreamKind::ReparsePoint { tag } => {
                st.reparse_blobs
                    .insert(self.entry.rel_path.clone(), (*tag, data));
            }
            SinkStreamKind::EfsRawData => {
                st.efs_blobs.insert(self.entry.rel_path.clone(), data);
            }
        }
    }
}

impl AsyncWrite for MemoryStreamWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.buf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.commit();
        Poll::Ready(Ok(()))
    }
}

impl AsyncApplySink for MemoryApplySink {
    fn supported_features(&self) -> SupportedFeatures {
        self.features
    }

    fn create_dir<'a>(&'a self, entry: SinkEntryInfo) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .dirs
                .insert(entry.rel_path.clone(), entry);
            Ok(())
        })
    }

    fn create_empty_file<'a>(&'a self, entry: SinkEntryInfo) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let path = entry.rel_path.clone();
            st.file_entries.insert(path.clone(), entry);
            st.files.insert(path, Vec::new());
            Ok(())
        })
    }

    fn create_hard_link<'a>(
        &'a self,
        target_rel_path: String,
        link_entry: SinkEntryInfo,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.file_entries
                .insert(link_entry.rel_path.clone(), link_entry.clone());
            st.hard_links.insert(link_entry.rel_path, target_rel_path);
            Ok(())
        })
    }

    fn create_symlink<'a>(
        &'a self,
        entry: SinkEntryInfo,
        target: String,
        is_dir_link: bool,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.file_entries.insert(entry.rel_path.clone(), entry.clone());
            st.symlinks
                .insert(entry.rel_path, (target, is_dir_link));
            Ok(())
        })
    }

    fn open_stream<'a>(
        &'a self,
        entry: SinkEntryInfo,
        kind: SinkStreamKind,
        uncompressed_size: u64,
    ) -> BoxFuture<'a, Result<BoxAsyncWrite>> {
        Box::pin(async move {
            let cap = usize::try_from(uncompressed_size)
                .unwrap_or(16 * 1024 * 1024)
                .min(16 * 1024 * 1024);
            let writer = MemoryStreamWriter {
                state: Arc::clone(&self.state),
                entry,
                kind,
                buf: Vec::with_capacity(cap),
                committed: false,
            };
            Ok(Box::pin(writer) as BoxAsyncWrite)
        })
    }
}
