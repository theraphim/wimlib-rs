use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;

use crossbeam_channel as chan;

use crate::error::{Result, WimError};

/// Ordered stream of prefetched byte ranges with optional backpressure and cancellation hooks.
pub struct RangePrefetcher {
    rx: chan::Receiver<Result<Vec<u8>>>,
    on_consume: Option<Box<dyn Fn() + Send + Sync>>,
    on_cancel: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl RangePrefetcher {
    /// Creates a new prefetcher backed by `rx` and optional consume/cancel callbacks.
    pub fn new(
        rx: chan::Receiver<Result<Vec<u8>>>,
        on_consume: Option<Box<dyn Fn() + Send + Sync>>,
        on_cancel: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        Self {
            rx,
            on_consume,
            on_cancel,
        }
    }

    /// Returns a cloneable callback that cancels in-flight prefetching early.
    pub fn cancel_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.on_cancel.clone()
    }

    /// Receives the next prefetched byte range in order and releases one prefetch credit.
    pub fn next(&self) -> Option<Result<Vec<u8>>> {
        let item = self.rx.recv().ok()?;
        if let Some(cb) = &self.on_consume {
            cb();
        }
        Some(item)
    }
}

impl Drop for RangePrefetcher {
    fn drop(&mut self) {
        if let Some(cb) = &self.on_cancel {
            cb();
        }
    }
}

/// Random-access byte source backing a WIM/ESD archive (local file, SMB file, HTTP Range reader, etc.).
pub trait ReadAt: Send + Sync {
    /// Reads exactly `buf.len()` bytes starting at `offset`.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;

    /// Returns the total byte length of the source.
    fn len(&self) -> u64;

    /// Returns `true` if the source has zero length.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Optional pipelined range prefetcher yielding chunks in `ranges` order.
    fn prefetch_ranges(
        &self,
        _ranges: Vec<(u64, usize)>,
        _prefetch_window: usize,
    ) -> Option<RangePrefetcher> {
        None
    }
}

/// OS-backed file source using `pread` on Unix and `FILE_FLAG_SEQUENTIAL_SCAN` + positional reads on Windows.
pub struct FileSource {
    file: File,
    len: u64,
}

impl FileSource {
    /// Opens a file read-only with platform hints suited for sequential WIM/ESD streaming.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        #[cfg(windows)]
        let file = {
            use std::fs::OpenOptions;
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
            OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
                .open(path)?
        };
        #[cfg(not(windows))]
        let file = File::open(path)?;

        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl ReadAt for FileSource {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            match self.file.read_exact_at(buf, offset) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(WimError::UnexpectedEof),
                Err(e) => Err(WimError::Io(e)),
            }
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut buf = buf;
            let mut pos = offset;
            while !buf.is_empty() {
                match self.file.seek_read(buf, pos) {
                    Ok(0) => return Err(WimError::UnexpectedEof),
                    Ok(n) => {
                        pos += n as u64;
                        buf = &mut buf[n..];
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(WimError::Io(e)),
                }
            }
            Ok(())
        }
    }

    fn len(&self) -> u64 {
        self.len
    }
}

impl ReadAt for Vec<u8> {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let start = usize::try_from(offset).map_err(|_| WimError::UnexpectedEof)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(WimError::UnexpectedEof)?;
        let slice = self.get(start..end).ok_or(WimError::UnexpectedEof)?;
        buf.copy_from_slice(slice);
        Ok(())
    }

    fn len(&self) -> u64 {
        self.len() as u64
    }
}
