use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use crossbeam_channel as chan;
use futures_util::stream::{FuturesOrdered, StreamExt};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::{Result, WimError};
use crate::source::{FileSource, RangePrefetcher, ReadAt};

use super::BoxFuture;

/// Asynchronous random-access byte source backing [`super::AsyncWimArchive`].
pub trait AsyncReadAt: Send + Sync {
    /// Reads `len` bytes starting at `offset` as a shared [`Bytes`] buffer.
    fn read_range_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Result<Bytes>>;

    /// Returns the total byte length of the source.
    fn len(&self) -> u64;

    /// Returns `true` if the source has zero length.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Hint for how many concurrent range requests a consumer should pipeline when streaming.
    fn preferred_prefetch(&self) -> usize {
        1
    }

    /// Reads exactly `buf.len()` bytes starting at `offset`.
    fn read_exact_at<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(());
            }
            let bytes = self.read_range_at(offset, buf.len()).await?;
            if bytes.len() != buf.len() {
                return Err(WimError::UnexpectedEof);
            }
            buf.copy_from_slice(&bytes);
            Ok(())
        })
    }
}

/// Asynchronous file-backed random-access source delegating positional reads to `spawn_blocking`.
pub struct TokioFileSource {
    file: Arc<FileSource>,
}

impl TokioFileSource {
    /// Opens `path` using [`FileSource::open`] on a blocking Tokio thread.
    pub async fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = tokio::task::spawn_blocking(move || FileSource::open(path))
            .await
            .map_err(|e| WimError::Io(io::Error::other(format!("file open task failed: {e}"))))??;
        Ok(Self {
            file: Arc::new(file),
        })
    }

    /// Wraps an existing [`FileSource`].
    pub fn from_file_source(file: FileSource) -> Self {
        Self {
            file: Arc::new(file),
        }
    }
}

impl AsyncReadAt for TokioFileSource {
    fn read_range_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Result<Bytes>> {
        Box::pin(async move {
            if len == 0 {
                return if offset <= self.file.len() {
                    Ok(Bytes::new())
                } else {
                    Err(WimError::UnexpectedEof)
                };
            }
            let end = offset
                .checked_add(len as u64)
                .ok_or(WimError::UnexpectedEof)?;
            if end > self.file.len() {
                return Err(WimError::UnexpectedEof);
            }
            let file = Arc::clone(&self.file);
            let vec = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; len];
                file.read_exact_at(offset, &mut buf)?;
                Ok::<_, WimError>(buf)
            })
            .await
            .map_err(|e| WimError::Io(io::Error::other(format!("file read task failed: {e}"))))??;
            Ok(Bytes::from(vec))
        })
    }

    fn len(&self) -> u64 {
        self.file.len()
    }
}

impl AsyncReadAt for Bytes {
    fn read_range_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Result<Bytes>> {
        Box::pin(async move {
            let start = usize::try_from(offset).map_err(|_| WimError::UnexpectedEof)?;
            let end = start.checked_add(len).ok_or(WimError::UnexpectedEof)?;
            if end > self.len() {
                return Err(WimError::UnexpectedEof);
            }
            Ok(self.slice(start..end))
        })
    }

    fn len(&self) -> u64 {
        Bytes::len(self) as u64
    }
}

impl AsyncReadAt for Vec<u8> {
    fn read_range_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Result<Bytes>> {
        Box::pin(async move {
            let start = usize::try_from(offset).map_err(|_| WimError::UnexpectedEof)?;
            let end = start.checked_add(len).ok_or(WimError::UnexpectedEof)?;
            let slice = self.get(start..end).ok_or(WimError::UnexpectedEof)?;
            Ok(Bytes::copy_from_slice(slice))
        })
    }

    fn len(&self) -> u64 {
        Vec::len(self) as u64
    }
}

/// Adapts a synchronous [`ReadAt`] source for async callers using `spawn_blocking`.
pub struct SyncToAsyncReadAt {
    inner: Arc<dyn ReadAt>,
}

impl SyncToAsyncReadAt {
    pub fn new(inner: Arc<dyn ReadAt>) -> Self {
        Self { inner }
    }
}

impl AsyncReadAt for SyncToAsyncReadAt {
    fn read_range_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Result<Bytes>> {
        Box::pin(async move {
            if len == 0 {
                return if offset <= self.inner.len() {
                    Ok(Bytes::new())
                } else {
                    Err(WimError::UnexpectedEof)
                };
            }
            let end = offset
                .checked_add(len as u64)
                .ok_or(WimError::UnexpectedEof)?;
            if end > self.inner.len() {
                return Err(WimError::UnexpectedEof);
            }
            let inner = Arc::clone(&self.inner);
            let vec = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; len];
                inner.read_exact_at(offset, &mut buf)?;
                Ok::<_, WimError>(buf)
            })
            .await
            .map_err(|e| WimError::Io(io::Error::other(format!("sync read task failed: {e}"))))??;
            Ok(Bytes::from(vec))
        })
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }
}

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

/// Bridges an [`AsyncReadAt`] source into synchronous [`ReadAt`] with pipelined range prefetching.
///
/// Must only be invoked from blocking / OS worker threads (such as inside `spawn_blocking` or
/// `std::thread::scope`), never directly on a Tokio executor thread driving the runtime.
pub struct AsyncToSyncReadAt {
    inner: Arc<dyn AsyncReadAt>,
    handle: tokio::runtime::Handle,
    prefetch_override: Option<usize>,
}

impl AsyncToSyncReadAt {
    pub fn new(inner: Arc<dyn AsyncReadAt>, handle: tokio::runtime::Handle) -> Self {
        Self {
            inner,
            handle,
            prefetch_override: None,
        }
    }

    pub fn with_prefetch(mut self, prefetch: Option<usize>) -> Self {
        self.prefetch_override = prefetch;
        self
    }

    pub fn inner(&self) -> &Arc<dyn AsyncReadAt> {
        &self.inner
    }
}

impl ReadAt for AsyncToSyncReadAt {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return if offset <= self.inner.len() {
                Ok(())
            } else {
                Err(WimError::UnexpectedEof)
            };
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(WimError::UnexpectedEof)?;
        if end > self.inner.len() {
            return Err(WimError::UnexpectedEof);
        }

        let len = buf.len();
        let (tx, rx) = chan::bounded::<Result<Bytes>>(1);
        let inner = Arc::clone(&self.inner);
        self.handle.spawn(async move {
            let _ = tx.send(inner.read_range_at(offset, len).await);
        });

        let bytes = rx.recv().map_err(|_| {
            WimError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tokio runtime closed before async range read finished",
            ))
        })??;
        if bytes.len() != buf.len() {
            return Err(WimError::UnexpectedEof);
        }
        buf.copy_from_slice(&bytes);
        Ok(())
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn prefetch_ranges(
        &self,
        ranges: Vec<(u64, usize)>,
        caller_window: usize,
    ) -> Option<RangePrefetcher> {
        let pref = self
            .prefetch_override
            .unwrap_or_else(|| self.inner.preferred_prefetch());
        if pref <= 1 || ranges.len() <= 1 {
            return None;
        }
        let window = caller_window.min(pref).max(1);
        if window <= 1 {
            return None;
        }

        let sem = Arc::new(tokio::sync::Semaphore::new(window));
        let cancel = CancellationToken::new();
        let (tx, rx) = chan::unbounded::<Result<Vec<u8>>>();

        let inner = Arc::clone(&self.inner);
        let sem_coord = Arc::clone(&sem);
        let cancel_coord = cancel.clone();
        let spawn_handle = self.handle.clone();

        self.handle.spawn(async move {
            let mut iter = ranges.into_iter().peekable();
            let mut in_flight: FuturesOrdered<AbortOnDrop<Result<Bytes>>> = FuturesOrdered::new();

            loop {
                if iter.peek().is_none() && in_flight.is_empty() {
                    break;
                }
                let can_spawn = iter.peek().is_some() && in_flight.len() < window;
                tokio::select! {
                    biased;
                    _ = cancel_coord.cancelled() => {
                        break;
                    }
                    maybe_done = in_flight.next(), if !in_flight.is_empty() => {
                        match maybe_done {
                            Some(Ok(Ok(bytes))) => {
                                if tx.send(Ok(Vec::from(bytes))).is_err() {
                                    break;
                                }
                            }
                            Some(Ok(Err(e))) => {
                                let _ = tx.send(Err(e));
                                break;
                            }
                            Some(Err(join_err)) => {
                                if !join_err.is_cancelled() {
                                    let _ = tx.send(Err(WimError::Io(io::Error::other(format!(
                                        "prefetch range task failed: {join_err}"
                                    )))));
                                }
                                break;
                            }
                            None => {}
                        }
                    }
                    permit_res = sem_coord.clone().acquire_owned(), if can_spawn => {
                        let Ok(permit) = permit_res else {
                            break;
                        };
                        permit.forget();
                        if let Some((off, len)) = iter.next() {
                            let src = Arc::clone(&inner);
                            in_flight.push_back(AbortOnDrop(spawn_handle.spawn(async move {
                                src.read_range_at(off, len).await
                            })));
                        }
                    }
                }
            }
        });

        let sem_release = Arc::clone(&sem);
        let on_consume: Box<dyn Fn() + Send + Sync> = Box::new(move || {
            sem_release.add_permits(1);
        });
        let cancel_cb = cancel;
        let on_cancel: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            cancel_cb.cancel();
        });

        Some(RangePrefetcher::new(rx, Some(on_consume), Some(on_cancel)))
    }
}
