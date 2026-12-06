use std::future::Future;
use std::pin::Pin;

pub mod apply;
pub mod archive;
pub mod http;
pub mod resource;
pub mod source;
pub mod writer;

/// Boxed `Send` future returned by object-safe async source and sink traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Boxed asynchronous writer stream returned by [`AsyncApplySink::open_stream`].
pub type BoxAsyncWrite = Pin<Box<dyn tokio::io::AsyncWrite + Send>>;

pub use apply::{AsyncApplyOptions, apply_image_async, apply_to_sink_async};
pub use archive::AsyncWimArchive;
pub use http::{AsyncHttpRangeOptions, AsyncHttpRangeSource};
pub use resource::{
    read_resource_to_vec_async, stream_non_solid_resource_async, stream_solid_resource_async,
};
pub use source::{AsyncReadAt, AsyncToSyncReadAt, SyncToAsyncReadAt, TokioFileSource};
pub use writer::{
    AsyncApplySink, AsyncWriteAt, MemoryApplySink, MemoryWriteAt, SinkEntryInfo, SinkStreamKind,
    TokioFileWriter,
};
