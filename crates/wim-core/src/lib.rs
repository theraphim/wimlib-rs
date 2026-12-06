pub mod apply;
#[cfg(feature = "async")]
pub mod async_io;
pub mod blob_table;
pub mod codec;
pub mod error;
pub mod header;
pub mod http_source;
pub mod metadata;
pub mod reparse;
pub mod resource;
pub mod security;
pub mod source;
pub mod tagged_items;
pub mod verify;
pub mod xml;

use std::path::Path;
use std::sync::Arc;

use sha1::{Digest, Sha1};

pub use apply::{
    ApplyOptions, ApplyPhase, ApplyProgress, ApplyStats, ApplyWarnings, ProgressAction,
    ProgressCallback, apply_image,
};
#[cfg(feature = "async")]
pub use async_io::{
    AsyncApplyOptions, AsyncApplySink, AsyncHttpRangeOptions, AsyncHttpRangeSource, AsyncReadAt,
    AsyncToSyncReadAt, AsyncWimArchive, AsyncWriteAt, BoxAsyncWrite, BoxFuture, MemoryApplySink,
    MemoryWriteAt, SinkEntryInfo, SinkStreamKind, SyncToAsyncReadAt, TokioFileSource,
    TokioFileWriter, apply_image_async, apply_to_sink_async, read_resource_to_vec_async,
    stream_non_solid_resource_async, stream_solid_resource_async,
};
pub use blob_table::{BlobRef, BlobTable, NonSolidBlobEntry, SolidBlobEntry, SolidResource};
pub use codec::{CompressionType, Decompressor, MsCompressDecompressor};
pub use error::{Result, WimError};
pub use header::{ResourceHeader, WimHeader, WIM_VERSION_DEFAULT, WIM_VERSION_SOLID};
pub use http_source::{HttpRangeOptions, HttpRangeSource, HttpRangeStats};
pub use metadata::{
    Dentry, ImageMetadata, Inode, StreamEntry, StreamType, filetime_to_unix_timespec,
    is_valid_dentry_component_unix, is_valid_dentry_component_windows,
};
pub use resource::{
    ResourceSpec, read_resource_to_vec, stream_non_solid_resource_with, stream_solid_resource,
    stream_solid_resource_filtered,
};
pub use security::SecurityTable;
pub use source::{FileSource, ReadAt};
pub use tagged_items::{
    ObjectId, TaggedItem, UnixData, XattrEntry, is_linux_security_xattr, parse_old_linux_xattrs,
};
pub use verify::{VerifyStats, verify_archive};
pub use xml::{ImageXmlInfo, WimXml, WindowsArch, WindowsVersion, WindowsXmlInfo};

/// Opened WIM/ESD archive backed by any random-access `ReadAt` source.
pub struct WimArchive {
    source: Arc<dyn ReadAt>,
    pub header: WimHeader,
    pub blob_table: BlobTable,
}

impl WimArchive {
    /// Opens a WIM/ESD file from disk, parsing its header and blob table.
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self> {
        let source = Arc::new(FileSource::open(path)?);
        Self::open(source)
    }

    /// Opens a remote WIM/ESD archive via HTTP/HTTPS `Range` requests using default options.
    pub fn open_http(url: &str) -> Result<Self> {
        Self::open_http_with(url, HttpRangeOptions::default())
    }

    /// Opens a remote WIM/ESD archive via HTTP/HTTPS `Range` requests with custom options.
    pub fn open_http_with(url: &str, options: HttpRangeOptions) -> Result<Self> {
        let source = Arc::new(HttpRangeSource::open_with(url, options)?);
        Self::open(source)
    }

    /// Opens a WIM/ESD archive from an arbitrary `ReadAt` source.
    pub fn open(source: Arc<dyn ReadAt>) -> Result<Self> {
        let header = WimHeader::read_from(source.as_ref())?;
        let blob_table = BlobTable::read_from(source.as_ref(), &header)?;
        Ok(Self::from_parts(source, header, blob_table))
    }

    pub(crate) fn from_parts(
        source: Arc<dyn ReadAt>,
        header: WimHeader,
        blob_table: BlobTable,
    ) -> Self {
        Self {
            source,
            header,
            blob_table,
        }
    }

    pub fn source(&self) -> &dyn ReadAt {
        self.source.as_ref()
    }

    pub fn source_len(&self) -> u64 {
        self.source.len()
    }

    /// Reads and parses the archive's UTF-16LE XML metadata block.
    pub fn read_xml(&self) -> Result<WimXml> {
        if self.header.xml_data_reshdr.is_zero() || self.header.xml_data_reshdr.uncompressed_size == 0
        {
            return Ok(WimXml::default());
        }
        let spec = ResourceSpec::from_non_solid(
            &self.header.xml_data_reshdr,
            self.header.compression_type,
            self.header.chunk_size,
            self.header.is_pipable,
        )?;
        let raw = read_resource_to_vec(self.source(), &spec)?;
        WimXml::parse_utf16le(&raw)
    }

    /// Resolves a 1-based image index string or image name against the archive XML.
    pub fn resolve_image_index(&self, image_spec: &str) -> Result<u32> {
        if let Ok(idx) = image_spec.parse::<u32>() {
            if idx >= 1 && idx <= self.header.image_count {
                return Ok(idx);
            }
            return Err(WimError::ImageNotFound(idx));
        }
        let xml = self.read_xml()?;
        for img in &xml.images {
            if img.name.as_deref() == Some(image_spec) {
                return Ok(img.index);
            }
        }
        Err(WimError::ImageNotFound(0))
    }

    /// Decompresses, SHA-1 verifies, and parses the metadata resource for 1-based `image_index`.
    pub fn read_image_metadata(&self, image_index: u32) -> Result<ImageMetadata> {
        if image_index == 0 || image_index > self.header.image_count {
            return Err(WimError::ImageNotFound(image_index));
        }
        let &blob_idx = self
            .blob_table
            .metadata_blob_indices
            .get((image_index - 1) as usize)
            .ok_or(WimError::ImageNotFound(image_index))?;
        let blob = &self.blob_table.non_solid_blobs[blob_idx];
        let raw = read_resource_to_vec(self.source(), &blob.spec)?;

        let actual_digest: [u8; 20] = Sha1::digest(&raw).into();
        if actual_digest != blob.hash {
            return Err(WimError::HashMismatch {
                expected: blob.hash,
                actual: actual_digest,
                context: format!("metadata resource for image {image_index}"),
            });
        }

        ImageMetadata::parse(&raw)
    }
}
