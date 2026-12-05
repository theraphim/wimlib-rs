pub mod blob_table;
pub mod codec;
pub mod error;
pub mod header;
pub mod resource;
pub mod source;
pub mod verify;

use std::path::Path;
use std::sync::Arc;

pub use blob_table::{BlobTable, NonSolidBlobEntry, SolidBlobEntry, SolidResource};
pub use codec::{CompressionType, Decompressor, MsCompressDecompressor};
pub use error::{Result, WimError};
pub use header::{ResourceHeader, WimHeader, WIM_VERSION_DEFAULT, WIM_VERSION_SOLID};
pub use source::{FileSource, ReadAt};
pub use verify::{VerifyStats, verify_archive};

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

    /// Opens a WIM/ESD archive from an arbitrary `ReadAt` source.
    pub fn open(source: Arc<dyn ReadAt>) -> Result<Self> {
        let header = WimHeader::read_from(source.as_ref())?;
        let blob_table = BlobTable::read_from(source.as_ref(), &header)?;
        Ok(Self {
            source,
            header,
            blob_table,
        })
    }

    pub fn source(&self) -> &dyn ReadAt {
        self.source.as_ref()
    }

    pub fn source_len(&self) -> u64 {
        self.source.len()
    }
}
