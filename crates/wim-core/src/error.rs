use std::fmt;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, WimError>;

/// Errors produced when opening, parsing, decompressing, or verifying a WIM/ESD archive.
#[derive(Debug, Error)]
pub enum WimError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unexpected end of file while reading WIM archive")]
    UnexpectedEof,

    #[error("invalid WIM magic bytes")]
    InvalidMagic,

    #[error("invalid WIM header: {0}")]
    InvalidHeader(&'static str),

    #[error("unsupported WIM version: 0x{0:08x}")]
    UnsupportedVersion(u32),

    #[error("invalid resource descriptor: {0}")]
    InvalidResource(&'static str),

    #[error("invalid blob table: {0}")]
    InvalidBlobTable(&'static str),

    #[error("invalid chunk metadata: {0}")]
    InvalidChunk(&'static str),

    #[error("invalid security table: {0}")]
    InvalidSecurityTable(&'static str),

    #[error("invalid image metadata: {0}")]
    InvalidMetadata(&'static str),

    #[error("invalid XML metadata: {0}")]
    InvalidXml(String),

    #[error("encrypted ESD archives are unsupported")]
    EncryptedEsd,

    #[error("image {0} not found in archive")]
    ImageNotFound(u32),

    #[error("decompression error: {0}")]
    Decompression(String),

    #[error("referenced blob {hash} not found in archive ({context})", hash = HexDigest(*.hash))]
    BlobNotFound { hash: [u8; 20], context: String },

    #[error("invalid path in WIM metadata: {0}")]
    InvalidPath(String),

    #[error("unsupported extraction feature: {0}")]
    UnsupportedFeature(String),

    #[error("image extraction error: {0}")]
    Apply(String),

    #[error("operation cancelled")]
    Cancelled,

    #[error("SHA-1 mismatch ({context}): expected {expected}, got {actual}", expected = HexDigest(*.expected), actual = HexDigest(*.actual))]
    HashMismatch {
        expected: [u8; 20],
        actual: [u8; 20],
        context: String,
    },
}

struct HexDigest([u8; 20]);

impl fmt::Display for HexDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}
